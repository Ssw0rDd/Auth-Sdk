use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use openidconnect::{
    AccessToken, AccessTokenHash, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl,
    JsonWebKey, Nonce, OAuth2TokenResponse as _, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    Scope, TokenResponse as _,
    core::{
        CoreAuthenticationFlow, CoreClient, CoreIdToken, CoreJsonWebKey, CoreJsonWebKeySet,
        CoreProviderMetadata,
    },
    reqwest,
};
use sdk_auth_core::{EmailEvidenceGrade, VerifiedFederatedClaims};
use sdk_auth_error::AuthError;
use sdk_auth_types::SecretString;
use url::Url;

use crate::{
    BuiltInProvider, CapabilitySupport, OidcClaims, ProviderAdapter, ProviderAuthorizationRequest,
    ProviderCapabilities, ProviderCodeExchange, ProviderDescriptor, ProviderId, ProviderProtocol,
    ProviderResponseMode, built_in_provider, dependency_unavailable, invalid_provider_response,
    map_oidc_claims, validate_opaque_flow_value, validate_pkce_verifier, validate_redirect_uri,
};

const MICROSOFT_PERSONAL_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const MICROSOFT_TEMPLATE_ISSUER: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const MAX_DISCOVERY_BYTES: usize = 256 * 1024;
/// JWKS cache lifetime when the provider sends no usable `max-age`.
const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(60 * 60);
/// Bounds applied to the provider's `max-age`.
const MIN_JWKS_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_JWKS_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Least time between two JWKS fetches, so tokens with unknown `kid`s cannot
/// make the server hammer the provider.
const MIN_JWKS_REFETCH: Duration = Duration::from_secs(5 * 60);
/// How long expired keys keep serving while the provider cannot be reached
/// (stale-if-error). Past that, ID tokens are refused until a fetch succeeds.
const MAX_JWKS_STALE: Duration = Duration::from_secs(24 * 60 * 60);

/// How a Microsoft profile decides which `tid` values may complete sign-in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MicrosoftTenantPolicy {
    /// Token issuer and `tid` must both be the single configured tenant.
    Pinned,
    /// Work and school accounts. Personal Microsoft accounts are rejected.
    Organizations,
    /// Any Microsoft tenant, including personal accounts. Opt-in only.
    Common,
}

impl MicrosoftTenantPolicy {
    const fn matches_many_issuers(self) -> bool {
        matches!(self, Self::Organizations | Self::Common)
    }
}

/// Validated OIDC relying-party configuration for one provider and redirect URI.
#[derive(Debug)]
pub struct OidcProviderConfig {
    provider_id: String,
    issuer: String,
    client_id: String,
    client_secret: SecretString,
    redirect_uri: String,
    scopes: Vec<String>,
    descriptor: ProviderDescriptor,
    microsoft_policy: Option<MicrosoftTenantPolicy>,
}

impl OidcProviderConfig {
    /// Creates a provider-specific OIDC configuration.
    pub fn new(
        provider_id: impl Into<String>,
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
        scopes: Vec<String>,
    ) -> Result<Self, AuthError> {
        let provider_id = provider_id.into();
        let issuer = issuer.into();
        let client_id = client_id.into();
        let redirect_uri = redirect_uri.into();
        let provider_key = ProviderId::new(provider_id.clone())?;
        validate_identifier(&client_id, 512)?;
        if client_secret.is_empty() {
            return Err(AuthError::invalid_input());
        }
        validate_issuer(&issuer)?;
        validate_redirect_uri(&redirect_uri)?;
        if scopes.len() > 32
            || scopes.iter().any(|scope| {
                scope.is_empty() || scope.len() > 128 || scope.chars().any(char::is_control)
            })
        {
            return Err(AuthError::invalid_input());
        }
        let mut advertised_scopes = scopes.clone();
        if !advertised_scopes.iter().any(|scope| scope == "openid") {
            advertised_scopes.insert(0, "openid".to_owned());
        }
        let descriptor = ProviderDescriptor::new(
            provider_key,
            ProviderProtocol::Oidc,
            ProviderCapabilities {
                pkce_s256: CapabilitySupport::Required,
                refresh_tokens: CapabilitySupport::Conditional,
                token_revocation: CapabilitySupport::Conditional,
                rp_initiated_logout: CapabilitySupport::Conditional,
                security_events: CapabilitySupport::Conditional,
                response_modes: vec![ProviderResponseMode::Query],
            },
            advertised_scopes,
        )?;
        Ok(Self {
            provider_id,
            issuer,
            client_id,
            client_secret,
            redirect_uri,
            scopes,
            descriptor,
            microsoft_policy: None,
        })
    }

    /// Creates the canonical Google OpenID Connect profile.
    pub fn google(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::new(
            "google",
            "https://accounts.google.com",
            client_id,
            client_secret,
            redirect_uri,
            vec!["email".to_owned(), "profile".to_owned()],
        )
        .map(|config| config.with_built_in(BuiltInProvider::Google))
    }

    /// Creates the Microsoft consumer profile used for personal/Hotmail accounts.
    ///
    /// Microsoft publishes the fixed consumer-tenant UUID as the canonical
    /// issuer, so strict discovery must use that value instead of its
    /// human-friendly `consumers` authority alias.
    pub fn microsoft_consumers(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::new(
            "microsoft",
            format!("https://login.microsoftonline.com/{MICROSOFT_PERSONAL_TENANT}/v2.0"),
            client_id,
            client_secret,
            redirect_uri,
            vec!["email".to_owned(), "profile".to_owned()],
        )
        .map(|config| {
            config
                .with_built_in(BuiltInProvider::Microsoft)
                .with_microsoft_policy(MicrosoftTenantPolicy::Pinned)
        })
    }

    /// Creates a Microsoft profile pinned to one Entra tenant identifier.
    pub fn microsoft_tenant(
        tenant_id: &str,
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, AuthError> {
        if !is_microsoft_tenant_id(tenant_id) {
            return Err(AuthError::invalid_input());
        }
        Self::new(
            "microsoft",
            format!("https://login.microsoftonline.com/{tenant_id}/v2.0"),
            client_id,
            client_secret,
            redirect_uri,
            vec!["email".to_owned(), "profile".to_owned()],
        )
        .map(|config| {
            config
                .with_built_in(BuiltInProvider::Microsoft)
                .with_microsoft_policy(MicrosoftTenantPolicy::Pinned)
        })
    }

    /// Creates the Microsoft work-and-school profile.
    ///
    /// Discovery for `organizations` publishes a `{tenantid}` issuer template.
    /// Sign-in accepts only tokens whose `iss` is `https://login.microsoftonline.com/{tid}/v2.0`
    /// and whose `tid` is not the personal-account tenant.
    pub fn microsoft_organizations(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::new(
            "microsoft",
            "https://login.microsoftonline.com/organizations/v2.0",
            client_id,
            client_secret,
            redirect_uri,
            vec!["email".to_owned(), "profile".to_owned()],
        )
        .map(|config| {
            config
                .with_built_in(BuiltInProvider::Microsoft)
                .with_microsoft_policy(MicrosoftTenantPolicy::Organizations)
        })
    }

    /// Creates the opt-in Microsoft profile that accepts every Entra tenant.
    ///
    /// This includes personal accounts. Callers that want one tenant, or only
    /// work accounts, should use [`Self::microsoft_tenant`] or
    /// [`Self::microsoft_organizations`] instead.
    pub fn microsoft_common(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::new(
            "microsoft",
            "https://login.microsoftonline.com/common/v2.0",
            client_id,
            client_secret,
            redirect_uri,
            vec!["email".to_owned(), "profile".to_owned()],
        )
        .map(|config| {
            config
                .with_built_in(BuiltInProvider::Microsoft)
                .with_microsoft_policy(MicrosoftTenantPolicy::Common)
        })
    }

    /// Creates the Sign in with Apple profile using a host-generated client-secret JWT.
    pub fn apple(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::new(
            "apple",
            "https://appleid.apple.com",
            client_id,
            client_secret,
            redirect_uri,
            vec!["email".to_owned(), "name".to_owned()],
        )
        .map(|config| config.with_built_in(BuiltInProvider::Apple))
    }

    /// Creates the current LinkedIn OpenID Connect profile.
    pub fn linkedin(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, AuthError> {
        Self::new(
            "linkedin",
            "https://www.linkedin.com",
            client_id,
            client_secret,
            redirect_uri,
            vec!["profile".to_owned(), "email".to_owned()],
        )
        .map(|config| config.with_built_in(BuiltInProvider::LinkedIn))
    }

    /// Returns the immutable protocol and capability description.
    #[must_use]
    pub const fn descriptor(&self) -> &ProviderDescriptor {
        &self.descriptor
    }

    fn with_built_in(mut self, provider: BuiltInProvider) -> Self {
        self.descriptor = built_in_provider(provider);
        self
    }

    fn with_microsoft_policy(mut self, policy: MicrosoftTenantPolicy) -> Self {
        self.microsoft_policy = Some(policy);
        self
    }
}

/// OIDC adapter backed by discovered metadata and a redirect-disabled Rustls client.
///
/// The provider's signing keys (JWKS) are cached for the `max-age` the
/// provider sends, clamped to 5 minutes .. 24 hours (1 hour without one).
/// An ID token signed with an unknown `kid` triggers a refetch, at most once
/// every 5 minutes. A failed refetch keeps the last good keys.
pub struct OidcProvider {
    config: OidcProviderConfig,
    /// Discovery metadata. Its own key set is left empty: verification
    /// always takes the keys from `keys`.
    metadata: CoreProviderMetadata,
    http: reqwest::Client,
    keys: KeyCache,
}

impl OidcProvider {
    /// Discovers and validates provider metadata before accepting login traffic.
    pub async fn discover(config: OidcProviderConfig) -> Result<Self, AuthError> {
        let http = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| dependency_unavailable())?;
        let issuer =
            IssuerUrl::new(config.issuer.clone()).map_err(|_| AuthError::invalid_input())?;
        let with_issuers = config
            .microsoft_policy
            .is_some_and(MicrosoftTenantPolicy::matches_many_issuers);
        let (metadata, fetched) = if with_issuers {
            discover_microsoft_template(&http, &config.issuer).await?
        } else {
            let metadata = CoreProviderMetadata::discover_async(issuer, &http)
                .await
                .map_err(|_| dependency_unavailable())?;
            // The discovery client does not expose the JWKS response headers.
            let fetched = FetchedKeys {
                keys: SigningKeys {
                    jwks: metadata.jwks().clone(),
                    key_issuers: BTreeMap::new(),
                },
                max_age: None,
            };
            (metadata, fetched)
        };
        let source = HttpKeySource {
            http: http.clone(),
            url: metadata.jwks_uri().to_string(),
            with_issuers,
        };
        Ok(Self {
            config,
            metadata: metadata.set_jwks(CoreJsonWebKeySet::new(Vec::new())),
            http,
            keys: KeyCache::new(Box::new(source), fetched, Arc::new(Instant::now)),
        })
    }
}

/// Signing keys published by the provider, as last fetched.
struct SigningKeys {
    jwks: CoreJsonWebKeySet,
    /// `kid` to the `issuer` published on that Microsoft JWKS key.
    ///
    /// Empty unless the profile accepts more than one tenant. Microsoft requires
    /// the signing key's issuer to match the token `iss`, expanding `{tenantid}`
    /// with `tid` when the key issuer is a template.
    key_issuers: BTreeMap<String, String>,
}

impl SigningKeys {
    fn has_kid(&self, kid: &str) -> bool {
        self.jwks
            .keys()
            .iter()
            .any(|key| key.key_id().is_some_and(|id| id.as_str() == kid))
    }
}

/// A fetched key set and the `max-age` the provider sent with it.
struct FetchedKeys {
    keys: SigningKeys,
    max_age: Option<Duration>,
}

/// Where fresh signing keys come from.
#[async_trait]
trait KeySource: Send + Sync {
    /// The current key set, or a short failure kind safe to log.
    async fn fetch(&self) -> Result<FetchedKeys, &'static str>;
}

/// The provider's `jwks_uri`, read with the provider's HTTP client.
struct HttpKeySource {
    http: reqwest::Client,
    url: String,
    with_issuers: bool,
}

#[async_trait]
impl KeySource for HttpKeySource {
    async fn fetch(&self) -> Result<FetchedKeys, &'static str> {
        fetch_signing_keys(&self.http, &self.url, self.with_issuers).await
    }
}

async fn fetch_signing_keys(
    http: &reqwest::Client,
    url: &str,
    with_issuers: bool,
) -> Result<FetchedKeys, &'static str> {
    let mut response = http.get(url).send().await.map_err(|_| "unreachable")?;
    if !response.status().is_success() {
        return Err("http_status");
    }
    let max_age = cache_max_age(
        response
            .headers()
            .get_all(reqwest::header::CACHE_CONTROL)
            .iter()
            .filter_map(|value| value.to_str().ok()),
    );
    let body = read_limited(&mut response)
        .await
        .map_err(|_| "unreadable_body")?;
    let keys = parse_signing_keys(&body, with_issuers).map_err(|_| "invalid_jwks")?;
    Ok(FetchedKeys { keys, max_age })
}

/// Parses a JWKS document. A set with no usable key is refused, so a
/// broken response can never replace working keys.
fn parse_signing_keys(body: &[u8], with_issuers: bool) -> Result<SigningKeys, AuthError> {
    let document: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| dependency_unavailable())?;
    let key_issuers = if with_issuers {
        microsoft_signing_key_issuers(&document)?
    } else {
        BTreeMap::new()
    };
    let jwks: CoreJsonWebKeySet =
        serde_json::from_value(document).map_err(|_| dependency_unavailable())?;
    if jwks.keys().is_empty() {
        return Err(dependency_unavailable());
    }
    Ok(SigningKeys { jwks, key_issuers })
}

/// The `max-age` directive of `Cache-Control` header values, if any.
fn cache_max_age<'a>(values: impl IntoIterator<Item = &'a str>) -> Option<Duration> {
    values
        .into_iter()
        .flat_map(|value| value.split(','))
        .find_map(|directive| {
            let (name, seconds) = directive.trim().split_once('=')?;
            if !name.trim().eq_ignore_ascii_case("max-age") {
                return None;
            }
            seconds
                .trim()
                .trim_matches('"')
                .parse::<u64>()
                .ok()
                .map(Duration::from_secs)
        })
}

fn key_ttl(max_age: Option<Duration>) -> Duration {
    max_age.map_or(DEFAULT_JWKS_TTL, |age| {
        age.clamp(MIN_JWKS_TTL, MAX_JWKS_TTL)
    })
}

/// Thread-safe JWKS cache shared by every login on one provider.
struct KeyCache {
    source: Box<dyn KeySource>,
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
    state: Mutex<KeyState>,
}

struct KeyState {
    keys: Arc<SigningKeys>,
    fresh_until: Instant,
    /// When the last fetch started, successful or not.
    last_fetch: Option<Instant>,
}

impl KeyCache {
    fn new(
        source: Box<dyn KeySource>,
        initial: FetchedKeys,
        now: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        let fresh_until = now() + key_ttl(initial.max_age);
        Self {
            source,
            now,
            state: Mutex::new(KeyState {
                keys: Arc::new(initial.keys),
                fresh_until,
                last_fetch: None,
            }),
        }
    }

    /// Keys to verify a token whose header names `kid`. Refetches when the
    /// cache expired or `kid` is unknown, at most once per
    /// [`MIN_JWKS_REFETCH`]; concurrent callers keep using the cached keys
    /// meanwhile. A failed fetch keeps the last good keys for at most
    /// [`MAX_JWKS_STALE`] after they expired, then fails closed.
    async fn keys_for(
        &self,
        kid: Option<&str>,
        provider_id: &str,
    ) -> Result<Arc<SigningKeys>, AuthError> {
        let now = (self.now)();
        let (cached, too_old, fetch) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let stale = now >= state.fresh_until;
            let unknown = kid.is_some_and(|kid| !state.keys.has_kid(kid));
            let allowed = state
                .last_fetch
                .is_none_or(|at| now.saturating_duration_since(at) >= MIN_JWKS_REFETCH);
            let fetch = (stale || unknown) && allowed;
            if fetch {
                state.last_fetch = Some(now);
            }
            let too_old = state
                .fresh_until
                .checked_add(MAX_JWKS_STALE)
                .is_none_or(|limit| now >= limit);
            (Arc::clone(&state.keys), too_old, fetch)
        };
        if fetch {
            match self.source.fetch().await {
                Ok(fetched) => {
                    let keys = Arc::new(fetched.keys);
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.keys = Arc::clone(&keys);
                    state.fresh_until = (self.now)() + key_ttl(fetched.max_age);
                    return Ok(keys);
                }
                Err(reason) => {
                    tracing::warn!(
                        provider = provider_id,
                        reason,
                        "OIDC JWKS refresh failed; keeping the last good keys"
                    );
                }
            }
        }
        if too_old {
            tracing::warn!(
                provider = provider_id,
                "OIDC JWKS expired over a day ago; refusing ID tokens until a refresh succeeds"
            );
            return Err(AuthError::dependency_unavailable());
        }
        Ok(cached)
    }
}

#[async_trait]
impl ProviderAdapter for OidcProvider {
    fn provider_id(&self) -> &str {
        &self.config.provider_id
    }

    fn authorization_url(&self, request: ProviderAuthorizationRequest) -> Result<Url, AuthError> {
        validate_opaque_flow_value(&request.state)?;
        validate_opaque_flow_value(&request.nonce)?;
        validate_pkce_verifier(&request.pkce_verifier)?;
        let client = CoreClient::from_provider_metadata(
            self.metadata.clone(),
            ClientId::new(self.config.client_id.clone()),
            Some(ClientSecret::new(
                self.config.client_secret.expose_secret().to_owned(),
            )),
        )
        .set_redirect_uri(
            RedirectUrl::new(self.config.redirect_uri.clone())
                .map_err(|_| AuthError::invalid_input())?,
        );
        let verifier = PkceCodeVerifier::new(request.pkce_verifier.expose_secret().to_owned());
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        let state = request.state.expose_secret().to_owned();
        let nonce = request.nonce.expose_secret().to_owned();
        let mut authorization = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(state),
                move || Nonce::new(nonce),
            )
            .set_pkce_challenge(challenge);
        for scope in &self.config.scopes {
            if scope == "openid" {
                continue;
            }
            authorization = authorization.add_scope(Scope::new(scope.clone()));
        }
        let response_modes = self
            .config
            .descriptor
            .capabilities()
            .response_modes
            .as_slice();
        if response_modes.contains(&ProviderResponseMode::FormPost)
            && !response_modes.contains(&ProviderResponseMode::Query)
        {
            authorization = authorization.add_extra_param("response_mode", "form_post");
        }
        let (url, _, _) = authorization.url();
        Ok(url)
    }

    async fn exchange_code(
        &self,
        request: ProviderCodeExchange,
    ) -> Result<VerifiedFederatedClaims, AuthError> {
        if request.code.is_empty() {
            return Err(invalid_provider_response());
        }
        validate_opaque_flow_value(&request.nonce).map_err(|_| invalid_provider_response())?;
        validate_pkce_verifier(&request.pkce_verifier).map_err(|_| invalid_provider_response())?;
        let client = CoreClient::from_provider_metadata(
            self.metadata.clone(),
            ClientId::new(self.config.client_id.clone()),
            Some(ClientSecret::new(
                self.config.client_secret.expose_secret().to_owned(),
            )),
        )
        .set_redirect_uri(
            RedirectUrl::new(self.config.redirect_uri.clone())
                .map_err(|_| AuthError::invalid_input())?,
        );
        let response = client
            .exchange_code(AuthorizationCode::new(
                request.code.expose_secret().to_owned(),
            ))
            .map_err(|_| dependency_unavailable())?
            .set_pkce_verifier(PkceCodeVerifier::new(
                request.pkce_verifier.expose_secret().to_owned(),
            ))
            .request_async(&self.http)
            .await
            .map_err(|_| dependency_unavailable())?;
        let id_token = response.id_token().ok_or_else(invalid_provider_response)?;
        self.verify_id_token(
            id_token,
            request.nonce.expose_secret(),
            response.access_token(),
        )
        .await
    }
}

impl OidcProvider {
    /// Verifies an ID token against the cached signing keys, refreshed
    /// first when they expired or do not contain the token's `kid`.
    async fn verify_id_token(
        &self,
        id_token: &CoreIdToken,
        nonce: &str,
        access_token: &AccessToken,
    ) -> Result<VerifiedFederatedClaims, AuthError> {
        let kid = jwt_header_kid(&id_token.to_string());
        let keys = self
            .keys
            .keys_for(kid.as_deref(), &self.config.provider_id)
            .await?;
        self.verified_claims_from_id_token(&keys, id_token, nonce, access_token)
    }

    fn verified_claims_from_id_token(
        &self,
        keys: &SigningKeys,
        id_token: &CoreIdToken,
        nonce: &str,
        access_token: &AccessToken,
    ) -> Result<VerifiedFederatedClaims, AuthError> {
        let client = CoreClient::from_provider_metadata(
            self.metadata.clone().set_jwks(keys.jwks.clone()),
            ClientId::new(self.config.client_id.clone()),
            Some(ClientSecret::new(
                self.config.client_secret.expose_secret().to_owned(),
            )),
        );
        let mut verifier = client.id_token_verifier();
        if self
            .config
            .microsoft_policy
            .is_some_and(MicrosoftTenantPolicy::matches_many_issuers)
        {
            verifier = verifier.require_issuer_match(false);
        }
        let compact = id_token.to_string();
        let claims = id_token
            .claims(&verifier, &Nonce::new(nonce.to_owned()))
            .map_err(|_| invalid_provider_response())?;
        if let Some(expected_hash) = claims.access_token_hash() {
            let actual_hash = AccessTokenHash::from_token(
                access_token,
                id_token
                    .signing_alg()
                    .map_err(|_| invalid_provider_response())?,
                id_token
                    .signing_key(&verifier)
                    .map_err(|_| invalid_provider_response())?,
            )
            .map_err(|_| invalid_provider_response())?;
            if actual_hash != *expected_hash {
                return Err(invalid_provider_response());
            }
        }
        if let Some(policy) = self.config.microsoft_policy {
            let tid = jwt_string_claim(&compact, "tid")?.ok_or_else(invalid_provider_response)?;
            if !microsoft_claims_allowed(
                policy,
                claims.issuer().as_str(),
                &tid,
                &self.config.issuer,
            ) {
                return Err(invalid_provider_response());
            }
            if policy.matches_many_issuers()
                && !signing_key_matches_tenant(
                    keys,
                    id_token,
                    &verifier,
                    claims.issuer().as_str(),
                    &tid,
                )?
            {
                return Err(invalid_provider_response());
            }
        }
        let email = claims.email().map(|email| email.as_str().to_owned());
        let provider_verified = claims.email_verified().unwrap_or(false);
        map_oidc_claims(OidcClaims {
            provider_id: self.config.provider_id.clone(),
            issuer: claims.issuer().as_str().to_owned(),
            subject: claims.subject().as_str().to_owned(),
            email_evidence: email_evidence_grade(
                &self.config.provider_id,
                claims.issuer().as_str(),
                email.as_deref(),
                provider_verified,
            ),
            email,
        })
    }
}

fn signing_key_matches_tenant(
    keys: &SigningKeys,
    id_token: &CoreIdToken,
    verifier: &openidconnect::IdTokenVerifier<CoreJsonWebKey>,
    token_issuer: &str,
    tid: &str,
) -> Result<bool, AuthError> {
    let key = id_token
        .signing_key(verifier)
        .map_err(|_| invalid_provider_response())?;
    let kid = key
        .key_id()
        .map(|kid| kid.as_str().to_owned())
        .ok_or_else(invalid_provider_response)?;
    let Some(key_issuer) = keys.key_issuers.get(&kid) else {
        return Ok(false);
    };
    Ok(microsoft_signing_key_issuer_matches(
        key_issuer,
        token_issuer,
        tid,
    ))
}

/// The `kid` of a compact JWT's header, if it has one.
fn jwt_header_kid(compact: &str) -> Option<String> {
    let header = compact.split('.').next()?;
    let bytes = decode_base64url(header).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.get("kid")?.as_str().map(str::to_owned)
}

async fn discover_microsoft_template(
    http: &reqwest::Client,
    authority: &str,
) -> Result<(CoreProviderMetadata, FetchedKeys), AuthError> {
    if !is_microsoft_multi_authority(authority) {
        return Err(AuthError::invalid_input());
    }
    let discovery_url = format!("{authority}/.well-known/openid-configuration");
    let mut response = http
        .get(&discovery_url)
        .send()
        .await
        .map_err(|_| dependency_unavailable())?;
    if !response.status().is_success() {
        return Err(dependency_unavailable());
    }
    let body = read_limited(&mut response).await?;
    let metadata = microsoft_template_metadata(&body, authority)?;
    let fetched = fetch_signing_keys(http, &metadata.jwks_uri().to_string(), true)
        .await
        .map_err(|_| dependency_unavailable())?;
    Ok((metadata, fetched))
}

fn microsoft_template_metadata(
    body: &[u8],
    authority: &str,
) -> Result<CoreProviderMetadata, AuthError> {
    let mut document: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| dependency_unavailable())?;
    let issuer = document
        .get("issuer")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(dependency_unavailable)?;
    if issuer != MICROSOFT_TEMPLATE_ISSUER {
        return Err(dependency_unavailable());
    }
    for key in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
        let endpoint = document
            .get(key)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(dependency_unavailable)?;
        if !microsoft_https_endpoint(endpoint) {
            return Err(dependency_unavailable());
        }
    }
    document["issuer"] = serde_json::Value::String(authority.to_owned());
    serde_json::from_value(document).map_err(|_| dependency_unavailable())
}

fn is_microsoft_multi_authority(authority: &str) -> bool {
    authority == "https://login.microsoftonline.com/organizations/v2.0"
        || authority == "https://login.microsoftonline.com/common/v2.0"
}

fn microsoft_https_endpoint(value: &str) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.host_str() == Some("login.microsoftonline.com")
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

fn microsoft_signing_key_issuer_matches(key_issuer: &str, token_issuer: &str, tid: &str) -> bool {
    let expected = if key_issuer == MICROSOFT_TEMPLATE_ISSUER {
        format!("https://login.microsoftonline.com/{tid}/v2.0")
    } else {
        key_issuer.to_owned()
    };
    token_issuer.eq_ignore_ascii_case(&expected)
}

fn microsoft_signing_key_issuers(
    document: &serde_json::Value,
) -> Result<BTreeMap<String, String>, AuthError> {
    let keys = document
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(dependency_unavailable)?;
    let mut issuers = BTreeMap::new();
    for key in keys {
        let kid = key
            .get("kid")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(dependency_unavailable)?;
        let issuer = key
            .get("issuer")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(dependency_unavailable)?;
        if !valid_microsoft_key_issuer(issuer)
            || issuers.insert(kid.to_owned(), issuer.to_owned()).is_some()
        {
            return Err(dependency_unavailable());
        }
    }
    if issuers.is_empty() {
        return Err(dependency_unavailable());
    }
    Ok(issuers)
}

fn valid_microsoft_key_issuer(issuer: &str) -> bool {
    if issuer == MICROSOFT_TEMPLATE_ISSUER {
        return true;
    }
    let Some(tenant) = issuer
        .strip_prefix("https://login.microsoftonline.com/")
        .and_then(|rest| rest.strip_suffix("/v2.0"))
    else {
        return false;
    };
    !tenant.contains('/') && is_microsoft_tenant_id(tenant)
}

fn microsoft_claims_allowed(
    policy: MicrosoftTenantPolicy,
    issuer: &str,
    tid: &str,
    configured_issuer: &str,
) -> bool {
    if !is_microsoft_tenant_id(tid) || !issuer_matches_tid(issuer, tid) {
        return false;
    }
    match policy {
        MicrosoftTenantPolicy::Pinned => issuer.eq_ignore_ascii_case(configured_issuer),
        MicrosoftTenantPolicy::Organizations => {
            !tid.eq_ignore_ascii_case(MICROSOFT_PERSONAL_TENANT)
        }
        MicrosoftTenantPolicy::Common => true,
    }
}

fn issuer_matches_tid(issuer: &str, tid: &str) -> bool {
    let expected = format!("https://login.microsoftonline.com/{tid}/v2.0");
    issuer.eq_ignore_ascii_case(&expected)
}

fn jwt_string_claim(compact: &str, name: &str) -> Result<Option<String>, AuthError> {
    let mut parts = compact.split('.');
    let _header = parts.next().ok_or_else(invalid_provider_response)?;
    let payload = parts.next().ok_or_else(invalid_provider_response)?;
    let _signature = parts.next().ok_or_else(invalid_provider_response)?;
    if parts.next().is_some() {
        return Err(invalid_provider_response());
    }
    let bytes = decode_base64url(payload).map_err(|_| invalid_provider_response())?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| invalid_provider_response())?;
    match value.get(name) {
        Some(serde_json::Value::String(claim)) => Ok(Some(claim.clone())),
        Some(_) => Err(invalid_provider_response()),
        None => Ok(None),
    }
}

fn decode_base64url(input: &str) -> Result<Vec<u8>, ()> {
    fn value(byte: u8) -> Result<u8, ()> {
        match byte {
            b'A'..=b'Z' => Ok(byte - b'A'),
            b'a'..=b'z' => Ok(byte - b'a' + 26),
            b'0'..=b'9' => Ok(byte - b'0' + 52),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(()),
        }
    }
    if input.is_empty() || !input.is_ascii() {
        return Err(());
    }
    let mut output = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for byte in input.bytes() {
        buffer = (buffer << 6) | u32::from(value(byte)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(output)
}

async fn read_limited(response: &mut reqwest::Response) -> Result<Vec<u8>, AuthError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_DISCOVERY_BYTES as u64)
    {
        return Err(dependency_unavailable());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| dependency_unavailable())?
    {
        if body.len().saturating_add(chunk.len()) > MAX_DISCOVERY_BYTES {
            return Err(dependency_unavailable());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Grades the provider email claim. Only `Authoritative` may register a new
/// user or select a link candidate; unknown subjects with weaker evidence
/// continue through explicit local verification.
///
/// Google: https://developers.google.com/identity/gsi/web/reference/html-reference
/// Microsoft: https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference
fn email_evidence_grade(
    provider_id: &str,
    issuer: &str,
    email: Option<&str>,
    verified: bool,
) -> EmailEvidenceGrade {
    if !verified || email.is_none() {
        return EmailEvidenceGrade::Hint;
    }
    match provider_id {
        // Google's hosted-domain (`hd`) claim is not projected by the current
        // generic OIDC client, so Workspace and external addresses stay
        // provider-verified until that claim is validated explicitly.
        "google" => {
            if issuer == "https://accounts.google.com"
                && email.is_some_and(|value| {
                    value
                        .rsplit_once('@')
                        .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case("gmail.com"))
                })
            {
                EmailEvidenceGrade::Authoritative
            } else {
                EmailEvidenceGrade::ProviderVerified
            }
        }
        // Microsoft's email claim is mutable and not guaranteed to be correct.
        "microsoft" => EmailEvidenceGrade::ProviderVerified,
        _ => EmailEvidenceGrade::Authoritative,
    }
}

fn validate_identifier(value: &str, max: usize) -> Result<(), AuthError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(AuthError::invalid_input());
    }
    Ok(())
}

fn is_microsoft_tenant_id(value: &str) -> bool {
    let mut parts = value.split('-');
    [8, 4, 4, 4, 12].into_iter().all(|width| {
        parts.next().is_some_and(|part| {
            part.len() == width && part.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    }) && parts.next().is_none()
}

fn validate_issuer(value: &str) -> Result<(), AuthError> {
    let issuer = Url::parse(value).map_err(|_| AuthError::invalid_input())?;
    if issuer.scheme() != "https"
        || issuer.host_str().is_none()
        || !issuer.username().is_empty()
        || issuer.password().is_some()
        || issuer.query().is_some()
        || issuer.fragment().is_some()
    {
        return Err(AuthError::invalid_input());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{Canned, bind_loopback, serve};
    use sdk_auth_error::ErrorCode;
    use url::Url;

    /// A broken fixture fails its test by name instead of panicking.
    fn fixture<E>(what: &'static str) -> impl FnOnce(E) -> AuthError {
        move |_| AuthError::new(ErrorCode::Internal, what, false)
    }

    #[test]
    fn compact_jwt_claims_are_read_strictly() -> Result<(), AuthError> {
        // `{}` . `{"tid":"tenant","n":1}` . opaque signature
        let token = "e30.eyJ0aWQiOiJ0ZW5hbnQiLCJuIjoxfQ.c2ln";
        assert_eq!(jwt_string_claim(token, "tid")?, Some("tenant".to_owned()));
        assert_eq!(jwt_string_claim(token, "absent")?, None);
        // A number is never coerced into a tenant id.
        assert!(jwt_string_claim(token, "n").is_err());
        assert!(jwt_string_claim(&format!("{token}.extra"), "tid").is_err());
        assert!(jwt_string_claim("e30..c2ln", "tid").is_err());
        assert_eq!(decode_base64url("-_8"), Ok(vec![0xFB, 0xFF]));
        for foreign in ["ab+c", "ab/c", "abc=", "", "é"] {
            assert!(decode_base64url(foreign).is_err(), "{foreign:?}");
        }
        Ok(())
    }

    #[test]
    fn microsoft_key_metadata_is_refused_unless_tenant_scoped_and_unique() {
        let personal =
            "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
        for keys in [
            serde_json::json!([]),
            serde_json::json!([{"kid": "a", "issuer": "https://evil.example/v2.0"}]),
            serde_json::json!([{"kid": "a", "issuer": "https://login.microsoftonline.com/common/v2.0"}]),
            serde_json::json!([{"kid": "a", "issuer": personal}, {"kid": "a", "issuer": personal}]),
        ] {
            let document = serde_json::json!({ "keys": keys });
            assert!(
                microsoft_signing_key_issuers(&document).is_err(),
                "{document}"
            );
        }
        assert!(!valid_microsoft_key_issuer(
            "https://login.microsoftonline.com/a/b/v2.0"
        ));
        assert!(!microsoft_https_endpoint("not a url"));
        assert!(!microsoft_https_endpoint(
            "http://login.microsoftonline.com/common/oauth2/v2.0/token"
        ));
        assert!(!microsoft_https_endpoint(
            "https://login.microsoftonline.com/common/oauth2/v2.0/token?x=1"
        ));
        assert!(microsoft_https_endpoint(
            "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        ));
        // Only the two multi-tenant authorities use template discovery.
        assert!(is_microsoft_multi_authority(
            "https://login.microsoftonline.com/common/v2.0"
        ));
        assert!(!is_microsoft_multi_authority(
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
        ));
    }

    /// An offline custom provider. Each `?` shares its line with executed
    /// code, so the fixture adds no unreachable lines to the report.
    fn corp_provider(requested: &[&str]) -> Result<OidcProvider, AuthError> {
        let scopes = requested.iter().map(|scope| (*scope).to_owned()).collect();
        let (issuer, secret) = ("https://id.example.com", SecretString::new("corp-secret"));
        let redirect = "https://app.example.com/auth/corp/callback";
        let config = OidcProviderConfig::new("corp", issuer, "corp", secret, redirect, scopes)?;
        offline_provider(config)
    }

    #[test]
    fn an_explicit_openid_scope_is_sent_once() -> Result<(), AuthError> {
        let provider = corp_provider(&["openid", "email"])?;
        assert_eq!(provider.provider_id(), "corp");
        let request = ProviderAuthorizationRequest {
            state: SecretString::new("state-state-state-state-state-state-state-state"),
            nonce: SecretString::new("nonce-nonce-nonce-nonce-nonce-nonce-nonce"),
            pkce_verifier: SecretString::new("verifier-verifier-verifier-verifier-verifier-1234"),
        };
        let scopes = scope_values(&provider.authorization_url(request)?);
        assert_eq!(scopes.iter().filter(|scope| *scope == "openid").count(), 1);
        assert!(scopes.iter().any(|scope| scope == "email"));
        Ok(())
    }

    /// Polls a future once. The refusals below return before any I/O, so no
    /// runtime and no network are involved.
    fn poll_once<F: std::future::Future>(future: F) -> std::task::Poll<F::Output> {
        let future = std::pin::pin!(future);
        future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    }

    #[test]
    fn malformed_callback_values_are_refused_before_the_token_request() -> Result<(), AuthError> {
        let provider = corp_provider(&[])?;
        let good_nonce = "nonce-nonce-nonce-nonce-nonce-nonce-nonce";
        let good_verifier = "verifier-verifier-verifier-verifier-verifier-1234";
        for (code, nonce, verifier) in [
            ("", good_nonce, good_verifier),
            ("authorization-code", "short-nonce", good_verifier),
            ("authorization-code", good_nonce, "short-verifier"),
        ] {
            let outcome = poll_once(provider.exchange_code(ProviderCodeExchange {
                code: SecretString::new(code),
                nonce: SecretString::new(nonce),
                pkce_verifier: SecretString::new(verifier),
            }));
            assert_eq!(
                outcome.map(|result| result.err().map(|error| error.code())),
                std::task::Poll::Ready(Some(ErrorCode::TokenInvalid)),
                "{code:?} / {nonce:?} / {verifier:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn provider_email_claim_is_not_always_registration_evidence() {
        use EmailEvidenceGrade::{Authoritative, Hint, ProviderVerified};
        let google = "https://accounts.google.com";
        assert_eq!(
            email_evidence_grade("google", google, Some("person@Gmail.COM"), true),
            Authoritative
        );
        assert_eq!(
            email_evidence_grade("google", google, Some("person@example.com"), true),
            ProviderVerified
        );
        assert_eq!(
            email_evidence_grade("google", google, Some("person@example.com"), false),
            Hint
        );
        assert_eq!(
            email_evidence_grade(
                "microsoft",
                "https://login.microsoftonline.com/tenant/v2.0",
                Some("person@hotmail.com"),
                true,
            ),
            ProviderVerified
        );
        assert_eq!(email_evidence_grade("google", google, None, true), Hint);
        assert_eq!(
            email_evidence_grade(
                "google",
                "https://other.example.com",
                Some("person@gmail.com"),
                true,
            ),
            ProviderVerified
        );
        assert_eq!(
            email_evidence_grade(
                "github",
                "https://github.com",
                Some("person@example.com"),
                true
            ),
            Authoritative
        );
        assert!(!ProviderVerified.permits_registration());
        assert!(!Hint.permits_registration());
        assert!(Authoritative.permits_registration());
    }

    #[test]
    fn microsoft_consumers_uses_the_canonical_personal_accounts_issuer() -> Result<(), AuthError> {
        let config = OidcProviderConfig::microsoft_consumers(
            "client-id",
            SecretString::new("client-secret"),
            "https://app.example.com/auth/microsoft/callback",
        )?;
        assert_eq!(
            config.issuer,
            "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
        );
        assert_eq!(
            config.descriptor().default_scopes(),
            ["openid", "email", "profile"]
        );
        Ok(())
    }

    #[test]
    fn microsoft_tenant_rejects_aliases_and_non_uuids() {
        for tenant_id in [
            "consumers",
            "organizations",
            "common",
            "------------------------------------",
            "11111111222233334444555555555555",
            "11111111-2222-3333-4444-55555555555",
        ] {
            let error = OidcProviderConfig::microsoft_tenant(
                tenant_id,
                "client-id",
                SecretString::new("client-secret"),
                "https://app.example.com/auth/microsoft/callback",
            )
            .err();
            assert!(error.is_some(), "{tenant_id} must be rejected");
        }
    }

    #[test]
    fn microsoft_tenant_pins_the_requested_issuer() -> Result<(), AuthError> {
        let tenant_id = "11111111-2222-3333-4444-555555555555";
        let config = OidcProviderConfig::microsoft_tenant(
            tenant_id,
            "client-id",
            SecretString::new("client-secret"),
            "https://app.example.com/auth/microsoft/callback",
        )?;
        assert_eq!(
            config.issuer,
            format!("https://login.microsoftonline.com/{tenant_id}/v2.0")
        );
        Ok(())
    }

    #[test]
    fn authorization_urls_bind_state_nonce_and_pkce_without_forcing_form_post()
    -> Result<(), AuthError> {
        let state = "state-state-state-state-state-state-state-state";
        let nonce = "nonce-nonce-nonce-nonce-nonce-nonce-nonce";
        let verifier = "verifier-verifier-verifier-verifier-verifier-1234";
        let request = || ProviderAuthorizationRequest {
            state: SecretString::new(state),
            nonce: SecretString::new(nonce),
            pkce_verifier: SecretString::new(verifier),
        };

        let google = offline_provider(OidcProviderConfig::google(
            "google-client",
            SecretString::new("google-secret"),
            "https://app.example.com/auth/google/callback",
        )?)?;
        let google_url = google.authorization_url(request())?;
        assert_query(&google_url, "state", state);
        assert_query(&google_url, "nonce", nonce);
        assert_query(&google_url, "code_challenge_method", "S256");
        assert!(
            google_url
                .query_pairs()
                .any(|(key, _)| key == "code_challenge")
        );
        assert!(
            scope_values(&google_url)
                .iter()
                .any(|scope| scope == "openid")
        );
        assert!(!google_url.as_str().contains(verifier));
        assert!(!google_url.as_str().contains("google-secret"));
        assert!(!google_url.as_str().contains("response_mode=form_post"));

        let microsoft = offline_provider(OidcProviderConfig::microsoft_consumers(
            "microsoft-client",
            SecretString::new("microsoft-secret"),
            "https://app.example.com/auth/microsoft/callback",
        )?)?;
        let microsoft_url = microsoft.authorization_url(request())?;
        assert!(!microsoft_url.as_str().contains("response_mode=form_post"));
        assert!(
            scope_values(&microsoft_url)
                .iter()
                .any(|scope| scope == "openid")
        );

        let apple = offline_provider(OidcProviderConfig::apple(
            "apple-client",
            SecretString::new("apple-secret"),
            "https://app.example.com/auth/apple/callback",
        )?)?;
        let apple_url = apple.authorization_url(request())?;
        assert_query(&apple_url, "response_mode", "form_post");
        assert!(
            scope_values(&apple_url)
                .iter()
                .any(|scope| scope == "openid")
        );
        Ok(())
    }

    #[test]
    fn oidc_authorization_rejects_short_flow_secrets_and_invalid_pkce() -> Result<(), AuthError> {
        let provider = offline_provider(OidcProviderConfig::google(
            "google-client",
            SecretString::new("google-secret"),
            "https://app.example.com/auth/google/callback",
        )?)?;
        let state = "state-state-state-state-state-state-state-state";
        let nonce = "nonce-nonce-nonce-nonce-nonce-nonce-nonce";
        let verifier = "verifier-verifier-verifier-verifier-verifier-1234";
        for request in [
            ProviderAuthorizationRequest {
                state: SecretString::new("short-state"),
                nonce: SecretString::new(nonce),
                pkce_verifier: SecretString::new(verifier),
            },
            ProviderAuthorizationRequest {
                state: SecretString::new(state),
                nonce: SecretString::new("short-nonce"),
                pkce_verifier: SecretString::new(verifier),
            },
            ProviderAuthorizationRequest {
                state: SecretString::new(nonce),
                nonce: SecretString::new(state),
                pkce_verifier: SecretString::new("not a verifier"),
            },
        ] {
            assert!(provider.authorization_url(request).is_err());
        }
        Ok(())
    }

    fn offline_provider(config: OidcProviderConfig) -> Result<OidcProvider, AuthError> {
        let metadata = super::CoreProviderMetadata::new(
            openidconnect::IssuerUrl::new(config.issuer.clone()).map_err(fixture("issuer"))?,
            openidconnect::AuthUrl::new("https://issuer.example/authorize".to_owned())
                .map_err(fixture("auth"))?,
            openidconnect::JsonWebKeySetUrl::new("https://issuer.example/jwks".to_owned())
                .map_err(fixture("jwks"))?,
            vec![openidconnect::ResponseTypes::new(vec![
                openidconnect::core::CoreResponseType::Code,
            ])],
            vec![openidconnect::core::CoreSubjectIdentifierType::Public],
            vec![openidconnect::core::CoreJwsSigningAlgorithm::HmacSha256],
            Default::default(),
        );
        let http = openidconnect::reqwest::ClientBuilder::new()
            .redirect(openidconnect::reqwest::redirect::Policy::none())
            .build()
            .map_err(fixture("client"))?;
        Ok(OidcProvider {
            config,
            metadata,
            http,
            keys: KeyCache::new(
                Box::new(FakeKeySource(Arc::new(Mutex::new(Published::default())))),
                FetchedKeys {
                    keys: SigningKeys {
                        jwks: CoreJsonWebKeySet::new(Vec::new()),
                        key_issuers: BTreeMap::new(),
                    },
                    max_age: None,
                },
                Arc::new(Instant::now),
            ),
        })
    }

    impl OidcProvider {
        /// [`OidcProvider::verify_id_token`] on the test thread. The fake key
        /// source never suspends, so one poll finishes it.
        fn verify_now(
            &self,
            id_token: &CoreIdToken,
            nonce: &str,
            access_token: &AccessToken,
        ) -> Result<VerifiedFederatedClaims, AuthError> {
            let mut future = std::pin::pin!(self.verify_id_token(id_token, nonce, access_token));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            match future.as_mut().poll(&mut context) {
                std::task::Poll::Ready(result) => result,
                std::task::Poll::Pending => Err(AuthError::new(
                    ErrorCode::Internal,
                    "verification suspended",
                    false,
                )),
            }
        }
    }

    /// What the fake provider publishes at its `jwks_uri`.
    #[derive(Default)]
    struct Published {
        /// Response body; `None` means the provider is down.
        body: Option<Vec<u8>>,
        max_age: Option<Duration>,
        with_issuers: bool,
        fetches: usize,
    }

    struct FakeKeySource(Arc<Mutex<Published>>);

    #[async_trait]
    impl KeySource for FakeKeySource {
        async fn fetch(&self) -> Result<FetchedKeys, &'static str> {
            let mut published = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            published.fetches += 1;
            let body = published.body.as_deref().ok_or("unreachable")?;
            let keys =
                parse_signing_keys(body, published.with_issuers).map_err(|_| "invalid_jwks")?;
            Ok(FetchedKeys {
                keys,
                max_age: published.max_age,
            })
        }
    }

    /// An RS256 provider whose keys come from `published`, on a clock the
    /// test moves.
    struct Rotating {
        provider: OidcProvider,
        published: Arc<Mutex<Published>>,
        clock: Arc<Mutex<Instant>>,
    }

    impl Rotating {
        fn new(initial_max_age: Option<Duration>) -> Result<Self, AuthError> {
            let published = Arc::new(Mutex::new(Published::default()));
            let clock = Arc::new(Mutex::new(Instant::now()));
            let mut provider = rs256_provider(
                OidcProviderConfig::google(
                    "google-client",
                    SecretString::new("google-secret"),
                    "https://app.example.com/auth/google/callback",
                )?,
                "unused",
            )?;
            let now = Arc::clone(&clock);
            provider.keys = KeyCache::new(
                Box::new(FakeKeySource(Arc::clone(&published))),
                FetchedKeys {
                    keys: rs256_keys(&["tenant-key"], None)?,
                    max_age: initial_max_age,
                },
                Arc::new(move || *now.lock().unwrap_or_else(PoisonError::into_inner)),
            );
            Ok(Self {
                provider,
                published,
                clock,
            })
        }

        fn publish(&self, body: Option<Vec<u8>>, max_age: Option<Duration>) {
            let mut published = self
                .published
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            published.body = body;
            published.max_age = max_age;
        }

        fn fetches(&self) -> usize {
            self.published
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .fetches
        }

        fn advance(&self, by: Duration) {
            let mut now = self.clock.lock().unwrap_or_else(PoisonError::into_inner);
            *now += by;
        }

        /// Verifies a fresh Google-shaped token signed by `kid`.
        fn accepts(&self, kid: &str) -> Result<bool, AuthError> {
            let nonce = "nonce-nonce-nonce-nonce-nonce-nonce-nonce";
            let token = signed_rs256_with(
                kid,
                token_claims(
                    "https://accounts.google.com",
                    "google-client",
                    "stable-subject",
                    nonce,
                    None,
                )?,
            )?;
            Ok(self
                .provider
                .verify_now(
                    &token,
                    nonce,
                    &openidconnect::AccessToken::new("access-token".to_owned()),
                )
                .is_ok())
        }
    }

    /// A JWKS document with the public halves of the test keys named `kids`.
    fn jwks_body(kids: &[&str]) -> Result<Vec<u8>, AuthError> {
        let keys = rs256_keys(kids, None)?;
        serde_json::to_vec(&keys.jwks).map_err(fixture("jwks body"))
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn a_rotated_signing_key_is_fetched_once_and_accepted() -> Result<(), AuthError> {
        let rotating = Rotating::new(None)?;
        assert!(rotating.accepts("tenant-key")?);
        assert_eq!(rotating.fetches(), 0, "known kid, fresh cache: no fetch");

        rotating.publish(Some(jwks_body(&["rotated-key"])?), None);
        assert!(rotating.accepts("rotated-key")?);
        assert_eq!(rotating.fetches(), 1);
        assert!(rotating.accepts("rotated-key")?);
        assert_eq!(rotating.fetches(), 1, "the new key is cached");
        assert!(
            !rotating.accepts("tenant-key")?,
            "the retired key left the set"
        );
        assert_eq!(rotating.fetches(), 1, "and cannot force another fetch");
        Ok(())
    }

    #[test]
    fn unknown_kids_refetch_at_most_every_five_minutes() -> Result<(), AuthError> {
        let rotating = Rotating::new(None)?;
        rotating.publish(Some(jwks_body(&["tenant-key"])?), None);
        assert!(!rotating.accepts("rotated-key")?);
        assert!(!rotating.accepts("rotated-key")?);
        assert_eq!(rotating.fetches(), 1, "the second miss must not refetch");

        rotating.advance(MINUTE * 4);
        assert!(!rotating.accepts("rotated-key")?);
        assert_eq!(rotating.fetches(), 1);

        rotating.publish(Some(jwks_body(&["tenant-key", "rotated-key"])?), None);
        rotating.advance(MINUTE);
        assert!(rotating.accepts("rotated-key")?);
        assert_eq!(rotating.fetches(), 2);
        assert!(rotating.accepts("tenant-key")?);
        Ok(())
    }

    #[test]
    fn a_provider_outage_keeps_the_last_good_keys() -> Result<(), AuthError> {
        let rotating = Rotating::new(None)?;
        rotating.advance(MINUTE * 61);
        assert!(rotating.accepts("tenant-key")?, "down: old keys still work");
        assert_eq!(rotating.fetches(), 1);

        for broken in [
            br#"{"keys":[]}"#.to_vec(),
            br#"{"keys":[{"kty":"unknown","kid":"tenant-key"}]}"#.to_vec(),
            b"<html>maintenance</html>".to_vec(),
        ] {
            rotating.publish(Some(broken), Some(MINUTE * 60 * 48));
            rotating.advance(MINUTE * 5);
            assert!(rotating.accepts("tenant-key")?, "an invalid set is refused");
        }
        assert_eq!(rotating.fetches(), 4);
        Ok(())
    }

    #[test]
    fn last_good_keys_serve_at_most_a_day_after_expiring() -> Result<(), AuthError> {
        // One-hour keys, then the provider stays down.
        let rotating = Rotating::new(None)?;
        rotating.advance(MINUTE * 60 * 25 - MINUTE);
        assert!(rotating.accepts("tenant-key")?, "stale but within a day");
        rotating.advance(MINUTE);
        assert!(!rotating.accepts("tenant-key")?, "too old: fail closed");
        assert_eq!(rotating.fetches(), 1, "no extra fetch inside the throttle");

        // The provider recovers: the next allowed fetch restores sign-in.
        rotating.publish(Some(jwks_body(&["tenant-key"])?), None);
        rotating.advance(MINUTE * 5);
        assert!(rotating.accepts("tenant-key")?);
        assert_eq!(rotating.fetches(), 2);
        Ok(())
    }

    #[test]
    fn keys_are_refreshed_when_their_max_age_ends() -> Result<(), AuthError> {
        let rotating = Rotating::new(Some(MINUTE * 10))?;
        rotating.publish(Some(jwks_body(&["rotated-key"])?), Some(MINUTE * 60 * 48));
        rotating.advance(MINUTE * 9);
        assert!(rotating.accepts("tenant-key")?);
        assert_eq!(rotating.fetches(), 0);

        rotating.advance(MINUTE);
        assert!(
            !rotating.accepts("tenant-key")?,
            "expired: the new set applies"
        );
        assert_eq!(rotating.fetches(), 1);
        assert!(rotating.accepts("rotated-key")?);

        // A two-day max-age is clamped to 24 hours.
        rotating.advance(MINUTE * 60 * 24 - MINUTE);
        assert!(rotating.accepts("rotated-key")?);
        assert_eq!(rotating.fetches(), 1);
        rotating.advance(MINUTE);
        assert!(rotating.accepts("rotated-key")?);
        assert_eq!(rotating.fetches(), 2);
        Ok(())
    }

    #[test]
    fn cache_lifetime_follows_max_age_within_bounds() {
        assert_eq!(cache_max_age(["public, max-age=7200"]), Some(MINUTE * 120));
        assert_eq!(
            cache_max_age(["no-transform", "Max-Age = \"600\""]),
            Some(MINUTE * 10)
        );
        assert_eq!(cache_max_age(["s-maxage=60, private"]), None);
        assert_eq!(cache_max_age(["max-age=soon"]), None);
        assert_eq!(cache_max_age(Vec::<&str>::new()), None);
        assert_eq!(key_ttl(None), DEFAULT_JWKS_TTL);
        assert_eq!(key_ttl(Some(Duration::ZERO)), MIN_JWKS_TTL);
        assert_eq!(key_ttl(Some(MINUTE * 30)), MINUTE * 30);
        assert_eq!(key_ttl(Some(MINUTE * 60 * 48)), MAX_JWKS_TTL);
    }

    #[test]
    fn the_token_header_names_its_key() -> Result<(), AuthError> {
        let token = signed_rs256_with(
            "rotated-key",
            token_claims("https://issuer.example", "client", "subject", "nonce", None)?,
        )?;
        assert_eq!(
            jwt_header_kid(&token.to_string()).as_deref(),
            Some("rotated-key")
        );
        let unsigned = signed_token(
            "secret",
            token_claims("https://issuer.example", "client", "subject", "nonce", None)?,
        )?;
        assert_eq!(jwt_header_kid(&unsigned.to_string()), None);
        assert_eq!(jwt_header_kid("not a token"), None);
        Ok(())
    }

    #[test]
    fn an_id_token_must_match_the_access_token_it_came_with() -> Result<(), AuthError> {
        use openidconnect::core::CoreJwsSigningAlgorithm;
        let provider = rs256_provider(
            OidcProviderConfig::google(
                "google-client",
                SecretString::new("google-secret"),
                "https://app.example.com/auth/google/callback",
            )?,
            "unused",
        )?;
        let nonce = "nonce-nonce-nonce-nonce-nonce-nonce-nonce";
        let keys = rs256_keys(&["tenant-key"], None)?;
        let key = keys
            .jwks
            .keys()
            .first()
            .ok_or_else(|| AuthError::new(ErrorCode::Internal, "test key", false))?;
        let hash_of = |access: &str| {
            openidconnect::AccessTokenHash::from_token(
                &openidconnect::AccessToken::new(access.to_owned()),
                &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                key,
            )
            .map_err(fixture("access token hash"))
        };
        let token_for = |access: &str| -> Result<_, AuthError> {
            let mut claims = token_claims(
                "https://accounts.google.com",
                "google-client",
                "stable-subject",
                nonce,
                None,
            )?;
            claims["at_hash"] = serde_json::Value::String(hash_of(access)?.as_str().to_owned());
            signed_rs256(claims)
        };
        let token = token_for("the-real-access-token")?;
        let verified = |access: &str| {
            provider
                .verify_now(
                    &token,
                    nonce,
                    &openidconnect::AccessToken::new(access.to_owned()),
                )
                .is_ok()
        };
        assert!(verified("the-real-access-token"));
        assert!(
            !verified("an-access-token-from-another-grant"),
            "an at_hash of another access token is refused"
        );
        Ok(())
    }

    fn client() -> Result<openidconnect::reqwest::Client, AuthError> {
        openidconnect::reqwest::ClientBuilder::new()
            .redirect(openidconnect::reqwest::redirect::Policy::none())
            .build()
            .map_err(fixture("client"))
    }

    #[tokio::test]
    async fn a_jwks_endpoint_is_read_with_its_cache_lifetime() -> Result<(), AuthError> {
        let (listener, base) = bind_loopback()?;
        let mut jwks = Canned::ok(jwks_body(&["published-key"])?);
        jwks.headers
            .push(("Cache-Control", "public, max-age=600".to_owned()));
        serve(listener, vec![("/jwks", jwks)]);

        let fetched = fetch_signing_keys(&client()?, &format!("{base}/jwks"), false)
            .await
            .map_err(|kind| AuthError::new(ErrorCode::Internal, kind, false))?;
        assert_eq!(fetched.max_age, Some(MINUTE * 10));
        assert!(fetched.keys.has_kid("published-key"));
        assert!(!fetched.keys.has_kid("other-key"));
        Ok(())
    }

    #[tokio::test]
    async fn a_jwks_endpoint_that_fails_is_reported_by_kind() -> Result<(), AuthError> {
        let (listener, base) = bind_loopback()?;
        let oversized = vec![b' '; MAX_DISCOVERY_BYTES + 1];
        serve(
            listener,
            vec![
                (
                    "/down",
                    Canned {
                        status: 503,
                        ..Canned::ok(Vec::new())
                    },
                ),
                ("/html", Canned::ok(b"<html>maintenance</html>".to_vec())),
                ("/announced", Canned::ok(oversized.clone())),
                (
                    "/streamed",
                    Canned {
                        announce_length: false,
                        ..Canned::ok(oversized)
                    },
                ),
            ],
        );
        let http = client()?;
        let kind = |path: &'static str| {
            let url = format!("{base}{path}");
            let http = http.clone();
            async move {
                fetch_signing_keys(&http, &url, false)
                    .await
                    .err()
                    .unwrap_or("fetched")
            }
        };
        assert_eq!(kind("/down").await, "http_status");
        assert_eq!(kind("/html").await, "invalid_jwks");
        assert_eq!(kind("/announced").await, "unreadable_body");
        assert_eq!(kind("/streamed").await, "unreadable_body");
        assert_eq!(kind("/missing").await, "http_status");

        // A port nobody listens on.
        let (closed, closed_base) = bind_loopback()?;
        drop(closed);
        let unreachable = fetch_signing_keys(&http, &format!("{closed_base}/jwks"), false)
            .await
            .err();
        assert_eq!(unreachable, Some("unreachable"));
        Ok(())
    }

    /// Discovery metadata for the loopback provider at `base`.
    fn discovery_document(issuer: &str, base: &str) -> Result<Vec<u8>, AuthError> {
        serde_json::to_vec(&serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }))
        .map_err(fixture("discovery"))
    }

    /// A configuration whose issuer is the loopback `base`; the public
    /// constructors insist on `https`, which a test server cannot offer.
    fn loopback_config(base: &str) -> Result<OidcProviderConfig, AuthError> {
        let mut config = OidcProviderConfig::new(
            "corp",
            "https://id.example.com",
            "corp",
            SecretString::new("corp-secret"),
            "https://app.example.com/auth/corp/callback",
            vec!["email".to_owned()],
        )?;
        config.issuer = base.to_owned();
        Ok(config)
    }

    #[tokio::test]
    async fn discovery_learns_the_endpoints_of_the_provider() -> Result<(), AuthError> {
        let (listener, base) = bind_loopback()?;
        serve(
            listener,
            vec![
                (
                    "/.well-known/openid-configuration",
                    Canned::ok(discovery_document(&base, &base)?),
                ),
                ("/jwks", Canned::ok(jwks_body(&["published-key"])?)),
            ],
        );
        let provider = OidcProvider::discover(loopback_config(&base)?).await?;

        let url = provider.authorization_url(ProviderAuthorizationRequest {
            state: SecretString::new("state-state-state-state-state-state-state-state"),
            nonce: SecretString::new("nonce-nonce-nonce-nonce-nonce-nonce-nonce"),
            pkce_verifier: SecretString::new("verifier-verifier-verifier-verifier-verifier-1234"),
        })?;
        assert_eq!(
            url.as_str().split('?').next(),
            Some(&*format!("{base}/authorize"))
        );
        let kept = provider
            .keys
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys
            .has_kid("published-key");
        assert!(kept, "the signing keys of the discovery document are kept");
        Ok(())
    }

    #[tokio::test]
    async fn discovery_refuses_metadata_that_names_another_issuer() -> Result<(), AuthError> {
        let (listener, base) = bind_loopback()?;
        serve(
            listener,
            vec![
                (
                    "/.well-known/openid-configuration",
                    Canned::ok(discovery_document("https://evil.example", &base)?),
                ),
                ("/jwks", Canned::ok(jwks_body(&["published-key"])?)),
            ],
        );
        let refused = OidcProvider::discover(loopback_config(&base)?).await;
        assert_eq!(
            refused.err().map(|error| error.code()),
            Some(ErrorCode::DependencyUnavailable)
        );

        let (closed, closed_base) = bind_loopback()?;
        drop(closed);
        let unreachable = OidcProvider::discover(loopback_config(&closed_base)?).await;
        assert_eq!(
            unreachable.err().map(|error| error.code()),
            Some(ErrorCode::DependencyUnavailable)
        );
        Ok(())
    }

    fn assert_query(url: &Url, key: &str, expected: &str) {
        let actual = url
            .query_pairs()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.into_owned());
        assert_eq!(actual.as_deref(), Some(expected));
    }

    fn scope_values(url: &Url) -> Vec<String> {
        url.query_pairs()
            .filter(|(key, _)| key == "scope")
            .flat_map(|(_, value)| {
                value
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[test]
    fn id_token_rejects_unexpected_issuer_audience_and_nonce() -> Result<(), AuthError> {
        let secret = "google-secret";
        let provider = offline_provider(OidcProviderConfig::google(
            "google-client",
            SecretString::new(secret),
            "https://app.example.com/auth/google/callback",
        )?)?;
        let nonce = "nonce-nonce-nonce-nonce-nonce-nonce-nonce";
        let good = provider.verify_now(
            &signed_token(
                secret,
                token_claims(
                    "https://accounts.google.com",
                    "google-client",
                    "stable-subject",
                    nonce,
                    None,
                )?,
            )?,
            nonce,
            &openidconnect::AccessToken::new("access-token".to_owned()),
        )?;
        assert_eq!(good.subject, "stable-subject");
        assert_eq!(good.issuer, "https://accounts.google.com");

        for claims in [
            token_claims(
                "https://evil.example",
                "google-client",
                "stable-subject",
                nonce,
                None,
            )?,
            token_claims(
                "https://accounts.google.com",
                "other-client",
                "stable-subject",
                nonce,
                None,
            )?,
            token_claims(
                "https://accounts.google.com",
                "google-client",
                "stable-subject",
                "different-nonce-different-nonce-different",
                None,
            )?,
        ] {
            let error = provider.verify_now(
                &signed_token(secret, claims)?,
                nonce,
                &openidconnect::AccessToken::new("access-token".to_owned()),
            );
            assert!(error.is_err());
        }
        Ok(())
    }

    #[test]
    fn microsoft_profiles_accept_only_the_matching_tenant() -> Result<(), AuthError> {
        let secret = "microsoft-secret";
        let nonce = "nonce-nonce-nonce-nonce-nonce-nonce-nonce";
        let personal = MICROSOFT_PERSONAL_TENANT;
        let work = "11111111-2222-3333-4444-555555555555";
        let access = openidconnect::AccessToken::new("access-token".to_owned());

        let consumers = offline_provider(OidcProviderConfig::microsoft_consumers(
            "microsoft-client",
            SecretString::new(secret),
            "https://app.example.com/auth/microsoft/callback",
        )?)?;
        let accepted = consumers.verify_now(
            &signed_token(
                secret,
                token_claims(
                    &format!("https://login.microsoftonline.com/{personal}/v2.0"),
                    "microsoft-client",
                    "personal-subject",
                    nonce,
                    Some(personal),
                )?,
            )?,
            nonce,
            &access,
        )?;
        assert_eq!(accepted.subject, "personal-subject");
        assert!(
            consumers
                .verify_now(
                    &signed_token(
                        secret,
                        token_claims(
                            &format!("https://login.microsoftonline.com/{personal}/v2.0"),
                            "microsoft-client",
                            "personal-subject",
                            nonce,
                            Some(work),
                        )?
                    )?,
                    nonce,
                    &access,
                )
                .is_err()
        );

        let work_issuer = format!("https://login.microsoftonline.com/{work}/v2.0");
        let personal_issuer = format!("https://login.microsoftonline.com/{personal}/v2.0");
        let other = "22222222-3333-4444-5555-666666666666";
        let other_issuer = format!("https://login.microsoftonline.com/{other}/v2.0");

        let organizations = rs256_provider(
            OidcProviderConfig::microsoft_organizations(
                "microsoft-client",
                SecretString::new(secret),
                "https://app.example.com/auth/microsoft/callback",
            )?,
            &work_issuer,
        )?;
        assert!(
            organizations
                .verify_now(
                    &signed_rs256(token_claims(
                        &work_issuer,
                        "microsoft-client",
                        "work-subject",
                        nonce,
                        Some(work),
                    )?)?,
                    nonce,
                    &access,
                )
                .is_ok()
        );
        let organizations_personal_key = rs256_provider(
            OidcProviderConfig::microsoft_organizations(
                "microsoft-client",
                SecretString::new(secret),
                "https://app.example.com/auth/microsoft/callback",
            )?,
            &personal_issuer,
        )?;
        assert!(
            organizations_personal_key
                .verify_now(
                    &signed_rs256(token_claims(
                        &personal_issuer,
                        "microsoft-client",
                        "personal-subject",
                        nonce,
                        Some(personal),
                    )?)?,
                    nonce,
                    &access,
                )
                .is_err()
        );
        let organizations_wrong_key = rs256_provider(
            OidcProviderConfig::microsoft_organizations(
                "microsoft-client",
                SecretString::new(secret),
                "https://app.example.com/auth/microsoft/callback",
            )?,
            &other_issuer,
        )?;
        assert!(
            organizations_wrong_key
                .verify_now(
                    &signed_rs256(token_claims(
                        &work_issuer,
                        "microsoft-client",
                        "work-subject",
                        nonce,
                        Some(work),
                    )?)?,
                    nonce,
                    &access,
                )
                .is_err()
        );

        let common = rs256_provider(
            OidcProviderConfig::microsoft_common(
                "microsoft-client",
                SecretString::new(secret),
                "https://app.example.com/auth/microsoft/callback",
            )?,
            MICROSOFT_TEMPLATE_ISSUER,
        )?;
        assert!(
            common
                .verify_now(
                    &signed_rs256(token_claims(
                        &personal_issuer,
                        "microsoft-client",
                        "personal-subject",
                        nonce,
                        Some(personal),
                    )?)?,
                    nonce,
                    &access,
                )
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn microsoft_template_discovery_rejects_a_substituted_issuer_and_foreign_keys()
    -> Result<(), AuthError> {
        let authority = "https://login.microsoftonline.com/organizations/v2.0";
        let accepted = microsoft_template_metadata(
            br#"{
                "issuer":"https://login.microsoftonline.com/{tenantid}/v2.0",
                "authorization_endpoint":"https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize",
                "token_endpoint":"https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
                "jwks_uri":"https://login.microsoftonline.com/organizations/discovery/v2.0/keys",
                "response_types_supported":["code"],
                "subject_types_supported":["pairwise"],
                "id_token_signing_alg_values_supported":["RS256"]
            }"#,
            authority,
        );
        assert!(accepted.is_ok());
        assert_eq!(
            accepted
                .map_err(fixture("template metadata"))?
                .issuer()
                .as_str(),
            authority
        );

        let issuers = microsoft_signing_key_issuers(&serde_json::json!({
            "keys": [
                {"kid": "template", "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0"},
                {"kid": "personal", "issuer": "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"}
            ]
        }))
        .map_err(fixture("key issuers"))?;
        assert_eq!(issuers.len(), 2);
        assert!(
            microsoft_signing_key_issuers(&serde_json::json!({
                "keys": [{"kid": "bare", "kty": "RSA"}]
            }))
            .is_err()
        );

        assert!(
            microsoft_template_metadata(
                br#"{
                    "issuer":"https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
                    "authorization_endpoint":"https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize",
                    "token_endpoint":"https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
                    "jwks_uri":"https://login.microsoftonline.com/organizations/discovery/v2.0/keys",
                    "response_types_supported":["code"],
                    "subject_types_supported":["pairwise"],
                    "id_token_signing_alg_values_supported":["RS256"]
                }"#,
                authority,
            )
            .is_err()
        );
        assert!(
            microsoft_template_metadata(
                br#"{
                    "issuer":"https://login.microsoftonline.com/{tenantid}/v2.0",
                    "authorization_endpoint":"https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize",
                    "token_endpoint":"https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
                    "jwks_uri":"https://evil.example/keys",
                    "response_types_supported":["code"],
                    "subject_types_supported":["pairwise"],
                    "id_token_signing_alg_values_supported":["RS256"]
                }"#,
                authority,
            )
            .is_err()
        );
        Ok(())
    }

    /// The public halves of the test keys named `kids`, each published with
    /// `key_issuer` when one is given.
    fn rs256_keys(kids: &[&str], key_issuer: Option<&str>) -> Result<SigningKeys, AuthError> {
        use openidconnect::core::CoreRsaPrivateSigningKey;
        use openidconnect::{JsonWebKeyId, PrivateSigningKey};
        let mut keys = Vec::with_capacity(kids.len());
        let mut key_issuers = BTreeMap::new();
        for kid in kids {
            let signing_key = CoreRsaPrivateSigningKey::from_pem(
                test_rsa_key(kid)?,
                Some(JsonWebKeyId::new((*kid).to_owned())),
            )
            .map_err(fixture("test key"))?;
            keys.push(signing_key.as_verification_key());
            if let Some(issuer) = key_issuer {
                key_issuers.insert((*kid).to_owned(), issuer.to_owned());
            }
        }
        Ok(SigningKeys {
            jwks: CoreJsonWebKeySet::new(keys),
            key_issuers,
        })
    }

    fn rs256_provider(
        config: OidcProviderConfig,
        key_issuer: &str,
    ) -> Result<OidcProvider, AuthError> {
        let mut provider = offline_provider(config)?;
        provider.metadata = provider
            .metadata
            .set_id_token_signing_alg_values_supported(vec![
                openidconnect::core::CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            ]);
        provider.keys = KeyCache::new(
            Box::new(FakeKeySource(Arc::new(Mutex::new(Published::default())))),
            FetchedKeys {
                keys: rs256_keys(&["tenant-key"], Some(key_issuer))?,
                max_age: None,
            },
            Arc::new(Instant::now),
        );
        Ok(provider)
    }

    fn signed_rs256(
        claims: serde_json::Value,
    ) -> Result<openidconnect::core::CoreIdToken, AuthError> {
        signed_rs256_with("tenant-key", claims)
    }

    fn signed_rs256_with(
        kid: &str,
        claims: serde_json::Value,
    ) -> Result<openidconnect::core::CoreIdToken, AuthError> {
        use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
        use openidconnect::{JsonWebKeyId, PrivateSigningKey};
        let header = base64url(
            &serde_json::to_vec(&serde_json::json!({"alg": "RS256", "kid": kid}))
                .map_err(fixture("header"))?,
        );
        let payload = base64url(&serde_json::to_vec(&claims).map_err(fixture("payload"))?);
        let input = format!("{header}.{payload}");
        let signature = CoreRsaPrivateSigningKey::from_pem(
            test_rsa_key(kid)?,
            Some(JsonWebKeyId::new(kid.to_owned())),
        )
        .map_err(fixture("test key"))?
        .sign(
            &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            input.as_bytes(),
        )
        .map_err(fixture("sign"))?;
        let compact = format!("{input}.{}", base64url(&signature));
        serde_json::from_str(&format!("\"{compact}\"")).map_err(fixture("id token"))
    }

    fn token_claims(
        issuer: &str,
        audience: &str,
        subject: &str,
        nonce: &str,
        tid: Option<&str>,
    ) -> Result<serde_json::Value, AuthError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(fixture("clock"))?
            .as_secs();
        let mut claims = serde_json::json!({
            "iss": issuer,
            "aud": audience,
            "sub": subject,
            "nonce": nonce,
            "iat": now.saturating_sub(30),
            "exp": now.saturating_add(600),
        });
        if let Some(tid) = tid {
            claims["tid"] = serde_json::Value::String(tid.to_owned());
        }
        Ok(claims)
    }

    fn signed_token(
        secret: &str,
        claims: serde_json::Value,
    ) -> Result<openidconnect::core::CoreIdToken, AuthError> {
        use openidconnect::PrivateSigningKey;
        let header = base64url(br#"{"alg":"HS256"}"#);
        let payload = base64url(&serde_json::to_vec(&claims).map_err(fixture("payload"))?);
        let input = format!("{header}.{payload}");
        let signature = openidconnect::core::CoreHmacKey::new(secret.as_bytes())
            .sign(
                &openidconnect::core::CoreJwsSigningAlgorithm::HmacSha256,
                input.as_bytes(),
            )
            .map_err(fixture("sign"))?;
        let compact = format!("{input}.{}", base64url(&signature));
        serde_json::from_str(&format!("\"{compact}\"")).map_err(fixture("id token"))
    }

    fn base64url(input: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut output = String::new();
        let mut index = 0;
        while index + 3 <= input.len() {
            let block = u32::from(input[index]) << 16
                | u32::from(input[index + 1]) << 8
                | u32::from(input[index + 2]);
            output.push(ALPHABET[((block >> 18) & 63) as usize] as char);
            output.push(ALPHABET[((block >> 12) & 63) as usize] as char);
            output.push(ALPHABET[((block >> 6) & 63) as usize] as char);
            output.push(ALPHABET[(block & 63) as usize] as char);
            index += 3;
        }
        if index < input.len() {
            let mut block = u32::from(input[index]) << 16;
            output.push(ALPHABET[((block >> 18) & 63) as usize] as char);
            if index + 1 < input.len() {
                block |= u32::from(input[index + 1]) << 8;
                output.push(ALPHABET[((block >> 12) & 63) as usize] as char);
                output.push(ALPHABET[((block >> 6) & 63) as usize] as char);
            } else {
                output.push(ALPHABET[((block >> 12) & 63) as usize] as char);
            }
        }
        output
    }

    /// Throwaway RS256 keys generated once per test run, so no private key
    /// is ever committed (secret scanners would rightly flag one). `tenant-key`
    /// is the first key; any other `kid` gets the second.
    fn test_rsa_key(kid: &str) -> Result<&'static str, AuthError> {
        use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
        static PEMS: [std::sync::OnceLock<Option<String>>; 2] =
            [std::sync::OnceLock::new(), std::sync::OnceLock::new()];
        PEMS[usize::from(kid != "tenant-key")]
            .get_or_init(|| {
                let key = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).ok()?;
                let pem = key.to_pkcs1_pem(LineEnding::LF).ok()?;
                Some(pem.as_str().to_owned())
            })
            .as_deref()
            .ok_or_else(|| AuthError::new(ErrorCode::Internal, "test key", false))
    }
}
