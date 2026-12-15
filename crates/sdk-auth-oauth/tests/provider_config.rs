//! Provider configuration contract: every unsafe or malformed setting fails
//! closed while the configuration is built, before any network call, and no
//! client secret ever appears in `Debug` output.

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use sdk_auth_core::VerifiedFederatedClaims;
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_oauth::{
    BuiltInProvider, CapabilitySupport, GitHubProvider, GitHubProviderConfig, OidcProviderConfig,
    ProviderAdapter, ProviderAuthorizationRequest, ProviderCapabilities, ProviderCodeExchange,
    ProviderDescriptor, ProviderId, ProviderProtocol, ProviderRegistry, ProviderResponseMode,
    built_in_provider,
};
use sdk_auth_types::SecretString;
use url::Url;

const REDIRECT: &str = "https://app.example.com/auth/oauth/callback";
const ISSUER: &str = "https://id.example.com/realms/main";
const SECRET: &str = "client-secret-value-for-tests";
const VERIFIER: &str = "verifier-verifier-verifier-verifier-verifier-1234";
const STATE: &str = "state-state-state-state-state-state-state-state";
const NONCE: &str = "nonce-nonce-nonce-nonce-nonce-nonce-nonce";

fn scopes(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn custom(
    provider_id: &str,
    issuer: &str,
    client_id: &str,
    secret: &str,
    redirect: &str,
    requested: Vec<String>,
) -> Result<OidcProviderConfig, AuthError> {
    OidcProviderConfig::new(
        provider_id,
        issuer,
        client_id,
        SecretString::new(secret),
        redirect,
        requested,
    )
}

fn code_of<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[test]
fn a_custom_issuer_always_advertises_openid_first() -> Result<(), AuthError> {
    let config = custom(
        "keycloak",
        ISSUER,
        "client-id",
        SECRET,
        REDIRECT,
        scopes(&["email", "profile"]),
    )?;
    let descriptor = config.descriptor();
    assert_eq!(descriptor.id().as_str(), "keycloak");
    assert_eq!(descriptor.protocol(), ProviderProtocol::Oidc);
    assert_eq!(descriptor.default_scopes(), ["openid", "email", "profile"]);
    assert_eq!(
        descriptor.capabilities().pkce_s256,
        CapabilitySupport::Required
    );
    assert_eq!(
        descriptor.capabilities().response_modes,
        vec![ProviderResponseMode::Query]
    );

    // An explicit `openid` scope is kept once, where the host put it.
    let explicit = custom(
        "keycloak",
        ISSUER,
        "client-id",
        SECRET,
        REDIRECT,
        scopes(&["email", "openid"]),
    )?;
    assert_eq!(explicit.descriptor().default_scopes(), ["email", "openid"]);
    Ok(())
}

#[test]
fn issuers_must_be_plain_https_origins() {
    for issuer in [
        "http://id.example.com",
        "https://user@id.example.com",
        "https://user:password@id.example.com",
        "https://id.example.com/?tenant=other",
        "https://id.example.com/#fragment",
        "not a url",
        "file:///etc/issuer",
    ] {
        assert_eq!(
            code_of(custom(
                "custom",
                issuer,
                "client-id",
                SECRET,
                REDIRECT,
                Vec::new()
            )),
            Some(ErrorCode::InvalidInput),
            "{issuer} must be rejected"
        );
    }
}

#[test]
fn client_credentials_and_provider_keys_are_validated() {
    let long_client = "c".repeat(513);
    for (provider_id, client_id, secret) in [
        ("Upper", "client-id", SECRET),
        ("", "client-id", SECRET),
        ("custom", "", SECRET),
        ("custom", long_client.as_str(), SECRET),
        ("custom", "client\nid", SECRET),
        ("custom", "client-id", ""),
    ] {
        assert_eq!(
            code_of(custom(
                provider_id,
                ISSUER,
                client_id,
                secret,
                REDIRECT,
                Vec::new()
            )),
            Some(ErrorCode::InvalidInput),
            "provider {provider_id:?} / client {client_id:?} must be rejected"
        );
    }
}

#[test]
fn redirect_uris_must_be_https_or_loopback_http() -> Result<(), AuthError> {
    for redirect in [
        "http://app.example.com/callback",
        "https://app.example.com/callback#fragment",
        "https://user:password@app.example.com/callback",
    ] {
        assert_eq!(
            code_of(custom(
                "custom",
                ISSUER,
                "client-id",
                SECRET,
                redirect,
                Vec::new()
            )),
            Some(ErrorCode::InvalidInput),
            "{redirect} must be rejected"
        );
    }
    custom(
        "custom",
        ISSUER,
        "client-id",
        SECRET,
        "http://127.0.0.1:8080/callback",
        Vec::new(),
    )?;
    Ok(())
}

#[test]
fn scope_lists_are_bounded_and_free_of_control_characters() {
    let too_many: Vec<String> = (0..33).map(|index| format!("scope{index}")).collect();
    let too_long = vec!["s".repeat(129)];
    for requested in [
        too_many,
        too_long,
        scopes(&[""]),
        scopes(&["email\r\nX-Injected: 1"]),
        // Thirty-two scopes pass on their own, but not once `openid` is added.
        (0..32).map(|index| format!("scope{index}")).collect(),
    ] {
        assert_eq!(
            code_of(custom(
                "custom",
                ISSUER,
                "client-id",
                SECRET,
                REDIRECT,
                requested
            )),
            Some(ErrorCode::InvalidInput)
        );
    }
    let mut with_openid: Vec<String> = (0..31).map(|index| format!("scope{index}")).collect();
    with_openid.push("openid".to_owned());
    assert!(
        custom("custom", ISSUER, "client-id", SECRET, REDIRECT, with_openid).is_ok(),
        "thirty-two scopes that already include openid fit"
    );
}

#[test]
fn oidc_configuration_debug_output_never_contains_the_client_secret() -> Result<(), AuthError> {
    let configs = [
        custom("custom", ISSUER, "client-id", SECRET, REDIRECT, Vec::new())?,
        OidcProviderConfig::google("client-id", SecretString::new(SECRET), REDIRECT)?,
        OidcProviderConfig::microsoft_common("client-id", SecretString::new(SECRET), REDIRECT)?,
        OidcProviderConfig::microsoft_organizations(
            "client-id",
            SecretString::new(SECRET),
            REDIRECT,
        )?,
        OidcProviderConfig::apple("client-id", SecretString::new(SECRET), REDIRECT)?,
    ];
    for config in configs {
        let rendered = format!("{config:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(rendered.contains("[REDACTED]"));
    }
    Ok(())
}

#[test]
fn microsoft_multi_tenant_profiles_use_the_microsoft_descriptor() -> Result<(), AuthError> {
    let expected = built_in_provider(BuiltInProvider::Microsoft);
    for config in [
        OidcProviderConfig::microsoft_common("client-id", SecretString::new(SECRET), REDIRECT)?,
        OidcProviderConfig::microsoft_organizations(
            "client-id",
            SecretString::new(SECRET),
            REDIRECT,
        )?,
        OidcProviderConfig::microsoft_tenant(
            "11111111-2222-3333-4444-555555555555",
            "client-id",
            SecretString::new(SECRET),
            REDIRECT,
        )?,
    ] {
        assert_eq!(config.descriptor(), &expected);
    }
    // Built-in profiles validate the redirect like custom ones do.
    assert_eq!(
        code_of(OidcProviderConfig::microsoft_common(
            "client-id",
            SecretString::new(SECRET),
            "http://app.example.com/callback",
        )),
        Some(ErrorCode::InvalidInput)
    );
    assert_eq!(
        code_of(OidcProviderConfig::linkedin(
            "client-id",
            SecretString::new(""),
            REDIRECT,
        )),
        Some(ErrorCode::InvalidInput)
    );
    Ok(())
}

#[test]
fn github_configuration_rejects_unusable_values() {
    let long_client = "c".repeat(513);
    let long_agent = "a".repeat(257);
    for (client_id, secret, agent) in [
        ("", SECRET, "sdk-auth-tests"),
        (long_client.as_str(), SECRET, "sdk-auth-tests"),
        ("client-id", "", "sdk-auth-tests"),
        ("client-id", SECRET, ""),
        ("client-id", SECRET, long_agent.as_str()),
        ("client-id", SECRET, "agent\r\nX-Injected: 1"),
    ] {
        assert_eq!(
            code_of(GitHubProviderConfig::new(
                client_id,
                SecretString::new(secret),
                REDIRECT,
                agent,
            )),
            Some(ErrorCode::InvalidInput),
            "client {client_id:?} / agent {agent:?} must be rejected"
        );
    }
}

#[test]
fn github_configuration_debug_output_never_contains_the_client_secret() -> Result<(), AuthError> {
    let config = GitHubProviderConfig::new(
        "client-id",
        SecretString::new(SECRET),
        REDIRECT,
        "sdk-auth-tests",
    )?;
    let rendered = format!("{config:?}");
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert!(rendered.contains("client-id"));
    Ok(())
}

/// Polls a future once. The rejected exchanges below return before their
/// first await, so no runtime or network is involved.
fn ready<F: Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

fn github() -> Result<GitHubProvider, AuthError> {
    GitHubProvider::new(GitHubProviderConfig::new(
        "client-id",
        SecretString::new(SECRET),
        REDIRECT,
        "sdk-auth-tests",
    )?)
}

#[test]
fn github_refuses_an_empty_code_before_contacting_github() -> Result<(), AuthError> {
    let provider = github()?;
    assert_eq!(provider.provider_id(), "github");
    let outcome = ready(provider.exchange_code(ProviderCodeExchange {
        code: SecretString::new(""),
        nonce: SecretString::new(NONCE),
        pkce_verifier: SecretString::new(VERIFIER),
    }));
    assert_eq!(
        outcome.map(code_of),
        Some(Some(ErrorCode::TokenInvalid)),
        "an empty code must be refused without a network round trip"
    );
    Ok(())
}

#[test]
fn github_refuses_a_malformed_pkce_verifier_before_contacting_github() -> Result<(), AuthError> {
    let provider = github()?;
    for verifier in [
        "short",
        "verifier with spaces verifier with spaces verifier",
    ] {
        let outcome = ready(provider.exchange_code(ProviderCodeExchange {
            code: SecretString::new("authorization-code"),
            nonce: SecretString::new(NONCE),
            pkce_verifier: SecretString::new(verifier),
        }));
        assert_eq!(
            outcome.map(code_of),
            Some(Some(ErrorCode::TokenInvalid)),
            "{verifier:?} must be refused"
        );
    }
    Ok(())
}

#[test]
fn github_authorization_url_targets_github_with_the_configured_client() -> Result<(), AuthError> {
    let url = github()?.authorization_url(ProviderAuthorizationRequest {
        state: SecretString::new(STATE),
        nonce: SecretString::new(NONCE),
        pkce_verifier: SecretString::new(VERIFIER),
    })?;
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("github.com"));
    let client = url
        .query_pairs()
        .find(|(key, _)| key == "client_id")
        .map(|(_, value)| value.into_owned());
    assert_eq!(client.as_deref(), Some("client-id"));
    assert!(!url.as_str().contains(SECRET));
    Ok(())
}

#[test]
fn provider_keys_follow_the_route_contract() -> Result<(), AuthError> {
    assert_eq!(ProviderId::new("corp-sso_2")?.as_str(), "corp-sso_2");
    for value in ["", "Upper", "1starts-with-digit", "has space", "dot.ted"] {
        assert_eq!(
            code_of(ProviderId::new(value)),
            Some(ErrorCode::InvalidInput),
            "{value:?} must be rejected"
        );
    }
    assert_eq!(
        code_of(ProviderId::new("p".repeat(33))),
        Some(ErrorCode::InvalidInput)
    );
    Ok(())
}

fn capabilities(response_modes: Vec<ProviderResponseMode>) -> ProviderCapabilities {
    ProviderCapabilities {
        pkce_s256: CapabilitySupport::Required,
        refresh_tokens: CapabilitySupport::Unsupported,
        token_revocation: CapabilitySupport::Unsupported,
        rp_initiated_logout: CapabilitySupport::Unsupported,
        security_events: CapabilitySupport::Unsupported,
        response_modes,
    }
}

#[test]
fn custom_descriptors_need_a_response_mode_and_sane_scopes() -> Result<(), AuthError> {
    let id = ProviderId::new("corp")?;
    assert_eq!(
        code_of(ProviderDescriptor::new(
            id.clone(),
            ProviderProtocol::OAuth2,
            capabilities(Vec::new()),
            scopes(&["read"]),
        )),
        Some(ErrorCode::InvalidInput),
        "a descriptor without a callback mode cannot be used"
    );
    let too_many: Vec<String> = (0..33).map(|index| format!("scope{index}")).collect();
    for requested in [too_many, scopes(&[""]), scopes(&["bad\tscope"])] {
        assert_eq!(
            code_of(ProviderDescriptor::new(
                id.clone(),
                ProviderProtocol::OAuth2,
                capabilities(vec![ProviderResponseMode::Query]),
                requested,
            )),
            Some(ErrorCode::InvalidInput)
        );
    }
    let descriptor = ProviderDescriptor::new(
        id,
        ProviderProtocol::GoogleGis,
        capabilities(vec![ProviderResponseMode::FormPost]),
        scopes(&["read"]),
    )?;
    assert_eq!(descriptor.protocol(), ProviderProtocol::GoogleGis);
    assert_eq!(descriptor.default_scopes(), ["read"]);
    Ok(())
}

struct NamedProvider(&'static str);

#[async_trait::async_trait]
impl ProviderAdapter for NamedProvider {
    fn provider_id(&self) -> &str {
        self.0
    }

    fn authorization_url(&self, _request: ProviderAuthorizationRequest) -> Result<Url, AuthError> {
        Err(AuthError::invalid_input())
    }

    async fn exchange_code(
        &self,
        _request: ProviderCodeExchange,
    ) -> Result<VerifiedFederatedClaims, AuthError> {
        Err(AuthError::invalid_input())
    }
}

#[test]
fn registry_lists_descriptors_in_key_order() -> Result<(), AuthError> {
    let mut registry = ProviderRegistry::default();
    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    registry.register(
        built_in_provider(BuiltInProvider::LinkedIn),
        Arc::new(NamedProvider("linkedin")),
    )?;
    registry.register(
        built_in_provider(BuiltInProvider::GitHub),
        Arc::new(NamedProvider("github")),
    )?;
    registry.register(
        built_in_provider(BuiltInProvider::Apple),
        Arc::new(NamedProvider("apple")),
    )?;
    assert_eq!(registry.len(), 3);
    assert!(!registry.is_empty());
    let ids: Vec<&str> = registry
        .descriptors()
        .map(|descriptor| descriptor.id().as_str())
        .collect();
    assert_eq!(ids, ["apple", "github", "linkedin"]);
    assert_eq!(registry.descriptors().len(), 3);
    assert!(registry.descriptor("google").is_none());
    assert!(registry.adapter("google").is_none());
    Ok(())
}
