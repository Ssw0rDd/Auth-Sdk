//! Provider-independent federated identity resolution and safe account linking.

use std::{fmt, sync::Arc};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sdk_auth_crypto::{TokenDigest, TokenGenerator, digest_token};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{
    AuditRecord, AuthEvent, AuthEventKind, AuthenticationMethod, DeviceContext, EmailAddress,
    FederatedIdentityId, OpaqueToken, RealmId, SecretString, User, UserId,
};
use url::Url;

use crate::{
    AuthService, Authentication, AuthenticatorManagementProof, Clock, CreateSession, SystemClock,
    identity::{IdentityFacts, IdentityPolicy, IdentityResolution, IdentityResolver},
    service::event,
};

/// Limits for short-lived account-link challenges.
#[derive(Debug, Clone, Copy)]
pub struct FederationConfig {
    /// Lifetime of a challenge that requires proof of an existing account.
    pub link_challenge_ttl: Duration,
    /// Whether a verified external email may create a user on first login.
    pub allow_registration: bool,
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            link_challenge_ttl: Duration::minutes(10),
            allow_registration: true,
        }
    }
}

impl FederationConfig {
    fn validate(self) -> Result<Self, AuthError> {
        if self.link_challenge_ttl < Duration::minutes(1)
            || self.link_challenge_ttl > Duration::hours(1)
        {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "federation link challenge lifetime is invalid",
                false,
            ));
        }
        Ok(self)
    }
}

/// How far a provider email attribute may be trusted at the moment it was observed.
///
/// The grade is decided by the provider adapter from the token, the issuer and
/// the address domain. It is not persisted: `User.email_verified` stays a local
/// fact and is never backfilled from this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EmailEvidenceGrade {
    /// The provider did not assert ownership. The address never identifies or registers anyone.
    Hint,
    /// The provider asserted ownership of an address it does not control, or one it lets the
    /// user change. It never registers or links on its own.
    ProviderVerified,
    /// The provider controls the address and asserted ownership. It may register a new user
    /// or locate a link candidate that still has to prove control.
    Authoritative,
}

impl EmailEvidenceGrade {
    /// Returns whether this grade may create a user or select a link candidate.
    #[must_use]
    pub const fn permits_registration(self) -> bool {
        matches!(self, Self::Authoritative)
    }
}

/// Typed email evidence observed by the Core while resolving one login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailEvidence {
    /// Address exactly as the provider returned it.
    pub address: EmailAddress,
    /// Trust grade decided by the adapter.
    pub grade: EmailEvidenceGrade,
    /// Trusted server time at which the Core observed the claim.
    pub observed_at: DateTime<Utc>,
}

/// Claims whose signature, issuer, audience and nonce were checked by a trusted provider adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFederatedClaims {
    /// Stable SDK configuration key such as `google`, `github`, or `microsoft`.
    pub provider_id: String,
    /// Exact authority that issued the durable subject.
    pub issuer: String,
    /// Durable provider subject. Email and username must never be placed here.
    pub subject: String,
    /// Email attribute returned by the provider, when available.
    pub email: Option<String>,
    /// How far the email attribute may be trusted. Ignored when `email` is absent.
    pub email_evidence: EmailEvidenceGrade,
}

/// Provider-independent request after a provider adapter has verified its response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginFederatedLoginRequest {
    /// Realm in which the provider is configured.
    pub realm_id: RealmId,
    /// Bounded device metadata for the resulting session.
    pub device: DeviceContext,
    /// Whether the resulting session uses the configured extended lifetime.
    pub remember_me: bool,
    /// Verified, untrusted-until-bounded provider claims.
    pub claims: VerifiedFederatedClaims,
}

/// Bounded identity material safe to compare and persist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedIdentityKey {
    /// Exact provider authority.
    pub issuer: String,
    /// Durable subject within that authority.
    pub subject: String,
}

/// Persisted association between one external subject and one SDK user.
#[derive(Clone, PartialEq, Eq)]
pub struct FederatedIdentity {
    /// SDK identifier independent of provider identifiers.
    pub id: FederatedIdentityId,
    /// Realm that owns the association.
    pub realm_id: RealmId,
    /// Stable SDK user authenticated by the external identity.
    pub user_id: UserId,
    /// SDK provider configuration key.
    pub provider_id: String,
    /// Exact external authority.
    pub issuer: String,
    /// Durable external subject. This is never an email or username.
    pub subject: String,
    /// Provider-verified email observed when the link was created.
    pub verified_email: EmailAddress,
    /// Link creation time.
    pub created_at: DateTime<Utc>,
    /// Most recent provider authentication, when recorded.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Revocation time after unlinking, when applicable.
    pub revoked_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for FederatedIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FederatedIdentity")
            .field("id", &self.id)
            .field("realm_id", &self.realm_id)
            .field("user_id", &self.user_id)
            .field("provider_id", &self.provider_id)
            .field("issuer", &self.issuer)
            .field("subject", &"[REDACTED]")
            .field("verified_email", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .field("revoked_at", &self.revoked_at)
            .finish()
    }
}

/// Server-side state requiring proof of control of the target user.
#[derive(Debug, Clone)]
pub struct PendingFederatedLink {
    /// Realm owning the transition.
    pub realm_id: RealmId,
    /// Digest of the raw link bearer returned only to the trusted host.
    pub digest: TokenDigest,
    /// Existing user selected by a verified-email match.
    pub user_id: UserId,
    /// Identifier reserved for the eventual association.
    pub identity_id: FederatedIdentityId,
    /// SDK provider configuration key.
    pub provider_id: String,
    /// Durable external identity proposed for the link.
    pub identity: FederatedIdentityKey,
    /// Provider-verified email used only to locate the candidate user.
    pub verified_email: EmailAddress,
    /// Absolute challenge expiration.
    pub expires_at: DateTime<Utc>,
    /// Challenge creation time.
    pub created_at: DateTime<Utc>,
}

/// Atomic store result while resolving an unfamiliar provider subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederatedResolution {
    /// The durable issuer/subject pair is already linked to this user.
    KnownIdentity(UserId),
    /// A matching user exists and a link challenge was stored for it.
    LinkRequired(UserId),
    /// No safe existing-user match was available.
    RegistrationRequired,
}

/// Persistence seam for provider identities and link challenges.
#[async_trait]
pub trait FederationStore: Send + Sync {
    /// Resolves an active durable subject and records its latest successful use.
    async fn resolve_federated_user(
        &self,
        realm_id: RealmId,
        identity: FederatedIdentityKey,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError>;

    /// Resolves a durable identity and atomically stores a link challenge when needed.
    async fn begin_federated_link(
        &self,
        pending: PendingFederatedLink,
    ) -> Result<FederatedResolution, AuthError>;

    /// Consumes an owned link challenge and creates the identity association atomically.
    async fn complete_federated_link(
        &self,
        command: CompleteFederatedLink,
    ) -> Result<FederatedLinkResolution, AuthError>;

    /// Atomically creates a passwordless user, identity, session, audit and event.
    async fn register_federated_user(
        &self,
        command: RegisterFederatedUser,
    ) -> Result<FederatedRegistrationResolution, AuthError>;

    /// Revokes one active identity when the account keeps another access method.
    async fn unlink_federated_identity(
        &self,
        command: UnlinkFederatedIdentity,
    ) -> Result<UnlinkFederatedIdentityResolution, AuthError>;

    /// Lists active identities of one user, newest first.
    async fn list_federated_identities(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<FederatedIdentity>, AuthError>;
}

/// Atomic first-login command for a verified external identity.
#[derive(Debug, Clone)]
pub struct RegisterFederatedUser {
    /// New verified user without a local credential.
    pub user: User,
    /// Durable external identity bound to the new user.
    pub identity: FederatedIdentity,
    /// Initial provider-authenticated session and token digests.
    pub session: CreateSession,
    /// Registration notification committed to the durable outbox.
    pub event: AuthEvent,
}

/// Result of racing first-login registration against another login path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederatedRegistrationResolution {
    /// User, identity and session were committed together.
    Registered,
    /// Email or external subject appeared concurrently and must be resolved again.
    Retry,
}

/// Atomic command for a proof-authorized external identity link.
#[derive(Debug, Clone)]
pub struct CompleteFederatedLink {
    /// Realm owning both the user and challenge.
    pub realm_id: RealmId,
    /// Digest of the presented link bearer.
    pub digest: TokenDigest,
    /// Authenticated user that proved control.
    pub user_id: UserId,
    /// Current time used for TTL and persisted metadata.
    pub now: DateTime<Utc>,
    /// Security record committed with the identity link.
    pub audit: AuditRecord,
}

/// Store outcome for consuming an account-link challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FederatedLinkResolution {
    /// The identity association was created.
    Linked(Box<FederatedIdentity>),
    /// The challenge is unknown or belongs to a different user.
    Invalid,
    /// The challenge expired before proof completed.
    Expired,
    /// The challenge was already consumed.
    Reused,
    /// The external subject was linked concurrently to another user.
    Conflict,
}

/// Raw single-use account-link dispatch retained by the trusted backend.
#[derive(Debug)]
pub struct FederatedLinkDispatch {
    /// Existing user that must prove control before linking.
    pub user_id: UserId,
    /// Bearer consumed only after authenticating as `user_id`.
    pub token: OpaqueToken,
    /// Absolute challenge expiration.
    pub expires_at: DateTime<Utc>,
}

/// Safe result of resolving verified provider claims.
#[derive(Debug)]
#[non_exhaustive]
pub enum FederatedLoginOutcome {
    /// A session was created for an existing or newly registered identity.
    Authenticated(Box<Authentication>),
    /// An existing email matched; explicit proof is required instead of auto-linking.
    LinkRequired(FederatedLinkDispatch),
    /// The caller must continue a new-user registration flow.
    RegistrationRequired,
}

/// Fresh authenticator proof required to link an external identity.
pub type FederatedLinkProof = AuthenticatorManagementProof;

/// Authenticated request to revoke one external identity.
#[derive(Debug)]
pub struct UnlinkFederatedIdentityRequest {
    /// Realm that owns the account and the identity.
    pub realm_id: RealmId,
    /// Active access bearer for the account that owns the identity.
    pub access_token: SecretString,
    /// Exact external authority.
    pub issuer: String,
    /// Durable external subject. This is never an email.
    pub subject: String,
    /// Fresh passkey or password plus current MFA proof.
    pub proof: FederatedLinkProof,
}

/// Atomic command that revokes one identity or leaves it unchanged.
#[derive(Debug)]
pub struct UnlinkFederatedIdentity {
    /// Realm that owns the identity.
    pub realm_id: RealmId,
    /// Account that must own the active identity.
    pub user_id: UserId,
    /// Exact external authority.
    pub issuer: String,
    /// Durable external subject.
    pub subject: String,
    /// Revocation time committed with the audit record.
    pub now: DateTime<Utc>,
    /// Secret-free audit record committed in the same transaction.
    pub audit: AuditRecord,
}

/// Result of an unlink that never removes the account's last access method.
#[derive(Debug)]
#[non_exhaustive]
pub enum UnlinkFederatedIdentityResolution {
    /// The identity was active for this account and is now revoked.
    Revoked(Box<FederatedIdentity>),
    /// No active identity with this subject belongs to the account.
    Missing,
    /// Password, passkey, and every other active identity are absent.
    LastAccessMethod,
}

/// Authenticated request to consume an account-link challenge.
#[derive(Debug)]
pub struct CompleteFederatedLinkRequest {
    /// Realm owning the challenge and current session.
    pub realm_id: RealmId,
    /// Active access bearer proving the target user.
    pub access_token: SecretString,
    /// Single-use account-link bearer.
    pub link_token: SecretString,
    /// Fresh passkey or password plus current MFA proof.
    pub proof: FederatedLinkProof,
}

/// Resolves provider subjects without using email as an authentication key.
pub struct FederationService {
    auth: Arc<AuthService>,
    store: Arc<dyn FederationStore>,
    token_generator: Arc<dyn TokenGenerator>,
    clock: Arc<dyn Clock>,
    config: FederationConfig,
}

impl FederationService {
    /// Builds a service with the system clock after validating its policy.
    pub fn new(
        auth: Arc<AuthService>,
        store: Arc<dyn FederationStore>,
        token_generator: Arc<dyn TokenGenerator>,
        config: FederationConfig,
    ) -> Result<Self, AuthError> {
        Self::with_clock(auth, store, token_generator, Arc::new(SystemClock), config)
    }

    /// Builds a service with an injected clock for deterministic hosts and tests.
    pub fn with_clock(
        auth: Arc<AuthService>,
        store: Arc<dyn FederationStore>,
        token_generator: Arc<dyn TokenGenerator>,
        clock: Arc<dyn Clock>,
        config: FederationConfig,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            auth,
            store,
            token_generator,
            clock,
            config: config.validate()?,
        })
    }

    /// Resolves claims verified by a trusted provider adapter.
    ///
    /// A verified email may locate an existing user, but never links or logs in
    /// that user without a separate proof-of-control step.
    #[tracing::instrument(name = "sdk_auth.federation.begin_verified_login", skip_all)]
    pub async fn begin_verified_login(
        &self,
        request: BeginFederatedLoginRequest,
    ) -> Result<FederatedLoginOutcome, AuthError> {
        let email_evidence = request.claims.email_evidence;
        let claims = validate_claims(request.claims)?;
        let device = self.auth.validate_external_device(request.device)?;
        let now = self.clock.now();
        let resolver = self.resolver();
        let subject_owner = self
            .store
            .resolve_federated_user(request.realm_id, claims.identity.clone(), now)
            .await?;
        match resolver.resolve(IdentityFacts {
            subject_owner,
            email_evidence: claims.verified_email.as_ref().map(|_| email_evidence),
            email_owner: None,
        }) {
            IdentityResolution::ExistingIdentity(user_id) => {
                return Ok(FederatedLoginOutcome::Authenticated(Box::new(
                    self.auth
                        .authenticate_external_user(
                            request.realm_id,
                            user_id,
                            device,
                            request.remember_me,
                            now,
                        )
                        .await?,
                )));
            }
            IdentityResolution::CompleteProfile if claims.verified_email.is_none() => {
                return Ok(FederatedLoginOutcome::RegistrationRequired);
            }
            IdentityResolution::ProofRequired(_)
            | IdentityResolution::RegistrationAllowed
            | IdentityResolution::CompleteProfile => {}
        }
        let Some(verified_email) = claims.verified_email else {
            return Ok(FederatedLoginOutcome::RegistrationRequired);
        };
        let token = self.token_generator.generate()?;
        let expires_at = now + self.config.link_challenge_ttl;
        let pending = PendingFederatedLink {
            realm_id: request.realm_id,
            digest: digest_token(&token),
            user_id: UserId::new(),
            identity_id: FederatedIdentityId::new(),
            provider_id: claims.provider_id,
            identity: claims.identity,
            verified_email,
            expires_at,
            created_at: now,
        };
        let resolution = self.store.begin_federated_link(pending.clone()).await?;
        let (subject_owner, email_owner) = match resolution {
            FederatedResolution::KnownIdentity(user_id) => (Some(user_id), None),
            FederatedResolution::LinkRequired(user_id) => (None, Some(user_id)),
            FederatedResolution::RegistrationRequired => (None, None),
        };
        match resolver.resolve(IdentityFacts {
            subject_owner,
            email_evidence: Some(email_evidence),
            email_owner,
        }) {
            IdentityResolution::ExistingIdentity(user_id) => {
                Ok(FederatedLoginOutcome::Authenticated(Box::new(
                    self.auth
                        .authenticate_external_user(
                            request.realm_id,
                            user_id,
                            device,
                            request.remember_me,
                            now,
                        )
                        .await?,
                )))
            }
            IdentityResolution::ProofRequired(user_id) => {
                // The host mails the link to the existing account, so the
                // address spends its delivery budget like a reset request.
                self.auth
                    .throttle_delivery(
                        request.realm_id,
                        "link",
                        pending.verified_email.normalized(),
                    )
                    .await?;
                Ok(FederatedLoginOutcome::LinkRequired(FederatedLinkDispatch {
                    user_id,
                    token,
                    expires_at,
                }))
            }
            IdentityResolution::CompleteProfile => Ok(FederatedLoginOutcome::RegistrationRequired),
            IdentityResolution::RegistrationAllowed => {
                self.auth.throttle_signup(request.realm_id, &device).await?;
                self.register_or_retry(pending, token, device, request.remember_me, now)
                    .await
            }
        }
    }

    /// Lists the active external identities of the authenticated account.
    ///
    /// Any active session is enough to read; revoking still needs fresh proof.
    #[tracing::instrument(name = "sdk_auth.federation.list_identities", skip_all)]
    pub async fn list_identities(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<Vec<FederatedIdentity>, AuthError> {
        let validated = self.auth.validate_access(realm_id, access_token).await?;
        self.store
            .list_federated_identities(realm_id, validated.user.id)
            .await
    }

    /// Returns the shared identity policy for this realm configuration.
    #[must_use]
    pub fn resolver(&self) -> IdentityResolver {
        IdentityResolver::new(IdentityPolicy {
            allow_registration: self.config.allow_registration,
        })
    }

    async fn register_or_retry(
        &self,
        pending: PendingFederatedLink,
        token: OpaqueToken,
        device: DeviceContext,
        remember_me: bool,
        now: DateTime<Utc>,
    ) -> Result<FederatedLoginOutcome, AuthError> {
        let user = User {
            realm_id: pending.realm_id,
            id: UserId::new(),
            email: pending.verified_email.clone(),
            email_verified: true,
            created_at: now,
            updated_at: now,
        };
        let identity = FederatedIdentity {
            id: pending.identity_id,
            realm_id: pending.realm_id,
            user_id: user.id,
            provider_id: pending.provider_id.clone(),
            issuer: pending.identity.issuer.clone(),
            subject: pending.identity.subject.clone(),
            verified_email: pending.verified_email.clone(),
            created_at: now,
            last_used_at: Some(now),
            revoked_at: None,
        };
        let prepared = self.auth.prepare_external_session(
            &user,
            device.clone(),
            remember_me,
            AuthenticationMethod::Federated,
            None,
            now,
        )?;
        let session = prepared.command.session.clone();
        let result = self
            .store
            .register_federated_user(RegisterFederatedUser {
                user: user.clone(),
                identity,
                session: prepared.command,
                event: event(
                    pending.realm_id,
                    user.id,
                    AuthEventKind::FederatedUserRegistered,
                    now,
                ),
            })
            .await?;
        if result == FederatedRegistrationResolution::Registered {
            return Ok(FederatedLoginOutcome::Authenticated(Box::new(
                Authentication {
                    user,
                    session,
                    tokens: prepared.tokens,
                    trusted_device_grant: None,
                },
            )));
        }
        match self.store.begin_federated_link(pending.clone()).await? {
            FederatedResolution::KnownIdentity(user_id) => {
                Ok(FederatedLoginOutcome::Authenticated(Box::new(
                    self.auth
                        .authenticate_external_user(
                            pending.realm_id,
                            user_id,
                            device,
                            remember_me,
                            now,
                        )
                        .await?,
                )))
            }
            FederatedResolution::LinkRequired(user_id) => {
                Ok(FederatedLoginOutcome::LinkRequired(FederatedLinkDispatch {
                    user_id,
                    token,
                    expires_at: pending.expires_at,
                }))
            }
            FederatedResolution::RegistrationRequired => Err(AuthError::new(
                ErrorCode::Conflict,
                "federated registration could not be resolved",
                true,
            )),
        }
    }

    /// Links a pending external identity only after fresh proof by the target user.
    #[tracing::instrument(name = "sdk_auth.federation.complete_link", skip_all)]
    pub async fn complete_link(
        &self,
        request: CompleteFederatedLinkRequest,
    ) -> Result<FederatedIdentity, AuthError> {
        if request.link_token.is_empty() {
            return Err(link_invalid());
        }
        let user_id = self
            .auth
            .verify_federated_link_step_up(request.realm_id, &request.access_token, &request.proof)
            .await?;
        let now = self.clock.now();
        match self
            .store
            .complete_federated_link(CompleteFederatedLink {
                realm_id: request.realm_id,
                digest: sdk_auth_crypto::digest_token_text(&request.link_token),
                user_id,
                now,
                audit: AuditRecord::succeeded_user_action(
                    request.realm_id,
                    user_id,
                    AuthEventKind::FederatedIdentityLinked,
                    now,
                )
                .published(),
            })
            .await?
        {
            FederatedLinkResolution::Linked(identity) => Ok(*identity),
            FederatedLinkResolution::Invalid => Err(link_invalid()),
            FederatedLinkResolution::Expired => Err(AuthError::new(
                ErrorCode::TokenExpired,
                "federated link challenge expired",
                false,
            )),
            FederatedLinkResolution::Reused => Err(AuthError::new(
                ErrorCode::TokenReused,
                "federated link challenge was already used",
                false,
            )),
            FederatedLinkResolution::Conflict => Err(AuthError::new(
                ErrorCode::Conflict,
                "the external identity is already linked",
                false,
            )),
        }
    }

    /// Revokes one external identity after the same fresh proof required to link it.
    ///
    /// The account must keep a password, an active passkey, or another active
    /// external identity. Email OTP is not treated as that remaining method.
    #[tracing::instrument(name = "sdk_auth.federation.unlink_identity", skip_all)]
    pub async fn unlink_identity(
        &self,
        request: UnlinkFederatedIdentityRequest,
    ) -> Result<FederatedIdentity, AuthError> {
        let issuer = Url::parse(request.issuer.trim()).map_err(|_| AuthError::invalid_input())?;
        if issuer.scheme() != "https"
            || issuer.host_str().is_none()
            || !issuer.username().is_empty()
            || issuer.password().is_some()
            || issuer.query().is_some()
            || issuer.fragment().is_some()
            || issuer.as_str().len() > 2_048
        {
            return Err(AuthError::invalid_input());
        }
        let subject = request.subject.trim().to_owned();
        if subject.is_empty() || subject.len() > 255 || subject.chars().any(char::is_control) {
            return Err(AuthError::invalid_input());
        }
        let user_id = self
            .auth
            .verify_federated_link_step_up(request.realm_id, &request.access_token, &request.proof)
            .await?;
        let now = self.clock.now();
        match self
            .store
            .unlink_federated_identity(UnlinkFederatedIdentity {
                realm_id: request.realm_id,
                user_id,
                issuer: issuer.to_string(),
                subject,
                now,
                audit: AuditRecord::succeeded_user_action(
                    request.realm_id,
                    user_id,
                    AuthEventKind::FederatedIdentityUnlinked,
                    now,
                )
                .published(),
            })
            .await?
        {
            UnlinkFederatedIdentityResolution::Revoked(identity) => Ok(*identity),
            UnlinkFederatedIdentityResolution::Missing => Err(AuthError::new(
                ErrorCode::InvalidInput,
                "federated identity is not active for this account",
                false,
            )),
            UnlinkFederatedIdentityResolution::LastAccessMethod => Err(AuthError::new(
                ErrorCode::Conflict,
                "federated identity is the last access method",
                false,
            )),
        }
    }
}

fn link_invalid() -> AuthError {
    AuthError::new(
        ErrorCode::TokenInvalid,
        "federated link challenge is invalid",
        false,
    )
}

struct ValidatedClaims {
    provider_id: String,
    identity: FederatedIdentityKey,
    verified_email: Option<EmailAddress>,
}

fn validate_claims(claims: VerifiedFederatedClaims) -> Result<ValidatedClaims, AuthError> {
    let provider_id = claims.provider_id.trim().to_owned();
    if provider_id.is_empty()
        || provider_id.len() > 64
        || !provider_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(AuthError::invalid_input());
    }
    let issuer = Url::parse(claims.issuer.trim()).map_err(|_| AuthError::invalid_input())?;
    if issuer.scheme() != "https"
        || issuer.host_str().is_none()
        || !issuer.username().is_empty()
        || issuer.password().is_some()
        || issuer.query().is_some()
        || issuer.fragment().is_some()
        || issuer.as_str().len() > 2_048
    {
        return Err(AuthError::invalid_input());
    }
    let subject = claims.subject.trim().to_owned();
    if subject.is_empty() || subject.len() > 255 || subject.chars().any(char::is_control) {
        return Err(AuthError::invalid_input());
    }
    let verified_email = if claims.email_evidence.permits_registration() {
        claims.email.map(EmailAddress::parse).transpose()?
    } else {
        None
    };
    Ok(ValidatedClaims {
        provider_id,
        identity: FederatedIdentityKey {
            issuer: issuer.to_string(),
            subject,
        },
        verified_email,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_claim_boundaries_reject_ambiguous_identity_keys() {
        for claims in [
            VerifiedFederatedClaims {
                provider_id: "bad provider".to_owned(),
                issuer: "https://accounts.example.com".to_owned(),
                subject: "stable".to_owned(),
                email: None,
                email_evidence: EmailEvidenceGrade::Hint,
            },
            VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "http://accounts.example.com".to_owned(),
                subject: "stable".to_owned(),
                email: None,
                email_evidence: EmailEvidenceGrade::Hint,
            },
            VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.example.com?tenant=other".to_owned(),
                subject: "stable".to_owned(),
                email: None,
                email_evidence: EmailEvidenceGrade::Hint,
            },
            VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.example.com".to_owned(),
                subject: "\n".to_owned(),
                email: None,
                email_evidence: EmailEvidenceGrade::Hint,
            },
        ] {
            assert!(validate_claims(claims).is_err());
        }
    }
}
