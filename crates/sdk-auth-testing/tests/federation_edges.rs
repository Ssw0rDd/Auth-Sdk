//! Account linking edges: link challenges are single-use, short-lived bearer
//! proofs, unlinking accepts only exact issuers and subjects, and identity
//! records never print the external subject or the verified email.

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AuthConfig, Authentication, AuthenticatorManagementProof, BeginFederatedLoginRequest,
    CompleteFederatedLinkRequest, EmailEvidenceGrade, FederatedIdentity, FederatedLoginOutcome,
    FederationConfig, LoginOutcome, LoginRequest, RegisterRequest, SdkAuth,
    UnlinkFederatedIdentityRequest, VerifiedFederatedClaims,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "link-owner@example.com";
const ISSUER: &str = "https://accounts.example.com";

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn sdk(clock: Arc<ManualClock>, federation: FederationConfig) -> Result<SdkAuth, AuthError> {
    sdk_with(
        clock,
        federation,
        AuthConfig {
            access_token_ttl: Duration::hours(1),
            ..AuthConfig::default()
        },
    )
}

fn sdk_with(
    clock: Arc<ManualClock>,
    federation: FederationConfig,
    config: AuthConfig,
) -> Result<SdkAuth, AuthError> {
    SdkAuth::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "federation-edges-v1",
            vec![VaultKey::new(
                "federation-edges-v1",
                SecretBytes::new(vec![0x2F; 32]),
            )?],
        )?))
        .clock(clock)
        .auth_config(config)
        .federation_config(federation)
        .build()
}

struct Fixture {
    sdk: SdkAuth,
    clock: Arc<ManualClock>,
    realm_id: RealmId,
    session: Authentication,
}

impl Fixture {
    async fn new() -> Result<Self, AuthError> {
        let clock = Arc::new(ManualClock::new(start()?));
        let sdk = sdk(Arc::clone(&clock), FederationConfig::default())?;
        let realm_id = RealmId::new();
        let registration = sdk
            .identity()
            .register(RegisterRequest {
                realm_id,
                email: EMAIL.to_owned(),
                password: SecretString::new(PASSWORD),
                device: DeviceContext::default(),
            })
            .await?;
        sdk.identity()
            .verify_email(
                realm_id,
                &SecretString::new(registration.verification.token.expose_secret()),
            )
            .await?;
        let outcome = sdk
            .authentication()
            .login(LoginRequest {
                realm_id,
                email: EMAIL.to_owned(),
                password: SecretString::new(PASSWORD),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?;
        let LoginOutcome::Authenticated(session) = outcome else {
            return Err(AuthError::storage_unavailable());
        };
        Ok(Self {
            sdk,
            clock,
            realm_id,
            session: *session,
        })
    }

    fn access(&self) -> SecretString {
        SecretString::new(self.session.tokens.access_token.expose_secret())
    }

    /// Signs in with an external identity whose verified email belongs to
    /// the local account, which requires an explicit link.
    async fn federated_login(
        &self,
        subject: &str,
        email: &str,
        network_hash: Option<&str>,
    ) -> Result<FederatedLoginOutcome, AuthError> {
        self.sdk
            .federation()
            .begin_verified_login(BeginFederatedLoginRequest {
                realm_id: self.realm_id,
                device: DeviceContext {
                    network_hash: network_hash.map(str::to_owned),
                    ..DeviceContext::default()
                },
                remember_me: false,
                claims: VerifiedFederatedClaims {
                    provider_id: "google".to_owned(),
                    issuer: ISSUER.to_owned(),
                    subject: subject.to_owned(),
                    email: Some(email.to_owned()),
                    email_evidence: EmailEvidenceGrade::Authoritative,
                },
            })
            .await
    }

    async fn link_token(&self, subject: &str) -> Result<SecretString, AuthError> {
        let outcome = self.federated_login(subject, EMAIL, None).await?;
        match outcome {
            FederatedLoginOutcome::LinkRequired(link) => {
                assert_eq!(link.user_id, self.session.user.id);
                Ok(SecretString::new(link.token.expose_secret()))
            }
            _ => Err(AuthError::storage_unavailable()),
        }
    }

    async fn complete(&self, link_token: &str) -> Result<FederatedIdentity, AuthError> {
        self.sdk
            .federation()
            .complete_link(CompleteFederatedLinkRequest {
                realm_id: self.realm_id,
                access_token: self.access(),
                link_token: SecretString::new(link_token),
                proof: password_proof(),
            })
            .await
    }

    async fn unlink(&self, issuer: &str, subject: &str) -> Result<FederatedIdentity, AuthError> {
        self.sdk
            .federation()
            .unlink_identity(UnlinkFederatedIdentityRequest {
                realm_id: self.realm_id,
                access_token: self.access(),
                issuer: issuer.to_owned(),
                subject: subject.to_owned(),
                proof: password_proof(),
            })
            .await
    }
}

fn password_proof() -> AuthenticatorManagementProof {
    AuthenticatorManagementProof::Password {
        password: SecretString::new(PASSWORD),
        second_factor: None,
    }
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[tokio::test]
async fn link_lifetimes_outside_one_minute_to_one_hour_are_refused() -> Result<(), AuthError> {
    for ttl in [
        Duration::zero(),
        Duration::seconds(59),
        Duration::minutes(61),
    ] {
        let built = sdk(
            Arc::new(ManualClock::new(start()?)),
            FederationConfig {
                link_challenge_ttl: ttl,
                ..FederationConfig::default()
            },
        );
        assert_eq!(code(built), Some(ErrorCode::Misconfigured), "ttl {ttl}");
    }
    for ttl in [Duration::minutes(1), Duration::hours(1)] {
        sdk(
            Arc::new(ManualClock::new(start()?)),
            FederationConfig {
                link_challenge_ttl: ttl,
                ..FederationConfig::default()
            },
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn link_challenges_are_single_use_bearer_proofs() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let token = fixture.link_token("edge-subject-0001").await?;

    assert_eq!(
        code(fixture.complete("").await),
        Some(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        code(fixture.complete("not-a-link-challenge").await),
        Some(ErrorCode::TokenInvalid)
    );

    let linked = fixture.complete(token.expose_secret()).await?;
    assert_eq!(linked.user_id, fixture.session.user.id);
    assert_eq!(linked.issuer.trim_end_matches('/'), ISSUER);
    assert!(linked.revoked_at.is_none());
    assert_eq!(
        code(fixture.complete(token.expose_secret()).await),
        Some(ErrorCode::TokenReused)
    );

    let listed = fixture
        .sdk
        .federation()
        .list_identities(fixture.realm_id, &fixture.access())
        .await?;
    assert_eq!(listed.len(), 1);
    Ok(())
}

#[tokio::test]
async fn link_challenges_expire_after_their_lifetime() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let token = fixture.link_token("edge-subject-0002").await?;
    fixture
        .clock
        .advance(FederationConfig::default().link_challenge_ttl + Duration::seconds(1))?;

    assert_eq!(
        code(fixture.complete(token.expose_secret()).await),
        Some(ErrorCode::TokenExpired)
    );
    assert!(
        fixture
            .sdk
            .federation()
            .list_identities(fixture.realm_id, &fixture.access())
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn identity_records_never_print_the_subject_or_the_email() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let token = fixture.link_token("edge-subject-0003").await?;
    let linked = fixture.complete(token.expose_secret()).await?;

    let rendered = format!("{linked:?}");
    assert!(rendered.starts_with("FederatedIdentity"));
    assert!(rendered.contains(ISSUER), "the issuer is not secret");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("edge-subject-0003"));
    assert!(!rendered.contains(EMAIL));
    Ok(())
}

#[tokio::test]
async fn unlinking_needs_an_exact_issuer_and_subject() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let token = fixture.link_token("edge-subject-0004").await?;
    fixture.complete(token.expose_secret()).await?;

    for issuer in [
        "not a url",
        "http://accounts.example.com",
        "https://admin:secret@accounts.example.com",
        "https://accounts.example.com/?tenant=1",
        "https://accounts.example.com/#fragment",
    ] {
        assert_eq!(
            code(fixture.unlink(issuer, "edge-subject-0004").await),
            Some(ErrorCode::InvalidInput),
            "{issuer}"
        );
    }
    let long_subject = "s".repeat(256);
    for subject in ["", "   ", "edge\u{0}subject", long_subject.as_str()] {
        assert_eq!(
            code(fixture.unlink(ISSUER, subject).await),
            Some(ErrorCode::InvalidInput),
            "subject {subject:?}"
        );
    }
    assert_eq!(
        code(fixture.unlink(ISSUER, "edge-subject-9999").await),
        Some(ErrorCode::InvalidInput),
        "an identity that is not linked cannot be unlinked"
    );

    let listed = fixture
        .sdk
        .federation()
        .list_identities(fixture.realm_id, &fixture.access())
        .await?;
    assert_eq!(listed.len(), 1, "refused requests leave the link in place");
    assert!(listed[0].revoked_at.is_none());

    let unlinked = fixture.unlink(ISSUER, "edge-subject-0004").await?;
    assert!(unlinked.revoked_at.is_some());
    Ok(())
}

#[tokio::test]
async fn first_federated_sign_ups_spend_the_network_sign_up_budget() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let budget = AuthConfig::default().signup_network_attempts.max_failures;
    let mut refused_at = None;
    for attempt in 1..=budget + 1 {
        let outcome = fixture
            .federated_login(
                &format!("signup-subject-{attempt}"),
                &format!("signup-{attempt}@example.com"),
                Some("network-hash-203-0-113-0"),
            )
            .await;
        match outcome {
            Ok(FederatedLoginOutcome::Authenticated(_)) => {}
            Err(error) if error.code() == ErrorCode::RateLimited => {
                refused_at = Some(attempt);
                break;
            }
            Ok(_) => return Err(AuthError::storage_unavailable()),
            Err(error) => return Err(error),
        }
    }
    let refused_at = refused_at.ok_or_else(AuthError::storage_unavailable)?;
    assert!(
        refused_at + 1 >= budget,
        "the network was refused after only {refused_at} sign-ups"
    );

    // The budget belongs to the network, not to the provider.
    let elsewhere = fixture
        .federated_login(
            "signup-subject-elsewhere",
            "signup-elsewhere@example.com",
            Some("network-hash-198-51-100-0"),
        )
        .await?;
    assert!(matches!(elsewhere, FederatedLoginOutcome::Authenticated(_)));
    Ok(())
}

#[tokio::test]
async fn linking_needs_a_verified_account() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let sdk = sdk_with(
        clock,
        FederationConfig::default(),
        AuthConfig {
            require_verified_email: false,
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();
    sdk.identity()
        .register(RegisterRequest {
            realm_id,
            email: "unverified-link@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    let outcome = sdk
        .authentication()
        .login(LoginRequest {
            realm_id,
            email: "unverified-link@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?;
    let LoginOutcome::Authenticated(session) = outcome else {
        return Err(AuthError::storage_unavailable());
    };
    let refused = sdk
        .federation()
        .complete_link(CompleteFederatedLinkRequest {
            realm_id,
            access_token: SecretString::new(session.tokens.access_token.expose_secret()),
            link_token: SecretString::new("any-link-challenge"),
            proof: password_proof(),
        })
        .await;
    assert_eq!(code(refused), Some(ErrorCode::AccountUnverified));
    Ok(())
}

#[tokio::test]
async fn a_federated_only_account_has_no_password_to_guess() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let outcome = fixture
        .federated_login("passwordless-subject", "passwordless@example.com", None)
        .await?;
    assert!(matches!(outcome, FederatedLoginOutcome::Authenticated(_)));

    for password in [PASSWORD, "another long passphrase guess"] {
        let attempt = fixture
            .sdk
            .authentication()
            .login(LoginRequest {
                realm_id: fixture.realm_id,
                email: "passwordless@example.com".to_owned(),
                password: SecretString::new(password),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await;
        assert_eq!(
            code(attempt),
            Some(ErrorCode::InvalidCredentials),
            "the same answer as a wrong password, so the account type stays hidden"
        );
    }
    Ok(())
}
