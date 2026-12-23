//! The ceiling of wrong passwords in a row (NIST SP 800-63B, 3.2.2), and the
//! device token that keeps it from locking the owner out.

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use sdk_auth_core::{
    AccountDeletionRequest, AuthConfig, AuthService, Authentication, AuthenticatorManagementProof,
    BeginTotpEnrollmentRequest, Clock, ConfirmTotpEnrollmentRequest, LoginOutcome, LoginRequest,
    RefreshRequest, RegisterRequest, RequestEmailChangeRequest, ResetPasswordRequest,
};
use sdk_auth_crypto::{DeviceTokenKey, OsTokenGenerator, PasswordEngine, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const EMAIL: &str = "pat.reis@example.com";
const UNKNOWN: &str = "nobody@example.com";
const PASSWORD: &str = "Unlisted harbor lantern 58";
const NEW_PASSWORD: &str = "Another harbor lantern 59";
const WRONG: &str = "Wrong harbor lantern 57";

/// Argon2 is not what these tests are about, and one of them checks a hundred
/// passwords.
struct PlainEngine;

impl PasswordEngine for PlainEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        Ok(format!("plain:{}", password.expose_secret()))
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        Ok(encoded == format!("plain:{}", password.expose_secret()))
    }

    fn fake_verify(&self, _password: &SecretString) -> Result<(), AuthError> {
        Ok(())
    }

    fn needs_rehash(&self, _encoded: &str) -> bool {
        false
    }
}

struct Site {
    service: AuthService,
    store: Arc<MemoryAuthStore>,
    clock: Arc<ManualClock>,
    realm: RealmId,
    owner: Box<Authentication>,
}

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn service(
    store: Arc<MemoryAuthStore>,
    clock: Arc<ManualClock>,
    limit: Option<u32>,
    device_key: Option<u8>,
) -> Result<AuthService, AuthError> {
    let mut builder = AuthService::builder()
        .store(store)
        .password_engine(Arc::new(PlainEngine))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "test-v1",
            vec![VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?],
        )?))
        .clock(clock)
        .config(AuthConfig {
            max_consecutive_failures: limit,
            ..AuthConfig::default()
        });
    if let Some(byte) = device_key {
        let key = DeviceTokenKey::new(&SecretBytes::new(vec![byte; 32]))?;
        builder = builder.device_token_key(Arc::new(key));
    }
    builder.build()
}

impl Site {
    async fn new(limit: u32) -> Result<Self, AuthError> {
        let store = Arc::new(MemoryAuthStore::new());
        let clock = Arc::new(ManualClock::new(start()?));
        let service = service(store.clone(), clock.clone(), Some(limit), Some(7))?;
        let realm = RealmId::new();
        let registration = service
            .register(RegisterRequest {
                realm_id: realm,
                email: EMAIL.to_owned(),
                password: SecretString::new(PASSWORD),
                device: DeviceContext::default(),
            })
            .await?;
        let token = SecretString::new(registration.verification.token.expose_secret());
        service.verify_email(realm, &token).await?;
        let LoginOutcome::Authenticated(owner) = service
            .login(request(realm, EMAIL, PASSWORD, "home"))
            .await?
        else {
            return Err(AuthError::invalid_credentials());
        };
        Ok(Self {
            service,
            store,
            clock,
            realm,
            owner,
        })
    }

    async fn code(&self, email: &str, password: &str, network: &str) -> Option<ErrorCode> {
        let request = request(self.realm, email, password, network);
        code(self.service.login(request).await)
    }

    /// `count` wrong passwords, each from a network of its own and 40 minutes
    /// after the last, so no window of the other keys fills up.
    async fn guess(&self, email: &str, count: u32) -> Result<(), AuthError> {
        for attempt in 0..count {
            assert_eq!(
                self.code(email, WRONG, &format!("botnet-{attempt}")).await,
                Some(ErrorCode::InvalidCredentials),
                "attempt {attempt}"
            );
            self.clock.advance(Duration::minutes(40))?;
        }
        Ok(())
    }

    async fn device_token(&self) -> Result<SecretString, AuthError> {
        self.service
            .issue_device_token(self.realm, &self.owner.user)
            .await?
            .ok_or_else(AuthError::crypto_failure)
    }

    async fn login_with(
        &self,
        password: &str,
        network: &str,
        token: &SecretString,
    ) -> Option<ErrorCode> {
        let mut request = request(self.realm, EMAIL, password, network);
        request.device_token = Some(SecretString::new(token.expose_secret()));
        code(self.service.login(request).await)
    }
}

fn request(realm_id: RealmId, email: &str, password: &str, network: &str) -> LoginRequest {
    LoginRequest {
        realm_id,
        email: email.to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        device: DeviceContext {
            network_hash: Some(network.to_owned()),
            ..DeviceContext::default()
        },
        trusted_device_token: None,
        device_token: None,
    }
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[tokio::test]
async fn a_hundred_wrong_passwords_from_a_hundred_networks_stop_the_password()
-> Result<(), AuthError> {
    let site = Site::new(100).await?;
    // The right password, a wrong one and an address without an account: all
    // get the same answer, so the ceiling tells nothing about any of them.
    for email in [EMAIL, UNKNOWN] {
        site.guess(email, 100).await?;
        for password in [WRONG, PASSWORD] {
            assert_eq!(
                site.code(email, password, "elsewhere").await,
                Some(ErrorCode::PasswordResetRequired),
                "{email}"
            );
        }
    }
    // It does not wear off by itself.
    site.clock.advance(Duration::days(300))?;
    assert_eq!(
        site.code(EMAIL, PASSWORD, "elsewhere").await,
        Some(ErrorCode::PasswordResetRequired)
    );
    Ok(())
}

#[tokio::test]
async fn a_right_password_starts_the_count_again() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    for _ in 0..3 {
        site.guess(EMAIL, 9).await?;
        assert_eq!(site.code(EMAIL, PASSWORD, "home").await, None);
    }
    Ok(())
}

#[tokio::test]
async fn a_browser_the_owner_used_is_not_stopped_and_has_its_own_budget() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    let (laptop, phone) = (site.device_token().await?, site.device_token().await?);
    site.guess(EMAIL, 10).await?;
    assert_eq!(
        site.code(EMAIL, PASSWORD, "home").await,
        Some(ErrorCode::PasswordResetRequired)
    );

    // Whoever holds one token guesses ten times an hour with it, from any
    // network, and does not spend the other browser's budget.
    for attempt in 0..10 {
        let network = format!("thief-{attempt}");
        assert_eq!(
            site.login_with(WRONG, &network, &laptop).await,
            Some(ErrorCode::InvalidCredentials)
        );
    }
    assert_eq!(
        site.login_with(PASSWORD, "thief", &laptop).await,
        Some(ErrorCode::RateLimited)
    );
    assert_eq!(site.login_with(PASSWORD, "home", &phone).await, None);
    // The owner proved the password: the strangers' streak is over.
    assert_eq!(site.code(EMAIL, PASSWORD, "new laptop").await, None);
    Ok(())
}

#[tokio::test]
async fn a_token_of_another_account_or_key_changes_nothing() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    let forged = service(site.store.clone(), site.clock.clone(), Some(10), Some(8))?
        .issue_device_token(site.realm, &site.owner.user)
        .await?
        .ok_or_else(AuthError::crypto_failure)?;
    let mut others = Vec::new();
    for (realm_id, email) in [
        (RealmId::new(), EMAIL),
        (site.realm, "stranger@example.com"),
    ] {
        let other = site
            .service
            .register(RegisterRequest {
                realm_id,
                email: email.to_owned(),
                password: SecretString::new(PASSWORD),
                device: DeviceContext::default(),
            })
            .await?;
        let token = site
            .service
            .issue_device_token(realm_id, &other.user)
            .await?
            .ok_or_else(AuthError::crypto_failure)?;
        others.push(token);
    }
    others.extend([forged, SecretString::new("junk")]);
    site.guess(EMAIL, 10).await?;
    for token in others {
        assert_eq!(
            site.login_with(PASSWORD, "home", &token).await,
            Some(ErrorCode::PasswordResetRequired)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_trusted_device_is_not_stopped_either() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    let access = || SecretString::new(site.owner.tokens.access_token.expose_secret());
    let enrollment = site
        .service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: site.realm,
            access_token: access(),
            password: SecretString::new(PASSWORD),
            issuer: "Example".to_owned(),
        })
        .await?;
    let totp = test_totp(
        enrollment.base32_secret.expose_secret(),
        site.clock.now().timestamp(),
    )?;
    let grant = site
        .service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: site.realm,
            access_token: access(),
            enrollment_id: enrollment.id,
            code: SecretString::new(totp),
            trust_current_device: true,
        })
        .await?
        .trusted_device_grant
        .ok_or_else(AuthError::crypto_failure)?;
    site.guess(EMAIL, 10).await?;
    let trusted = |password: &str, network: &str| {
        let mut request = request(site.realm, EMAIL, password, network);
        request.trusted_device_token = Some(SecretString::new(grant.token.expose_secret()));
        request
    };
    // Alone, it has the budget of any other known browser.
    for attempt in 0..10 {
        let guess = trusted(WRONG, &format!("thief-{attempt}"));
        assert_eq!(
            code(site.service.login(guess).await),
            Some(ErrorCode::InvalidCredentials)
        );
    }
    assert_eq!(
        code(site.service.login(trusted(PASSWORD, "thief")).await),
        Some(ErrorCode::RateLimited)
    );
    site.clock.advance(Duration::hours(2))?;
    assert!(matches!(
        site.service.login(trusted(PASSWORD, "home")).await?,
        LoginOutcome::Authenticated(_)
    ));
    Ok(())
}

#[tokio::test]
async fn the_cleanup_job_keeps_the_count() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    site.guess(EMAIL, 9).await?;
    site.clock.advance(Duration::days(8))?;
    let retention = site.service.minimum_purge_retention();
    site.service.purge_expired(retention, 1_000).await?;
    site.guess(EMAIL, 1).await?;
    assert_eq!(
        site.code(EMAIL, PASSWORD, "home").await,
        Some(ErrorCode::PasswordResetRequired)
    );
    Ok(())
}

#[tokio::test]
async fn a_new_password_ends_every_device_token() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    let old = site.device_token().await?;
    let issued = site
        .service
        .request_password_reset(site.realm, EMAIL.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    site.service
        .reset_password(ResetPasswordRequest {
            realm_id: site.realm,
            reset_token: SecretString::new(issued.token.expose_secret()),
            new_password: SecretString::new(NEW_PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    let new = site.device_token().await?;
    site.guess(EMAIL, 10).await?;
    assert_eq!(
        site.login_with(NEW_PASSWORD, "home", &old).await,
        Some(ErrorCode::PasswordResetRequired)
    );
    assert_eq!(site.login_with(NEW_PASSWORD, "home", &new).await, None);
    Ok(())
}

#[tokio::test]
async fn without_a_limit_there_are_no_device_tokens() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    let unlimited = service(site.store.clone(), site.clock.clone(), None, Some(7))?;
    let token = unlimited
        .issue_device_token(site.realm, &site.owner.user)
        .await?;
    assert!(token.is_none());
    Ok(())
}

#[tokio::test]
async fn a_stolen_session_runs_out_of_guesses() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    let attempt = async |access: &SecretString, password: &str| {
        code(
            site.service
                .begin_totp_enrollment(BeginTotpEnrollmentRequest {
                    realm_id: site.realm,
                    access_token: SecretString::new(access.expose_secret()),
                    password: SecretString::new(password),
                    issuer: "Example".to_owned(),
                })
                .await,
        )
    };
    let mut access = SecretString::new(site.owner.tokens.access_token.expose_secret());
    let mut refresh = SecretString::new(site.owner.tokens.refresh_token.expose_secret());
    // Five every half hour: the short window alone would go on forever.
    for _ in 0..2 {
        for _ in 0..5 {
            assert_eq!(
                attempt(&access, WRONG).await,
                Some(ErrorCode::InvalidCredentials)
            );
        }
        site.clock.advance(Duration::minutes(31))?;
        let next = site
            .service
            .refresh(RefreshRequest {
                realm_id: site.realm,
                refresh_token: refresh,
            })
            .await?;
        access = SecretString::new(next.tokens.access_token.expose_secret());
        refresh = SecretString::new(next.tokens.refresh_token.expose_secret());
    }
    assert_eq!(
        attempt(&access, PASSWORD).await,
        Some(ErrorCode::PasswordResetRequired)
    );
    // The owner signs in as before: the count is the session's.
    assert_eq!(site.code(EMAIL, PASSWORD, "home").await, None);
    Ok(())
}

#[tokio::test]
async fn an_address_starts_clean_with_its_account() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    // Strangers guessed at the address before it had an account.
    site.guess(UNKNOWN, 10).await?;
    let registration = site
        .service
        .register(RegisterRequest {
            realm_id: site.realm,
            email: UNKNOWN.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    let token = SecretString::new(registration.verification.token.expose_secret());
    site.service.verify_email(site.realm, &token).await?;
    assert_eq!(site.code(UNKNOWN, PASSWORD, "home").await, None);
    Ok(())
}

#[tokio::test]
async fn a_reset_and_an_administrator_open_the_password_again() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    site.guess(EMAIL, 10).await?;
    let issued = site
        .service
        .request_password_reset(site.realm, EMAIL.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    site.service
        .reset_password(ResetPasswordRequest {
            realm_id: site.realm,
            reset_token: SecretString::new(issued.token.expose_secret()),
            new_password: SecretString::new(NEW_PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    assert_eq!(site.code(EMAIL, NEW_PASSWORD, "home").await, None);

    site.guess(EMAIL, 10).await?;
    assert_eq!(
        site.code(EMAIL, NEW_PASSWORD, "home").await,
        Some(ErrorCode::PasswordResetRequired)
    );
    // The account was never disabled, so nothing but the count changes.
    let user_id = site.owner.user.id;
    assert!(!site.service.enable_account(site.realm, user_id).await?);
    assert_eq!(site.code(EMAIL, NEW_PASSWORD, "home").await, None);
    Ok(())
}

/// An ordinary lock written by an instance whose clock runs ahead still reads
/// as one: `password_reset_required` would send the owner to a needless reset.
#[tokio::test]
async fn an_ordinary_lock_is_never_taken_for_the_ceiling() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    let ahead = Arc::new(ManualClock::new(site.clock.now() + Duration::minutes(5)));
    let other = service(site.store.clone(), ahead, Some(10), Some(7))?;
    for _ in 0..5 {
        let request = request(site.realm, EMAIL, WRONG, "home");
        assert_eq!(
            code(other.login(request).await),
            Some(ErrorCode::InvalidCredentials)
        );
    }
    assert_eq!(
        site.code(EMAIL, PASSWORD, "home").await,
        Some(ErrorCode::RateLimited)
    );
    Ok(())
}

#[test]
fn the_ceiling_is_off_by_default_and_needs_the_device_key() -> Result<(), AuthError> {
    assert_eq!(AuthConfig::default().max_consecutive_failures, None);
    let build = |limit, key| {
        let clock = Arc::new(ManualClock::new(start()?));
        service(Arc::new(MemoryAuthStore::new()), clock, limit, key)
    };
    assert_eq!(code(build(Some(100), None)), Some(ErrorCode::Misconfigured));
    for limit in [10, 100] {
        assert!(build(Some(limit), Some(7)).is_ok(), "{limit}");
    }
    for limit in [0, 9, 101] {
        assert!(build(Some(limit), Some(7)).is_err(), "{limit}");
    }
    let mut config = AuthConfig {
        max_consecutive_failures: Some(100),
        ..AuthConfig::default()
    };
    config.account_attempts.lockout = Duration::days(31);
    assert!(config.validate().is_err());
    Ok(())
}

fn proof() -> AuthenticatorManagementProof {
    AuthenticatorManagementProof::Password {
        password: SecretString::new(PASSWORD),
        second_factor: None,
    }
}

#[tokio::test]
async fn a_new_address_starts_clean() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    let change = site
        .service
        .request_email_change(RequestEmailChangeRequest {
            realm_id: site.realm,
            access_token: SecretString::new(site.owner.tokens.access_token.expose_secret()),
            new_email: UNKNOWN.to_owned(),
            proof: proof(),
        })
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    // Ten guesses in ten minutes: the link is good for an hour.
    for attempt in 0..10 {
        let network = format!("botnet-{attempt}");
        assert!(site.code(UNKNOWN, WRONG, &network).await.is_some());
        site.clock.advance(Duration::minutes(5))?;
    }
    let token = SecretString::new(change.token.expose_secret());
    let confirmed = site
        .service
        .confirm_email_change(site.realm, &token)
        .await?;
    // The account key slows guesses down for a while; the ceiling is gone.
    site.clock.advance(Duration::days(2))?;
    assert_eq!(site.code(UNKNOWN, PASSWORD, "home").await, None);
    // The way back too.
    site.guess(EMAIL, 10).await?;
    let undo = SecretString::new(confirmed.revert.token.expose_secret());
    site.service.revert_email_change(site.realm, &undo).await?;
    assert_eq!(site.code(EMAIL, PASSWORD, "home").await, None);
    Ok(())
}

#[tokio::test]
async fn the_count_goes_with_the_account() -> Result<(), AuthError> {
    let site = Site::new(10).await?;
    site.service
        .request_account_deletion(AccountDeletionRequest {
            realm_id: site.realm,
            access_token: SecretString::new(site.owner.tokens.access_token.expose_secret()),
            proof: proof(),
        })
        .await?;
    site.guess(EMAIL, 10).await?;
    assert_eq!(
        site.code(EMAIL, WRONG, "elsewhere").await,
        Some(ErrorCode::PasswordResetRequired)
    );
    site.clock.advance(Duration::days(15))?;
    assert_eq!(site.service.purge_deleted_accounts(10).await?, 1);
    assert_eq!(
        site.code(EMAIL, WRONG, "elsewhere").await,
        Some(ErrorCode::InvalidCredentials)
    );
    Ok(())
}

/// Signing an address up must not tell a stranger whether it had an account.
#[tokio::test]
async fn a_sign_up_tells_nothing_through_the_counters() -> Result<(), AuthError> {
    const THEIRS: &str = "Strangers harbor lantern 60";
    // The ceiling, then the lock of one address and network.
    for ceiling in [true, false] {
        let site = Site::new(10).await?;
        let mut answers = Vec::new();
        for email in [EMAIL, UNKNOWN] {
            if ceiling {
                site.guess(email, 10).await?;
            }
            let _taken_or_not = site
                .service
                .register(RegisterRequest {
                    realm_id: site.realm,
                    email: email.to_owned(),
                    password: SecretString::new(THEIRS),
                    device: DeviceContext::default(),
                })
                .await;
            for password in [WRONG, WRONG, WRONG, WRONG, THEIRS, WRONG] {
                // A host answers an unverified account as a wrong password.
                let code = site.code(email, password, "stranger").await;
                answers.push(match code {
                    Some(ErrorCode::AccountUnverified) => Some(ErrorCode::InvalidCredentials),
                    code => code,
                });
            }
        }
        let (taken, free) = answers.split_at(6);
        assert_eq!(taken, free, "ceiling: {ceiling}");
        assert_eq!(
            free.last(),
            Some(&Some(if ceiling {
                ErrorCode::PasswordResetRequired
            } else {
                ErrorCode::RateLimited
            }))
        );
    }
    Ok(())
}
