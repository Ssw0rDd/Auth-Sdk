//! Attack signals: each event moves its signal once, with closed values, and
//! writes one `sdk_auth::audit` log line that carries no address or secret.

use std::cell::RefCell;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeZone, Utc};
use sdk_auth_core::{
    AtomicSecurityCounters, AuthConfig, AuthService, AuthServiceBuilder,
    BeginTotpEnrollmentRequest, BreachCheckMode, BreachMark, BreachMarkKey, BreachMarks,
    BreachUnavailable, Clock, CompleteLoginRequest, CompromisedPasswordPolicy,
    ConfirmTotpEnrollmentRequest, LoginBreachCheck, LoginFailureMethod, LoginFailureReason,
    LoginOutcome, LoginRequest, PasswordBreachChecker, RateLimitScope, RefreshRequest,
    RegisterRequest, SecondFactorKind, SecondFactorProof, SecuritySignal, SecuritySignals,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};
use sha1::Digest as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use zeroize::Zeroizing;

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const EMAIL: &str = "pat.reis@example.com";
const UNKNOWN: &str = "canary.nobody@example.com";
const PASSWORD: &str = "Unlisted harbor lantern 58";

#[derive(Default)]
struct Recorder(Mutex<Vec<SecuritySignal>>);

impl SecuritySignals for Recorder {
    fn record(&self, signal: SecuritySignal) {
        if let Ok(mut seen) = self.0.lock() {
            seen.push(signal);
        }
    }
}

impl Recorder {
    fn take(&self) -> Vec<SecuritySignal> {
        self.0
            .lock()
            .map(|mut seen| std::mem::take(&mut *seen))
            .unwrap_or_default()
    }
}

thread_local! {
    /// What the test subscriber wrote on this thread. Each test runs on its
    /// own thread and `#[tokio::test]` keeps its runtime there, so a test
    /// reads only its own lines.
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// The writer of the one test subscriber: it appends to this thread's log.
struct ThreadLog;

impl io::Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        LOGGED.with(|logged| logged.borrow_mut().extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The log lines of the running test.
struct Log;

impl Log {
    fn text(&self) -> String {
        LOGGED.with(|logged| String::from_utf8_lossy(&logged.borrow()).into_owned())
    }
}

/// Installs, once for this test binary, the global subscriber every test
/// logs to, and empties the running test's log. Every test of this file calls
/// it before anything logs, so no callsite is registered before the
/// subscriber is.
///
/// One global subscriber rather than a `set_default` per test: with scoped
/// subscribers, a test that has none can leave an audit callsite cached as
/// "never" while another test installs its own, which then sees no line
/// (it happened on macOS runners).
fn logs() -> Log {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    let installed = *INSTALLED.get_or_init(|| {
        tracing_subscriber::fmt()
            .with_writer(|| ThreadLog)
            .with_ansi(false)
            .without_time()
            .finish()
            .try_init()
            .is_ok()
    });
    assert!(installed, "the test subscriber is the global one");
    LOGGED.with(|logged| logged.borrow_mut().clear());
    Log
}

/// The builder of a service over a fresh store that sends its signals to
/// `signals`, for a test that sets more before it builds.
fn new_builder(
    signals: Arc<dyn SecuritySignals>,
) -> Result<(AuthServiceBuilder, Arc<MemoryAuthStore>), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let builder = AuthService::builder()
        .store(Arc::clone(&store) as _)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "signals",
            vec![VaultKey::new("signals", SecretBytes::new(vec![0x31; 32]))?],
        )?))
        .security_signals(signals)
        .config(AuthConfig::default());
    Ok((builder, store))
}

fn service(recorder: &Arc<Recorder>) -> Result<(AuthService, Arc<MemoryAuthStore>), AuthError> {
    let (builder, store) = new_builder(Arc::clone(recorder) as _)?;
    Ok((builder.build()?, store))
}

async fn sign_up(service: &AuthService, realm: RealmId) -> Result<(), AuthError> {
    let registration = service
        .register(RegisterRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    service
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    Ok(())
}

fn request(realm: RealmId, email: &str, password: &str) -> LoginRequest {
    LoginRequest {
        realm_id: realm,
        email: email.to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    }
}

const PASSWORD_FAILURE: SecuritySignal = SecuritySignal::LoginFailure {
    method: LoginFailureMethod::Password,
    reason: LoginFailureReason::InvalidCredentials,
};

#[tokio::test]
async fn a_failed_sign_in_is_one_signal_and_one_log_line_for_either_address()
-> Result<(), AuthError> {
    let log = logs();
    let recorder = Arc::new(Recorder::default());
    let (service, _store) = service(&recorder)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    assert!(recorder.take().is_empty());

    // A wrong password for a real account and any password for an unknown
    // address are the same answer, the same signal and the same log line.
    for email in [EMAIL, UNKNOWN] {
        let refused = service
            .login(request(realm, email, "Not the password at all 7"))
            .await
            .err()
            .map(|error| error.code());
        assert_eq!(refused, Some(ErrorCode::InvalidCredentials));
        assert_eq!(recorder.take(), vec![PASSWORD_FAILURE]);
    }
    // A correct sign-in is not a failure.
    service.login(request(realm, EMAIL, PASSWORD)).await?;
    assert!(recorder.take().is_empty());

    let text = log.text();
    assert_eq!(text.matches("login_failed").count(), 2, "{text}");
    assert_eq!(text.matches("sdk_auth::audit").count(), 2, "{text}");
    assert!(text.contains("method=\"password\""), "{text}");
    assert!(text.contains("reason=\"invalid_credentials\""), "{text}");
    for secret in [EMAIL, UNKNOWN, PASSWORD, "Not the password", "@"] {
        assert!(!text.contains(secret), "{secret} reached the log: {text}");
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_attempt_over_the_limit_is_a_rate_limit_signal_not_a_failure()
-> Result<(), AuthError> {
    logs();
    let recorder = Arc::new(Recorder::default());
    let (service, _store) = service(&recorder)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    let mut failures = 0_usize;
    let mut limited = 0_usize;
    for _ in 0..40 {
        let refused = service
            .login(request(realm, EMAIL, "Not the password at all 7"))
            .await
            .err()
            .map(|error| error.code());
        if refused == Some(ErrorCode::RateLimited) {
            limited += 1;
            break;
        }
        // Until the limit, a wrong password is the only answer there is.
        assert_eq!(refused, Some(ErrorCode::InvalidCredentials));
        failures += 1;
    }
    assert_eq!(limited, 1, "the account never hit its limit");
    let seen = recorder.take();
    assert_eq!(
        seen.iter().filter(|s| **s == PASSWORD_FAILURE).count(),
        failures
    );
    assert_eq!(
        seen.iter()
            .filter(|s| **s
                == SecuritySignal::RateLimited {
                    scope: RateLimitScope::Account
                })
            .count(),
        1
    );
    assert_eq!(seen.len(), failures + 1);
    Ok(())
}

#[tokio::test]
async fn a_reused_refresh_token_is_one_signal() -> Result<(), AuthError> {
    logs();
    let recorder = Arc::new(Recorder::default());
    let (service, _store) = service(&recorder)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    let LoginOutcome::Authenticated(signed_in) =
        service.login(request(realm, EMAIL, PASSWORD)).await?
    else {
        return Err(AuthError::invalid_credentials());
    };
    let first = SecretString::new(signed_in.tokens.refresh_token.expose_secret());
    service
        .refresh(RefreshRequest {
            realm_id: realm,
            refresh_token: SecretString::new(first.expose_secret()),
        })
        .await?;
    assert!(recorder.take().is_empty());
    let replay = service
        .refresh(RefreshRequest {
            realm_id: realm,
            refresh_token: first,
        })
        .await
        .err()
        .map(|error| error.code());
    assert_eq!(replay, Some(ErrorCode::TokenReused));
    assert_eq!(recorder.take(), vec![SecuritySignal::RefreshTokenReuse]);
    Ok(())
}

#[tokio::test]
async fn a_wrong_second_factor_is_one_signal_per_method() -> Result<(), AuthError> {
    logs();
    let recorder = Arc::new(Recorder::default());
    let (service, _store) = service(&recorder)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    let LoginOutcome::Authenticated(signed_in) =
        service.login(request(realm, EMAIL, PASSWORD)).await?
    else {
        return Err(AuthError::invalid_credentials());
    };
    let access = || SecretString::new(signed_in.tokens.access_token.expose_secret());
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access(),
            password: SecretString::new(PASSWORD),
            issuer: "Signals".to_owned(),
        })
        .await?;
    let code = test_totp(
        enrollment.base32_secret.expose_secret(),
        Utc::now().timestamp(),
    )?;
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access(),
            enrollment_id: enrollment.id,
            code: SecretString::new(code),
            trust_current_device: false,
        })
        .await?;
    assert!(recorder.take().is_empty());

    for (proof, kind) in [
        (
            SecondFactorProof::Totp(SecretString::new("000000")),
            SecondFactorKind::Totp,
        ),
        (
            SecondFactorProof::RecoveryCode(SecretString::new("0123-4567-89AB-CDEF")),
            SecondFactorKind::RecoveryCode,
        ),
    ] {
        let LoginOutcome::SecondFactorRequired(challenge) =
            service.login(request(realm, EMAIL, PASSWORD)).await?
        else {
            return Err(AuthError::invalid_credentials());
        };
        let refused = service
            .complete_login(CompleteLoginRequest {
                realm_id: realm,
                challenge_token: SecretString::new(challenge.token.expose_secret()),
                proof,
                trust_device: false,
            })
            .await
            .err()
            .map(|error| error.code());
        assert_eq!(refused, Some(ErrorCode::SecondFactorInvalid));
        assert_eq!(
            recorder.take(),
            vec![SecuritySignal::SecondFactorFailure { method: kind }]
        );
    }
    Ok(())
}

/// A trusted-device token that was already rotated comes back: the sign-in
/// falls back to the second factor, and the replay is one signal and one log
/// line with no address, password or token. The legitimate use of the grant
/// before it raises nothing.
#[tokio::test]
async fn a_replayed_trusted_device_token_is_one_signal_and_one_log_line() -> Result<(), AuthError> {
    let log = logs();
    let instant = Utc
        .with_ymd_and_hms(2026, 7, 28, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let recorder = Arc::new(Recorder::default());
    let (builder, _store) = new_builder(Arc::clone(&recorder) as _)?;
    let service = builder.clock(Arc::clone(&clock) as _).build()?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    let LoginOutcome::Authenticated(signed_in) =
        service.login(request(realm, EMAIL, PASSWORD)).await?
    else {
        return Err(AuthError::invalid_credentials());
    };
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(signed_in.tokens.access_token.expose_secret()),
            password: SecretString::new(PASSWORD),
            issuer: "Signals".to_owned(),
        })
        .await?;
    let secret = enrollment.base32_secret.expose_secret();
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(signed_in.tokens.access_token.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(secret, clock.now().timestamp())?),
            trust_current_device: false,
        })
        .await?;

    // A second sign-in with the code of the next period trusts the device.
    clock.advance(Duration::seconds(30))?;
    let LoginOutcome::SecondFactorRequired(challenge) =
        service.login(request(realm, EMAIL, PASSWORD)).await?
    else {
        return Err(AuthError::invalid_credentials());
    };
    let trusted = service
        .complete_login(CompleteLoginRequest {
            realm_id: realm,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::Totp(SecretString::new(test_totp(
                secret,
                clock.now().timestamp(),
            )?)),
            trust_device: true,
        })
        .await?;
    let first = trusted
        .trusted_device_grant
        .as_ref()
        .map(|grant| grant.token.expose_secret().to_owned())
        .ok_or_else(AuthError::storage_unavailable)?;
    assert!(recorder.take().is_empty());

    let with_token = |token: &str| LoginRequest {
        trusted_device_token: Some(SecretString::new(token)),
        ..request(realm, EMAIL, PASSWORD)
    };
    let LoginOutcome::Authenticated(rotated) = service.login(with_token(&first)).await? else {
        return Err(AuthError::invalid_credentials());
    };
    let second = rotated
        .trusted_device_grant
        .as_ref()
        .map(|grant| grant.token.expose_secret().to_owned())
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_ne!(first, second);
    assert!(
        recorder.take().is_empty(),
        "the use of a grant is not a signal"
    );

    // The first token was rotated away: presenting it again is a replay, the
    // sign-in asks for the second factor, and nothing else is raised.
    let replay = service.login(with_token(&first)).await?;
    assert!(matches!(replay, LoginOutcome::SecondFactorRequired(_)));
    assert_eq!(recorder.take(), vec![SecuritySignal::TrustedDeviceReplay]);

    let text = log.text();
    assert_eq!(text.matches("sdk_auth::audit").count(), 1, "{text}");
    assert_eq!(text.matches("trusted_device_replay").count(), 1, "{text}");
    for canary in [EMAIL, PASSWORD, first.as_str(), second.as_str(), "@"] {
        assert!(!text.contains(canary), "{canary} reached the log: {text}");
    }
    Ok(())
}

/// Passwords the breach source lists, by the SHA-1 it is asked about.
#[derive(Default)]
struct Listed(Mutex<Vec<[u8; 20]>>);

impl Listed {
    fn add(&self, password: &str) {
        let mut digest = [0_u8; 20];
        digest.copy_from_slice(&sha1::Sha1::digest(password.as_bytes()));
        if let Ok(mut listed) = self.0.lock() {
            listed.push(digest);
        }
    }
}

#[async_trait]
impl PasswordBreachChecker for Listed {
    async fn check(&self, sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        Ok(self.0.lock().is_ok_and(|listed| listed.contains(&**sha1)))
    }
}

/// Marks that cannot be read or written, as a Redis outage would leave them.
struct Unreadable;

#[async_trait]
impl BreachMarks for Unreadable {
    async fn get(
        &self,
        _key: BreachMarkKey,
        _now: DateTime<Utc>,
    ) -> Result<Option<BreachMark>, AuthError> {
        Err(AuthError::dependency_unavailable())
    }

    async fn put(
        &self,
        _key: BreachMarkKey,
        _mark: BreachMark,
        _now: DateTime<Utc>,
        _ttl: Duration,
    ) -> Result<(), AuthError> {
        Err(AuthError::dependency_unavailable())
    }
}

fn total(counters: &AtomicSecurityCounters, only: Option<&str>) -> u64 {
    counters
        .snapshot()
        .iter()
        .filter(|counter| only.is_none_or(|name| counter.name == name))
        .map(|counter| counter.value)
        .sum()
}

/// A correct password that the sign-in refuses for another reason is not a
/// failed sign-in: neither a password marked compromised under
/// `require_change` (`password_change_required`) nor marks that cannot be
/// read under it (`dependency_unavailable`) move `login_failures_total`, or
/// any other series. A wrong password on the same service does, once.
#[tokio::test]
async fn a_forced_password_change_and_an_outage_are_not_failed_sign_ins() -> Result<(), AuthError> {
    logs();
    let counters = Arc::new(AtomicSecurityCounters::new());
    let listed = Arc::new(Listed::default());
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});

    let (builder, store) = new_builder(Arc::clone(&counters) as _)?;
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::RequireChange, Arc::clone(&wake))
        .audit_store(Arc::clone(&store) as _);
    let service = builder
        .login_breach_check(check)
        .password_breach_checker(Arc::clone(&listed) as _, BreachCheckMode::Api)
        .build()?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    service.login(request(realm, EMAIL, PASSWORD)).await?;
    listed.add(PASSWORD);
    assert_eq!(worker.run_queued().await, 1);
    let forced = service
        .login(request(realm, EMAIL, PASSWORD))
        .await
        .err()
        .map(|error| error.code());
    assert_eq!(forced, Some(ErrorCode::PasswordChangeRequired));
    assert_eq!(total(&counters, None), 0);

    let (builder, store) = new_builder(Arc::clone(&counters) as _)?;
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::RequireChange, wake)
        .marks(Arc::new(Unreadable))
        .audit_store(Arc::clone(&store) as _);
    let service = builder
        .login_breach_check(check)
        .password_breach_checker(Arc::new(Listed::default()), BreachCheckMode::Api)
        .build()?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    let outage = service
        .login(request(realm, EMAIL, PASSWORD))
        .await
        .err()
        .map(|error| error.code());
    assert_eq!(outage, Some(ErrorCode::DependencyUnavailable));
    assert_eq!(total(&counters, None), 0);

    // The counters are live on this service: a wrong password moves one.
    let wrong = service
        .login(request(realm, EMAIL, "Not the password at all 7"))
        .await
        .err()
        .map(|error| error.code());
    assert_eq!(wrong, Some(ErrorCode::InvalidCredentials));
    assert_eq!(total(&counters, Some("sdk_auth_login_failures_total")), 1);
    assert_eq!(total(&counters, None), 1);
    Ok(())
}
