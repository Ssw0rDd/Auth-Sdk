//! The login stage of the breach check: after a correct password, the
//! account's password is looked up off the sign-in path, once per password
//! and recheck period. A breached one is marked and recorded, and the next
//! correct sign-in follows the policy; under `require_change` the finding
//! also ends the sessions the account has open. The lookup fails open, and
//! so do marks that cannot be read under `flag`; under `require_change` they
//! fail the sign-in.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sdk_auth_core::{
    AuditStore, AuthConfig, AuthFlow, AuthFlowIntent, AuthFlowStatus, AuthFlowStep, AuthFlowStore,
    AuthService, AuthServiceBuilder, Authentication, BeginTotpEnrollmentRequest, BreachCheckCounts,
    BreachCheckMode, BreachMark, BreachMarkKey, BreachMarks, BreachMetrics, BreachUnavailable,
    COMPROMISED_MARK_DAYS, CompromisedPasswordPolicy, ConfirmTotpEnrollmentRequest, EventStore,
    FlowReceiptOperation, IdentityStore, LoginBreachCheck, LoginOutcome, LoginRequest,
    MemoryBreachMarks, PasswordBreachChecker, PrimaryAuthMethod, RegisterRequest,
    ResetPasswordRequest,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{
    AuditActor, AuditRecord, AuthEventKind, DeviceContext, RealmId, SecretBytes, SecretString,
};
use sha1::Digest as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use zeroize::Zeroizing;

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const EMAIL: &str = "pat.reis@example.com";
const LISTED_LATER: &str = "Unlisted harbor lantern 58";
const REPLACEMENT: &str = "Another unlisted passphrase 31";

/// Reports the passwords listed so far, or nothing while `down`; counts its
/// calls.
#[derive(Default)]
struct Source {
    listed: Mutex<Vec<[u8; 20]>>,
    down: AtomicBool,
    calls: AtomicUsize,
}

impl Source {
    fn list(&self, password: &str) {
        let mut digest = [0_u8; 20];
        digest.copy_from_slice(&sha1::Sha1::digest(password.as_bytes()));
        if let Ok(mut listed) = self.listed.lock() {
            listed.push(digest);
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PasswordBreachChecker for Source {
    async fn check(&self, sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(BreachUnavailable::Connect);
        }
        Ok(self
            .listed
            .lock()
            .map_or(false, |listed| listed.contains(&**sha1)))
    }
}

/// Counts the wake-ups of the host's workers.
#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wakes {
    fn hook(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
        let wakes = Arc::clone(self);
        Arc::new(move || {
            wakes.0.fetch_add(1, Ordering::SeqCst);
        })
    }

    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Marks that cannot be read or written.
struct Broken;

#[async_trait]
impl BreachMarks for Broken {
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

/// Marks in memory that a test can break, as a Redis outage would, or wipe,
/// as an eviction or a flush would, and that remember every `put`.
#[derive(Default)]
struct Probe {
    inner: Mutex<Arc<MemoryBreachMarks>>,
    broken: AtomicBool,
    puts: Mutex<Vec<(BreachMark, Duration)>>,
}

impl Probe {
    fn marks(&self) -> Arc<MemoryBreachMarks> {
        self.inner.lock().map_or_else(
            |_| Arc::new(MemoryBreachMarks::new()),
            |inner| Arc::clone(&inner),
        )
    }

    fn set_broken(&self, broken: bool) {
        self.broken.store(broken, Ordering::SeqCst);
    }

    fn wipe(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            *inner = Arc::new(MemoryBreachMarks::new());
        }
    }

    fn puts(&self) -> Vec<(BreachMark, Duration)> {
        self.puts
            .lock()
            .map_or_else(|_| Vec::new(), |puts| puts.clone())
    }
}

#[async_trait]
impl BreachMarks for Probe {
    async fn get(
        &self,
        key: BreachMarkKey,
        now: DateTime<Utc>,
    ) -> Result<Option<BreachMark>, AuthError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(AuthError::dependency_unavailable());
        }
        self.marks().get(key, now).await
    }

    async fn put(
        &self,
        key: BreachMarkKey,
        mark: BreachMark,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<(), AuthError> {
        if let Ok(mut puts) = self.puts.lock() {
            puts.push((mark, ttl));
        }
        self.marks().put(key, mark, now, ttl).await
    }
}

/// An audit store that writes records only inside the request that caused
/// them: `append_audit` is the trait's default.
struct NoAppend;

#[async_trait]
impl AuditStore for NoAppend {
    async fn list_audit_records(
        &self,
        _realm_id: RealmId,
        _before: Option<DateTime<Utc>>,
        _limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        Ok(Vec::new())
    }
}

/// Collects what is logged.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("log sink poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink {
    fn count(&self, text: &str) -> usize {
        self.0.lock().map_or(0, |logged| {
            String::from_utf8_lossy(&logged).matches(text).count()
        })
    }
}

fn build(
    store: &Arc<MemoryAuthStore>,
    source: Option<Arc<Source>>,
    check: LoginBreachCheck,
) -> Result<AuthService, AuthError> {
    build_with(store, source, check.audit_store(Arc::clone(store) as _))
}

/// [`build`] with the check's audit store left as given.
fn build_with(
    store: &Arc<MemoryAuthStore>,
    source: Option<Arc<Source>>,
    check: LoginBreachCheck,
) -> Result<AuthService, AuthError> {
    builder(store, source, check)?.build()
}

/// The builder [`build_with`] finishes, for a test that sets more.
fn builder(
    store: &Arc<MemoryAuthStore>,
    source: Option<Arc<Source>>,
    check: LoginBreachCheck,
) -> Result<AuthServiceBuilder, AuthError> {
    let mut builder = AuthService::builder()
        .store(Arc::clone(store) as _)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "login-breach",
            vec![VaultKey::new(
                "login-breach",
                SecretBytes::new(vec![0x24; 32]),
            )?],
        )?))
        .login_breach_check(check)
        .config(AuthConfig::default());
    if let Some(source) = source {
        builder = builder.password_breach_checker(source, BreachCheckMode::Api);
    }
    Ok(builder)
}

async fn sign_up(service: &AuthService, realm: RealmId) -> Result<(), AuthError> {
    let registration = service
        .register(RegisterRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(LISTED_LATER),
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

async fn login(
    service: &AuthService,
    realm: RealmId,
    password: &str,
) -> Result<Box<Authentication>, AuthError> {
    match service
        .login(LoginRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(password),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?
    {
        LoginOutcome::Authenticated(authentication) => Ok(authentication),
        _ => Err(AuthError::invalid_credentials()),
    }
}

fn code<T>(outcome: Result<T, AuthError>) -> Option<ErrorCode> {
    outcome.err().map(|error| error.code())
}

fn counts(clean: u64, breached: u64, unavailable: u64) -> BreachCheckCounts {
    let mut counts = BreachCheckCounts::default();
    counts.clean = clean;
    counts.breached = breached;
    counts.unavailable = unavailable;
    counts
}

#[tokio::test]
async fn a_password_found_breached_after_a_sign_in_blocks_the_next_one() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let wakes = Arc::new(Wakes::default());
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::RequireChange, wakes.hook());
    let service = build(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);
    assert_eq!(source.calls(), 1, "the sign-up's own lookup");

    // The sign-in is not held up by the lookup: it is only queued, once.
    let user = login(&service, realm, LISTED_LATER).await?.user;
    login(&service, realm, LISTED_LATER).await?;
    assert_eq!((source.calls(), wakes.count()), (1, 1));
    assert_eq!(worker.run_queued().await, 1);
    assert_eq!(source.calls(), 2);

    // Recorded in the audit log and the outbox, naming only the stage.
    let audit = store.list_audit_records(realm, None, 100).await?;
    let found = audit
        .iter()
        .find(|record| record.kind == AuthEventKind::PasswordCompromised)
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(found.actor, AuditActor::System);
    assert_eq!(found.subject_user_id, Some(user.id));
    assert_eq!(found.metadata_json, r#"{"stage":"login"}"#);
    let events = store.pending_events(100).await?;
    assert!(events.iter().any(|event| {
        event.kind == AuthEventKind::PasswordCompromised
            && event.user_id == user.id
            && event.payload == r#"{"stage":"login"}"#
    }));

    // The right password now gets no session; a wrong one is still a wrong
    // password. Neither asks the source again.
    let refused = login(&service, realm, LISTED_LATER).await;
    assert_eq!(code(refused), Some(ErrorCode::PasswordChangeRequired));
    assert_eq!(ErrorCode::PasswordChangeRequired.http_status(), 403);
    assert_eq!(
        code(login(&service, realm, "Not the password at all 7").await),
        Some(ErrorCode::InvalidCredentials)
    );
    assert_eq!(worker.run_queued().await, 0);
    assert_eq!(source.calls(), 2);
    assert!(service.password_change_required(realm, &user).await);
    // A disabled account answers as a wrong password does, whatever its
    // password.
    assert!(service.disable_account(realm, user.id).await?);
    assert_eq!(
        code(login(&service, realm, LISTED_LATER).await),
        Some(ErrorCode::AccountDisabled)
    );
    assert!(service.enable_account(realm, user.id).await?);

    // A reset replaces the password: its revision is new, so it is looked
    // up once and then trusted.
    let reset = service
        .request_password_reset(realm, EMAIL.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .reset_password(ResetPasswordRequest {
            realm_id: realm,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new(REPLACEMENT),
            device: Default::default(),
        })
        .await?;
    login(&service, realm, REPLACEMENT).await?;
    assert_eq!(worker.run_queued().await, 1);
    login(&service, realm, REPLACEMENT).await?;
    assert_eq!(worker.run_queued().await, 0);
    assert_eq!(source.calls(), 4);
    assert!(!service.password_change_required(realm, &user).await);
    let mut expected = BreachMetrics::default();
    expected.set = counts(2, 0, 0);
    expected.login = counts(1, 1, 0);
    assert_eq!(service.breach_metrics(), Some(expected));
    Ok(())
}

#[tokio::test]
async fn under_flag_the_sign_in_goes_on_and_says_the_password_must_change() -> Result<(), AuthError>
{
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::Flag, Wakes::default_hook());
    let service = build(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);

    let user = login(&service, realm, LISTED_LATER).await?.user;
    assert!(!service.password_change_required(realm, &user).await);
    worker.run_queued().await;
    login(&service, realm, LISTED_LATER).await?;
    assert!(service.password_change_required(realm, &user).await);
    Ok(())
}

impl Wakes {
    fn default_hook() -> Arc<dyn Fn() + Send + Sync> {
        Arc::new(Self::default()).hook()
    }
}

#[tokio::test]
async fn the_lookup_fails_open_and_unreadable_marks_only_under_flag() -> Result<(), AuthError> {
    let realm = RealmId::new();

    // An unanswered lookup marks nothing: the next sign-in asks again.
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let wakes = Arc::new(Wakes::default());
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::RequireChange, wakes.hook());
    let service = build(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);
    source.down.store(true, Ordering::SeqCst);
    login(&service, realm, LISTED_LATER).await?;
    assert_eq!(worker.run_queued().await, 1);
    login(&service, realm, LISTED_LATER).await?;
    assert_eq!(wakes.count(), 2);
    assert_eq!(
        service.breach_metrics().map(|metrics| metrics.login),
        Some(counts(0, 0, 1))
    );

    // Marks that cannot be read never refuse a sign-in under `flag`, and
    // queue nothing.
    let source = Arc::new(Source::default());
    let wakes = Arc::new(Wakes::default());
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::Flag, wakes.hook())
        .marks(Arc::new(Broken));
    let service = build(
        &Arc::new(MemoryAuthStore::new()),
        Some(Arc::clone(&source)),
        check,
    )?;
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);
    login(&service, realm, LISTED_LATER).await?;
    login(&service, realm, LISTED_LATER).await?;
    assert_eq!(wakes.count(), 0);

    // Off, or without a source, there is no login stage.
    for (policy, source) in [
        (CompromisedPasswordPolicy::Off, Some(Arc::clone(&source))),
        (CompromisedPasswordPolicy::RequireChange, None),
    ] {
        let check = LoginBreachCheck::new(policy, wakes.hook());
        let service = build(&Arc::new(MemoryAuthStore::new()), source, check)?;
        assert!(service.login_breach_worker().is_none());
    }
    Ok(())
}

/// A store that cannot append audit records never will: the finding is still
/// marked, and the log says so once per process, not once per finding.
#[tokio::test]
async fn a_store_without_append_audit_is_warned_about_once() -> Result<(), AuthError> {
    let sink = Sink::default();
    let writer = sink.clone();
    let _logging = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let wakes = Arc::new(Wakes::default());
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::Flag, wakes.hook())
        .audit_store(Arc::new(NoAppend));
    let service = build_with(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realms = [RealmId::new(), RealmId::new()];
    for realm in realms {
        sign_up(&service, realm).await?;
    }
    source.list(LISTED_LATER);
    let mut users = Vec::new();
    for realm in realms {
        users.push(login(&service, realm, LISTED_LATER).await?.user);
    }
    assert_eq!(worker.run_queued().await, 2);

    for (realm, user) in realms.into_iter().zip(&users) {
        assert!(service.password_change_required(realm, user).await);
    }
    assert_eq!(sink.count("does not append audit records"), 1);
    assert_eq!(sink.count("could not be recorded"), 0);
    Ok(())
}

/// A `Compromised` mark is not rechecked: the password stays on the lists,
/// so the mark outlives the recheck period and only a new password ends it.
/// A mark that expired with the period would let the next correct sign-in
/// open a session before the lookup marked it again.
#[tokio::test]
async fn a_compromised_mark_outlives_the_recheck_period() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let clock = Arc::new(ManualClock::new(Utc::now()));
    let check = LoginBreachCheck::new(
        CompromisedPasswordPolicy::RequireChange,
        Wakes::default_hook(),
    )
    .audit_store(Arc::clone(&store) as _);
    let service = builder(&store, Some(Arc::clone(&source)), check)?
        .clock(Arc::clone(&clock) as _)
        .build()?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);
    login(&service, realm, LISTED_LATER).await?;
    assert_eq!(worker.run_queued().await, 1);
    assert_eq!(source.calls(), 2);

    // Past the 30-day recheck period, and up to the mark's own lifetime,
    // the right password is still refused and the source is not asked.
    let mut elapsed = 0;
    for days in [31, COMPROMISED_MARK_DAYS - 1] {
        clock.advance(Duration::days(days - elapsed))?;
        elapsed = days;
        assert_eq!(
            code(login(&service, realm, LISTED_LATER).await),
            Some(ErrorCode::PasswordChangeRequired),
            "day {days}"
        );
        assert_eq!(worker.run_queued().await, 0);
    }
    assert_eq!(source.calls(), 2);
    Ok(())
}

/// The refusal comes before the second factor: an account with TOTP gets
/// `password_change_required`, not a challenge, so a breached password
/// cannot be used to reach the code prompt.
#[tokio::test]
async fn a_breached_password_is_refused_before_the_second_factor() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let check = LoginBreachCheck::new(
        CompromisedPasswordPolicy::RequireChange,
        Wakes::default_hook(),
    );
    let service = build(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    let signed_in = login(&service, realm, LISTED_LATER).await?;
    let access_token = || SecretString::new(signed_in.tokens.access_token.expose_secret());
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access_token(),
            password: SecretString::new(LISTED_LATER),
            issuer: "Login Breach".to_owned(),
        })
        .await?;
    let code_now = test_totp(
        enrollment.base32_secret.expose_secret(),
        Utc::now().timestamp(),
    )?;
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access_token(),
            enrollment_id: enrollment.id,
            code: SecretString::new(code_now),
            trust_current_device: false,
        })
        .await?;
    // The first sign-in's lookup finds the password listed since.
    source.list(LISTED_LATER);
    assert_eq!(worker.run_queued().await, 1);

    let refused = service.login(request(realm, LISTED_LATER)).await;
    assert_eq!(code(refused), Some(ErrorCode::PasswordChangeRequired));

    // Bound to a Flow: the Flow does not advance (a challenge is stored with
    // that advance, in one commit) and no receipt is kept for a replay.
    let now = Utc::now();
    let flow = AuthFlow::new(
        realm,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(flow.clone()).await?;
    assert_eq!(
        code(
            service
                .login_in_flow(request(realm, LISTED_LATER), flow.id(), 0)
                .await
        ),
        Some(ErrorCode::PasswordChangeRequired)
    );
    let retry_key = SecretString::new("login-breach-retry-key-with-32-plus-random-bytes");
    assert_eq!(
        code(
            service
                .login_in_flow_idempotent(request(realm, LISTED_LATER), flow.id(), 0, &retry_key)
                .await
        ),
        Some(ErrorCode::PasswordChangeRequired)
    );
    let kept = store
        .find_auth_flow(realm, flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(
        (kept.status(), kept.revision()),
        (AuthFlowStatus::Pending, 0)
    );
    assert!(
        store
            .find_flow_receipt(realm, flow.id(), FlowReceiptOperation::PasswordPrimary)
            .await?
            .is_none()
    );
    Ok(())
}

fn request(realm: RealmId, password: &str) -> LoginRequest {
    LoginRequest {
        realm_id: realm,
        email: EMAIL.to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    }
}

/// Whether `access` still opens a session.
async fn signed_in(service: &AuthService, realm: RealmId, access: &Authentication) -> bool {
    service
        .validate_access(
            realm,
            &SecretString::new(access.tokens.access_token.expose_secret()),
        )
        .await
        .is_ok()
}

/// Under `require_change` the lookup that finds the password breached ends
/// every session the account has open, with a system audit record and an
/// outbox event that name only the stage and the reason; under `flag` the
/// sessions stay.
#[tokio::test]
async fn a_finding_ends_the_open_sessions_under_require_change_only() -> Result<(), AuthError> {
    for (policy, revoked) in [
        (CompromisedPasswordPolicy::RequireChange, true),
        (CompromisedPasswordPolicy::Flag, false),
    ] {
        let store = Arc::new(MemoryAuthStore::new());
        let source = Arc::new(Source::default());
        let check = LoginBreachCheck::new(policy, Wakes::default_hook());
        let service = build(&store, Some(Arc::clone(&source)), check)?;
        let worker = service
            .login_breach_worker()
            .ok_or_else(AuthError::storage_unavailable)?;
        let realm = RealmId::new();
        sign_up(&service, realm).await?;
        source.list(LISTED_LATER);
        let first = login(&service, realm, LISTED_LATER).await?;
        let second = login(&service, realm, LISTED_LATER).await?;
        assert!(signed_in(&service, realm, &first).await);
        assert!(signed_in(&service, realm, &second).await);

        assert_eq!(worker.run_queued().await, 1);
        assert_eq!(signed_in(&service, realm, &first).await, !revoked);
        assert_eq!(signed_in(&service, realm, &second).await, !revoked);

        let audit = store.list_audit_records(realm, None, 100).await?;
        let ended = audit
            .iter()
            .filter(|record| record.kind == AuthEventKind::SessionsRevoked)
            .collect::<Vec<_>>();
        let events = store.pending_events(100).await?;
        let published = events
            .iter()
            .filter(|event| event.kind == AuthEventKind::SessionsRevoked)
            .count();
        if revoked {
            let [record] = ended.as_slice() else {
                return Err(AuthError::storage_unavailable());
            };
            assert_eq!(record.actor, AuditActor::System);
            assert_eq!(record.subject_user_id, Some(first.user.id));
            assert_eq!(
                record.metadata_json,
                r#"{"stage":"login","reason":"password_compromised"}"#
            );
            assert_eq!(published, 1);
        } else {
            assert!(ended.is_empty());
            assert_eq!(published, 0);
        }
        // Either way the finding is recorded and the next sign-in follows
        // the policy.
        assert_eq!(
            audit
                .iter()
                .filter(|record| record.kind == AuthEventKind::PasswordCompromised)
                .count(),
            1
        );
    }
    Ok(())
}

/// The finding is about the password that was looked up. When the password
/// changed between the sign-in and the lookup, the sessions belong to the new
/// password and stay; the old revision's mark does not touch the new one.
#[tokio::test]
async fn a_late_finding_about_an_old_password_leaves_the_new_sessions() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let check = LoginBreachCheck::new(
        CompromisedPasswordPolicy::RequireChange,
        Wakes::default_hook(),
    );
    let service = build(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);

    // Queued for the old password; then the password is replaced and the
    // new one signs in, all before the lookup runs.
    login(&service, realm, LISTED_LATER).await?;
    let reset = service
        .request_password_reset(realm, EMAIL.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .reset_password(ResetPasswordRequest {
            realm_id: realm,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new(REPLACEMENT),
            device: Default::default(),
        })
        .await?;
    let current = login(&service, realm, REPLACEMENT).await?;
    assert_eq!(worker.run_queued().await, 2);

    // The old password was found breached and recorded; nothing of the new
    // one was touched.
    assert!(signed_in(&service, realm, &current).await);
    login(&service, realm, REPLACEMENT).await?;
    let audit = store.list_audit_records(realm, None, 100).await?;
    assert!(
        audit
            .iter()
            .any(|record| record.kind == AuthEventKind::PasswordCompromised)
    );
    assert!(audit.iter().all(|record| {
        record.kind != AuthEventKind::SessionsRevoked
            || !record.metadata_json.contains("password_compromised")
    }));
    Ok(())
}

/// Under `require_change`, marks that cannot be read fail the sign-in with
/// the retryable `DEPENDENCY_UNAVAILABLE`: a mark may be there. A wrong
/// password is still a wrong password, and the sign-in goes on once the
/// marks answer.
#[tokio::test]
async fn unreadable_marks_fail_the_sign_in_under_require_change() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let marks = Arc::new(Probe::default());
    let wakes = Arc::new(Wakes::default());
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::RequireChange, wakes.hook())
        .marks(Arc::clone(&marks) as _);
    let service = build(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);
    let user = login(&service, realm, LISTED_LATER).await?.user;
    assert_eq!(worker.run_queued().await, 1);

    marks.set_broken(true);
    let unavailable = login(&service, realm, LISTED_LATER).await.err();
    assert_eq!(
        unavailable.as_ref().map(AuthError::code),
        Some(ErrorCode::DependencyUnavailable)
    );
    assert!(unavailable.is_some_and(|error| error.retryable()));
    assert_eq!(
        code(login(&service, realm, "Not the password at all 7").await),
        Some(ErrorCode::InvalidCredentials)
    );
    // Nothing was queued while the marks could not be read.
    assert_eq!(wakes.count(), 1);

    // Only an active account is told: a disabled one answers as it always
    // does, not with the retryable error, which would tell whoever knows its
    // password that it is not disabled.
    assert!(service.disable_account(realm, user.id).await?);
    assert_eq!(
        code(login(&service, realm, LISTED_LATER).await),
        Some(ErrorCode::AccountDisabled)
    );
    assert!(service.enable_account(realm, user.id).await?);
    assert_eq!(
        code(login(&service, realm, LISTED_LATER).await),
        Some(ErrorCode::DependencyUnavailable)
    );

    marks.set_broken(false);
    assert_eq!(
        code(login(&service, realm, LISTED_LATER).await),
        Some(ErrorCode::PasswordChangeRequired)
    );
    Ok(())
}

/// A mark that is lost (a restart, an eviction, a flush) gives the next
/// correct sign-in a session, and queues the lookup again: the finding is
/// made and recorded again, and the sessions end again. Once per loss, not
/// once per sign-in.
#[tokio::test]
async fn a_lost_mark_is_found_again_after_one_more_sign_in() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let marks = Arc::new(Probe::default());
    let check = LoginBreachCheck::new(
        CompromisedPasswordPolicy::RequireChange,
        Wakes::default_hook(),
    )
    .marks(Arc::clone(&marks) as _);
    let service = build(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);
    login(&service, realm, LISTED_LATER).await?;
    assert_eq!(worker.run_queued().await, 1);
    assert_eq!(
        code(login(&service, realm, LISTED_LATER).await),
        Some(ErrorCode::PasswordChangeRequired)
    );

    marks.wipe();
    let again = login(&service, realm, LISTED_LATER).await?;
    assert!(signed_in(&service, realm, &again).await);
    assert_eq!(worker.run_queued().await, 1);
    assert!(!signed_in(&service, realm, &again).await);
    assert_eq!(
        code(login(&service, realm, LISTED_LATER).await),
        Some(ErrorCode::PasswordChangeRequired)
    );
    let audit = store.list_audit_records(realm, None, 100).await?;
    let count = |kind| audit.iter().filter(|record| record.kind == kind).count();
    assert_eq!(count(AuthEventKind::PasswordCompromised), 2);
    assert_eq!(count(AuthEventKind::SessionsRevoked), 2);
    Ok(())
}

/// A finding that cannot be kept is neither recorded nor acted on: the next
/// sign-in would open a session again and queue the same lookup, so each
/// would record and revoke once more.
#[tokio::test]
async fn a_finding_that_cannot_be_kept_is_not_recorded_or_acted_on() -> Result<(), AuthError> {
    /// Reads fine, never keeps a thing.
    struct Forgetful;

    #[async_trait]
    impl BreachMarks for Forgetful {
        async fn get(
            &self,
            _key: BreachMarkKey,
            _now: DateTime<Utc>,
        ) -> Result<Option<BreachMark>, AuthError> {
            Ok(None)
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

    let store = Arc::new(MemoryAuthStore::new());
    let source = Arc::new(Source::default());
    let check = LoginBreachCheck::new(
        CompromisedPasswordPolicy::RequireChange,
        Wakes::default_hook(),
    )
    .marks(Arc::new(Forgetful));
    let service = build(&store, Some(Arc::clone(&source)), check)?;
    let worker = service
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    sign_up(&service, realm).await?;
    source.list(LISTED_LATER);
    let session = login(&service, realm, LISTED_LATER).await?;
    assert_eq!(worker.run_queued().await, 1);
    // The session stays, and so does the audit log's silence.
    assert!(signed_in(&service, realm, &session).await);
    let audit = store.list_audit_records(realm, None, 100).await?;
    assert!(audit.iter().all(|record| !matches!(
        record.kind,
        AuthEventKind::PasswordCompromised | AuthEventKind::SessionsRevoked
    )));
    Ok(())
}

/// A breached mark is kept for `COMPROMISED_MARK_DAYS`, a clean one for the
/// recheck period: what the Redis adapter turns into a key's time to live.
#[tokio::test]
async fn the_marks_are_kept_for_their_own_lifetimes() -> Result<(), AuthError> {
    for (listed, recheck, expected) in [
        (
            true,
            Duration::days(30),
            (
                BreachMark::Compromised,
                Duration::days(COMPROMISED_MARK_DAYS),
            ),
        ),
        (
            false,
            Duration::days(30),
            (BreachMark::Clean, Duration::days(30)),
        ),
        (
            false,
            Duration::days(7),
            (BreachMark::Clean, Duration::days(7)),
        ),
        (
            true,
            Duration::days(7),
            (
                BreachMark::Compromised,
                Duration::days(COMPROMISED_MARK_DAYS),
            ),
        ),
    ] {
        let store = Arc::new(MemoryAuthStore::new());
        let source = Arc::new(Source::default());
        let marks = Arc::new(Probe::default());
        let check = LoginBreachCheck::new(
            CompromisedPasswordPolicy::RequireChange,
            Wakes::default_hook(),
        )
        .recheck_after(recheck)?
        .marks(Arc::clone(&marks) as _);
        let service = build(&store, Some(Arc::clone(&source)), check)?;
        let worker = service
            .login_breach_worker()
            .ok_or_else(AuthError::storage_unavailable)?;
        let realm = RealmId::new();
        sign_up(&service, realm).await?;
        if listed {
            source.list(LISTED_LATER);
        }
        login(&service, realm, LISTED_LATER).await?;
        assert_eq!(worker.run_queued().await, 1);
        assert_eq!(marks.puts(), vec![expected]);
    }
    Ok(())
}
