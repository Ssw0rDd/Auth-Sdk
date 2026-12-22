//! The breach source of the password mutations: it gets the SHA-1 and never
//! the password, runs after the local rules and before the hashing queue on
//! sign-up, set, change and reset, and an outage follows the mode, with one
//! warning per outage.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sdk_auth_core::{
    AuthConfig, AuthService, AuthenticatorManagementProof, BREACH_LOOKUPS_IN_FLIGHT,
    BREACH_LOOKUPS_PER_HOLDER, BlockingExecutor, BlockingFuture, BlockingJob, BreachCheckCounts,
    BreachCheckMode, BreachUnavailable, ChangePasswordRequest, LoginOutcome, LoginRequest,
    PasswordBreachChecker, RegisterRequest, ResetPasswordRequest, SetPasswordRequest,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode, PasswordRejectedReason};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};
use sha1::Digest as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use zeroize::Zeroizing;

const BREACHED: &str = "Breached-Canary-2026!";
const STRONG: &str = "Unlisted harbor lantern 58";
const EMAIL: &str = "pat.reis@example.com";
const OUTAGE: &str = "the password breach source is unavailable";
const SATURATED: &str = "every password breach lookup place is taken";

/// Reports `BREACHED`, or nothing while `down`; counts its calls.
struct Source {
    breached: [u8; 20],
    down: AtomicBool,
    calls: AtomicUsize,
}

impl Source {
    fn new() -> Arc<Self> {
        let mut breached = [0_u8; 20];
        breached.copy_from_slice(&sha1::Sha1::digest(BREACHED.as_bytes()));
        Arc::new(Self {
            breached,
            down: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
        })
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
        Ok(**sha1 == self.breached)
    }
}

/// Runs every hash inline and counts them: the hashing queue.
#[derive(Default)]
struct Hashes(AtomicUsize);

impl Hashes {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl BlockingExecutor for Hashes {
    fn execute(&self, job: BlockingJob) -> BlockingFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            job();
            Ok(())
        })
    }
}

fn service(
    source: Arc<Source>,
    mode: BreachCheckMode,
    hashes: Arc<Hashes>,
) -> Result<AuthService, AuthError> {
    AuthService::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "breach",
            vec![VaultKey::new("breach", SecretBytes::new(vec![0x42; 32]))?],
        )?))
        .blocking_executor(hashes)
        .password_breach_checker(source, mode)
        .config(AuthConfig::default())
        .build()
}

fn register(realm_id: RealmId, email: &str, password: &str) -> RegisterRequest {
    RegisterRequest {
        realm_id,
        email: email.to_owned(),
        password: SecretString::new(password),
        device: DeviceContext::default(),
    }
}

fn reason<T>(outcome: Result<T, AuthError>) -> Option<PasswordRejectedReason> {
    outcome
        .err()
        .and_then(|error| error.password_rejected_reason())
}

#[tokio::test]
async fn a_breached_password_never_reaches_the_hashing_queue() -> Result<(), AuthError> {
    let source = Source::new();
    let hashes = Arc::new(Hashes::default());
    let service = service(
        Arc::clone(&source),
        BreachCheckMode::Api,
        Arc::clone(&hashes),
    )?;
    let realm = RealmId::new();

    // Sign-up: the local rules first, so `too_short` never asks the source.
    assert_eq!(
        reason(service.register(register(realm, EMAIL, "Short-1")).await),
        Some(PasswordRejectedReason::TooShort)
    );
    assert_eq!(source.calls(), 0);
    assert_eq!(
        reason(service.register(register(realm, EMAIL, BREACHED)).await),
        Some(PasswordRejectedReason::Compromised)
    );
    assert_eq!((source.calls(), hashes.count()), (1, 0));
    let registration = service.register(register(realm, EMAIL, STRONG)).await?;
    assert_eq!((source.calls(), hashes.count()), (2, 1));
    // A taken address gets the same refusal as a free one.
    assert_eq!(
        reason(service.register(register(realm, EMAIL, BREACHED)).await),
        Some(PasswordRejectedReason::Compromised)
    );
    service
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let LoginOutcome::Authenticated(signed_in) = service
        .login(LoginRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(STRONG),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?
    else {
        return Err(AuthError::invalid_credentials());
    };
    let access = signed_in.tokens.access_token.expose_secret().to_owned();
    let hashed = hashes.count();

    // Change: after the current password is proven (so a wrong guess asks
    // the source nothing) and before the new hash.
    let change = service
        .change_password(ChangePasswordRequest {
            realm_id: realm,
            access_token: SecretString::new(&access),
            current_password: SecretString::new(STRONG),
            second_factor: None,
            new_password: SecretString::new(BREACHED),
        })
        .await;
    assert_eq!(reason(change), Some(PasswordRejectedReason::Compromised));
    // The one run through the queue is the proof of the current password.
    let verified = hashes.count();
    assert_eq!(verified, hashed + 1);
    let hashed = verified;
    // Set: after the proof. An account with a password cannot set one, so
    // the proof is refused first and the source is not asked at all.
    let looked_up = source.calls();
    let set = service
        .set_password(SetPasswordRequest {
            realm_id: realm,
            access_token: SecretString::new(&access),
            new_password: SecretString::new(BREACHED),
            proof: AuthenticatorManagementProof::RecentSignIn {
                second_factor: None,
            },
        })
        .await;
    assert_eq!(reason(set), None);
    assert_eq!(source.calls(), looked_up);
    assert_eq!(hashes.count(), hashed);

    // Reset: a live and an unknown token get the same refusal, and the live
    // one stays usable.
    let reset = service
        .request_password_reset(realm, EMAIL.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let reset_with = |token: &str, password: &str| ResetPasswordRequest {
        realm_id: realm,
        reset_token: SecretString::new(token),
        new_password: SecretString::new(password),
        device: DeviceContext::default(),
    };
    for token in [reset.token.expose_secret(), "unknown-reset"] {
        assert_eq!(
            reason(service.reset_password(reset_with(token, BREACHED)).await),
            Some(PasswordRejectedReason::Compromised),
            "{token}"
        );
    }
    assert_eq!(hashes.count(), hashed);
    service
        .reset_password(reset_with(
            reset.token.expose_secret(),
            "Another unlisted passphrase 31",
        ))
        .await?;

    let mut expected = BreachCheckCounts::default();
    expected.clean = 2;
    expected.breached = 5;
    assert_eq!(service.breach_check_counts(), Some(expected));
    Ok(())
}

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
    fn outages(&self) -> usize {
        self.count(OUTAGE)
    }

    fn count(&self, text: &str) -> usize {
        self.0.lock().map_or(0, |logged| {
            String::from_utf8_lossy(&logged).matches(text).count()
        })
    }
}

#[tokio::test]
async fn an_outage_follows_the_mode_with_one_warning_per_outage() -> Result<(), AuthError> {
    let sink = Sink::default();
    let writer = sink.clone();
    let _logging = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    let source = Source::new();
    let hashes = Arc::new(Hashes::default());
    let api = service(
        Arc::clone(&source),
        BreachCheckMode::Api,
        Arc::clone(&hashes),
    )?;
    let realm = RealmId::new();

    source.down.store(true, Ordering::SeqCst);
    for attempt in 0..100 {
        let email = format!("person{attempt}@example.com");
        api.register(register(realm, &email, STRONG)).await?;
    }
    let mut expected = BreachCheckCounts::default();
    expected.unavailable = 100;
    assert_eq!(api.breach_check_counts(), Some(expected));
    assert_eq!(sink.outages(), 1);
    // A good answer ends the outage; the next one warns again.
    source.down.store(false, Ordering::SeqCst);
    api.register(register(realm, "back@example.com", STRONG))
        .await?;
    source.down.store(true, Ordering::SeqCst);
    api.register(register(realm, "again@example.com", STRONG))
        .await?;
    assert_eq!(sink.outages(), 2);
    let logged = sink
        .0
        .lock()
        .map(|logged| String::from_utf8_lossy(&logged).into_owned())
        .unwrap_or_default();
    assert!(!logged.contains(STRONG), "the password leaked");
    // The warning names the reason, from a closed list.
    assert!(logged.contains(r#"reason="connect""#), "{logged}");

    // Strict refuses with the retryable outage, before hashing.
    let strict = service(
        Arc::clone(&source),
        BreachCheckMode::Strict,
        Arc::clone(&hashes),
    )?;
    let hashed = hashes.count();
    let error = strict
        .register(register(realm, EMAIL, STRONG))
        .await
        .err()
        .ok_or_else(AuthError::invalid_input)?;
    assert!(error.is_breach_check_unavailable());
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
    assert!(error.retryable());
    assert_eq!(hashes.count(), hashed);
    // An outage checked nothing, so it does not use up the sign-up budget.
    for _ in 0..20 {
        let error = strict
            .register(register(realm, EMAIL, STRONG))
            .await
            .err()
            .ok_or_else(AuthError::invalid_input)?;
        assert!(error.is_breach_check_unavailable(), "{error:?}");
    }
    source.down.store(false, Ordering::SeqCst);
    strict.register(register(realm, EMAIL, STRONG)).await?;
    Ok(())
}

#[tokio::test]
async fn without_a_source_nothing_is_looked_up() -> Result<(), AuthError> {
    let service = AuthService::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "breach",
            vec![VaultKey::new("breach", SecretBytes::new(vec![0x42; 32]))?],
        )?))
        .config(AuthConfig::default())
        .build()?;
    assert_eq!(service.breach_check_counts(), None);
    service
        .register(register(RealmId::new(), EMAIL, BREACHED))
        .await?;
    Ok(())
}

/// Holds every lookup until released, counts the ones under way, and
/// reports `BREACHED`.
struct Gate {
    breached: [u8; 20],
    entered: AtomicUsize,
    open: tokio::sync::Semaphore,
}

impl Gate {
    fn closed() -> Arc<Self> {
        let mut breached = [0_u8; 20];
        breached.copy_from_slice(&sha1::Sha1::digest(BREACHED.as_bytes()));
        Arc::new(Self {
            breached,
            entered: AtomicUsize::new(0),
            open: tokio::sync::Semaphore::new(0),
        })
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }

    /// Waits until `count` lookups reached the source, 10 s at most.
    async fn until_entered(&self, count: usize) {
        let started = std::time::Instant::now();
        while self.entered() < count {
            assert!(started.elapsed() < std::time::Duration::from_secs(10));
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

#[async_trait]
impl PasswordBreachChecker for Gate {
    async fn check(&self, sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        let _held = self.open.acquire().await;
        Ok(**sha1 == self.breached)
    }
}

fn gated(gate: &Arc<Gate>, mode: BreachCheckMode) -> Result<Arc<AuthService>, AuthError> {
    Ok(Arc::new(
        AuthService::builder()
            .store(Arc::new(MemoryAuthStore::new()))
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(Arc::new(XChaCha20Vault::new(
                "breach",
                vec![VaultKey::new("breach", SecretBytes::new(vec![0x42; 32]))?],
            )?))
            .password_breach_checker(Arc::clone(gate) as _, mode)
            .config(AuthConfig::default())
            .build()?,
    ))
}

fn from(network: &str) -> DeviceContext {
    DeviceContext {
        network_hash: Some(format!("network-{network}")),
        ..DeviceContext::default()
    }
}

/// Past `BREACH_LOOKUPS_IN_FLIGHT` lookups at once the source is not asked:
/// `api` accepts the new password as during an outage, `strict` refuses it
/// as busy without spending the sign-up budget, and both count it apart,
/// with one warning per saturation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_set_of_lookups_follows_the_mode() -> Result<(), AuthError> {
    let sink = Sink::default();
    let writer = sink.clone();
    let _logging = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    for (round, mode) in [BreachCheckMode::Api, BreachCheckMode::Strict]
        .into_iter()
        .enumerate()
    {
        let gate = Gate::closed();
        let service = Arc::new(
            AuthService::builder()
                .store(Arc::new(MemoryAuthStore::new()))
                .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
                .token_generator(Arc::new(OsTokenGenerator))
                .secret_vault(Arc::new(XChaCha20Vault::new(
                    "breach",
                    vec![VaultKey::new("breach", SecretBytes::new(vec![0x42; 32]))?],
                )?))
                .password_breach_checker(Arc::clone(&gate) as _, mode)
                .config(AuthConfig::default())
                .build()?,
        );
        let realm = RealmId::new();
        let mut held = Vec::new();
        for index in 0..BREACH_LOOKUPS_IN_FLIGHT {
            let service = Arc::clone(&service);
            held.push(tokio::spawn(async move {
                let email = format!("held{index}@example.com");
                service.register(register(realm, &email, STRONG)).await
            }));
        }
        let started = std::time::Instant::now();
        while gate.entered.load(Ordering::SeqCst) < BREACH_LOOKUPS_IN_FLIGHT {
            assert!(started.elapsed() < std::time::Duration::from_secs(10));
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let busy = match mode {
            BreachCheckMode::Api => {
                service.register(register(realm, EMAIL, STRONG)).await?;
                1
            }
            BreachCheckMode::Strict => {
                let error = service
                    .register(register(realm, EMAIL, STRONG))
                    .await
                    .err()
                    .ok_or_else(AuthError::invalid_input)?;
                assert_eq!(error, AuthError::breach_check_busy());
                assert!(error.retryable());
                assert!(!error.is_breach_check_unavailable());
                // Busy checked nothing, so it does not use up the sign-up
                // budget.
                for _ in 0..20 {
                    let error = service
                        .register(register(realm, EMAIL, STRONG))
                        .await
                        .err()
                        .ok_or_else(AuthError::invalid_input)?;
                    assert_eq!(error.code(), ErrorCode::PoolExhausted, "{error:?}");
                }
                21
            }
        };
        assert_eq!(
            gate.entered.load(Ordering::SeqCst),
            BREACH_LOOKUPS_IN_FLIGHT,
            "a busy request reached the source"
        );
        assert_eq!(sink.count(SATURATED), round + 1, "{mode:?}");
        gate.open.add_permits(BREACH_LOOKUPS_IN_FLIGHT);
        for task in held {
            task.await.map_err(|_| AuthError::invalid_input())??;
        }
        let counts = service
            .breach_check_counts()
            .ok_or_else(AuthError::invalid_input)?;
        assert_eq!(
            (counts.busy, counts.unavailable, counts.limited),
            (busy, 0, 0),
            "{mode:?}"
        );
        // The places are free again: the next lookup reaches the source.
        gate.open.add_permits(1);
        service
            .register(register(realm, "after@example.com", STRONG))
            .await?;
        assert_eq!(
            gate.entered.load(Ordering::SeqCst),
            BREACH_LOOKUPS_IN_FLIGHT + 1
        );
    }
    Ok(())
}

/// One network runs at most `BREACH_LOOKUPS_PER_HOLDER` lookups at once:
/// five sign-ups at once from it give four lookups and one `RATE_LIMITED`,
/// in either mode, and none is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_network_runs_four_lookups_at_most() -> Result<(), AuthError> {
    for mode in [BreachCheckMode::Api, BreachCheckMode::Strict] {
        let gate = Gate::closed();
        let service = gated(&gate, mode)?;
        let realm = RealmId::new();
        let mut held = Vec::new();
        for index in 0..=BREACH_LOOKUPS_PER_HOLDER {
            let service = Arc::clone(&service);
            held.push(tokio::spawn(async move {
                let mut request = register(realm, &format!("held{index}@example.com"), BREACHED);
                request.device = from("a");
                service.register(request).await.map(|_| ())
            }));
        }
        gate.until_entered(BREACH_LOOKUPS_PER_HOLDER).await;
        let started = std::time::Instant::now();
        while !held.iter().any(tokio::task::JoinHandle::is_finished) {
            assert!(started.elapsed() < std::time::Duration::from_secs(10));
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(gate.entered(), BREACH_LOOKUPS_PER_HOLDER, "{mode:?}");
        gate.open.add_permits(BREACH_LOOKUPS_IN_FLIGHT);
        let mut limited = 0;
        let mut compromised = 0;
        for task in held {
            let error = task
                .await
                .map_err(|_| AuthError::invalid_input())?
                .err()
                .ok_or_else(AuthError::invalid_input)?;
            if error.code() == ErrorCode::RateLimited {
                limited += 1;
            } else {
                assert_eq!(
                    error.password_rejected_reason(),
                    Some(PasswordRejectedReason::Compromised)
                );
                compromised += 1;
            }
        }
        assert_eq!(
            (compromised, limited),
            (BREACH_LOOKUPS_PER_HOLDER, 1),
            "{mode:?}"
        );
        assert_eq!(gate.entered(), BREACH_LOOKUPS_PER_HOLDER);
        let counts = service
            .breach_check_counts()
            .ok_or_else(AuthError::invalid_input)?;
        assert_eq!(counts.busy, 0, "a network's own excess is not busy");
        assert_eq!(counts.limited, 1, "{mode:?}");
    }
    Ok(())
}

/// A burst from one network past its own lookups is counted as `limited`,
/// once per request and apart from `busy`, and nothing names the network or
/// the addresses: the counts have no label and the refusals log nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_from_one_network_is_counted_and_names_no_one() -> Result<(), AuthError> {
    const BURST: u64 = 6;
    let sink = Sink::default();
    let writer = sink.clone();
    // Every level, on this thread: the refusals below run on it.
    let _logging = tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    let gate = Gate::closed();
    let service = gated(&gate, BreachCheckMode::Strict)?;
    let realm = RealmId::new();
    let mut held = Vec::new();
    for index in 0..BREACH_LOOKUPS_PER_HOLDER {
        let service = Arc::clone(&service);
        held.push(tokio::spawn(async move {
            let mut request = register(realm, &format!("held{index}@example.com"), STRONG);
            request.device = from("burst");
            service.register(request).await.map(|_| ())
        }));
    }
    gate.until_entered(BREACH_LOOKUPS_PER_HOLDER).await;

    for index in 0..BURST {
        let mut request = register(realm, &format!("burst{index}@example.com"), STRONG);
        request.device = from("burst");
        assert_eq!(
            service
                .register(request)
                .await
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::RateLimited)
        );
    }
    assert_eq!(gate.entered(), BREACH_LOOKUPS_PER_HOLDER);
    let metrics = service
        .breach_metrics()
        .ok_or_else(AuthError::invalid_input)?;
    assert_eq!((metrics.set.limited, metrics.set.busy), (BURST, 0));
    assert_eq!(metrics.login.limited, 0);

    gate.open.add_permits(BREACH_LOOKUPS_IN_FLIGHT);
    for task in held {
        task.await.map_err(|_| AuthError::invalid_input())??;
    }
    for named in ["network-burst", "burst0@", "@example.com"] {
        assert_eq!(sink.count(named), 0, "{named} was logged");
    }
    Ok(())
}

/// Resets with made-up tokens hold four places for their network at most:
/// the fifth reset and a sign-up from that network are `RATE_LIMITED`
/// without a lookup, and never accepted unchecked, while another network
/// still reaches the source. Once the lookups end, the network has its
/// places again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resets_cannot_take_the_places_of_other_networks() -> Result<(), AuthError> {
    let reset = |realm_id: RealmId, index: usize, network: &str| ResetPasswordRequest {
        realm_id,
        reset_token: SecretString::new(format!("made-up-reset-token-{index:0>24}")),
        new_password: SecretString::new(STRONG),
        device: from(network),
    };
    for mode in [BreachCheckMode::Api, BreachCheckMode::Strict] {
        let gate = Gate::closed();
        let service = gated(&gate, mode)?;
        let realm = RealmId::new();
        let mut held = Vec::new();
        for index in 0..BREACH_LOOKUPS_PER_HOLDER {
            let service = Arc::clone(&service);
            let request = reset(realm, index, "a");
            held.push(tokio::spawn(async move {
                service.reset_password(request).await
            }));
        }
        gate.until_entered(BREACH_LOOKUPS_PER_HOLDER).await;

        let fifth = service.reset_password(reset(realm, 99, "a")).await;
        assert_eq!(
            fifth.err().map(|error| error.code()),
            Some(ErrorCode::RateLimited)
        );
        let mut own = register(realm, EMAIL, BREACHED);
        own.device = from("a");
        let own = service.register(own).await;
        assert_eq!(
            own.err().map(|error| error.code()),
            Some(ErrorCode::RateLimited)
        );
        assert_eq!(gate.entered(), BREACH_LOOKUPS_PER_HOLDER, "{mode:?}");

        let other = tokio::spawn({
            let service = Arc::clone(&service);
            let mut request = register(realm, "other@example.com", BREACHED);
            request.device = from("b");
            async move { service.register(request).await.map(|_| ()) }
        });
        gate.until_entered(BREACH_LOOKUPS_PER_HOLDER + 1).await;
        gate.open.add_permits(BREACH_LOOKUPS_IN_FLIGHT);
        let other = other.await.map_err(|_| AuthError::invalid_input())?;
        assert_eq!(
            reason(other),
            Some(PasswordRejectedReason::Compromised),
            "{mode:?}"
        );
        for task in held {
            let outcome = task.await.map_err(|_| AuthError::invalid_input())?;
            assert_ne!(
                outcome.err().map(|error| error.code()),
                Some(ErrorCode::RateLimited)
            );
        }

        // The lookups ended, so network `a` reaches the source again.
        let _ = service.reset_password(reset(realm, 100, "a")).await;
        assert_eq!(gate.entered(), BREACH_LOOKUPS_PER_HOLDER + 2, "{mode:?}");
    }
    Ok(())
}
