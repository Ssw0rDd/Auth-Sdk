//! Every refusal a route answers alike is held until one shared deadline, and
//! nothing else is.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sdk_auth_core::{
    AuthConfig, AuthService, BlockingExecutor, BlockingFuture, BlockingJob, LoginRequest,
    RegisterRequest,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

const EMAIL: &str = "pat.reis@example.com";
const PASSWORD: &str = "Unlisted harbor lantern 58";
/// Above anything a refusal takes here, so the minimum decides the deadline.
const FLOOR: Duration = Duration::from_secs(4);

/// Runs jobs inline and writes down each deadline instead of waiting for it.
#[derive(Default)]
struct Recorder {
    deadlines: Mutex<Vec<Instant>>,
    busy: AtomicBool,
}

impl BlockingExecutor for Recorder {
    fn execute(&self, job: BlockingJob) -> BlockingFuture {
        if self.busy.load(Ordering::SeqCst) {
            return Box::pin(std::future::ready(Err(AuthError::hashing_busy())));
        }
        job();
        Box::pin(std::future::ready(Ok(())))
    }

    fn wait_until(&self, deadline: Instant) -> BlockingFuture {
        if let Ok(mut deadlines) = self.deadlines.lock() {
            deadlines.push(deadline);
        }
        Box::pin(std::future::ready(Ok(())))
    }
}

impl Recorder {
    fn take(&self) -> Vec<Instant> {
        self.deadlines
            .lock()
            .map(|mut deadlines| std::mem::take(&mut *deadlines))
            .unwrap_or_default()
    }
}

fn service(executor: Arc<Recorder>) -> Result<AuthService, AuthError> {
    let mut config = AuthConfig {
        login_failure_floor: chrono::Duration::seconds(4),
        ..AuthConfig::default()
    };
    config.login_attempts.max_failures = 3;
    AuthService::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .blocking_executor(executor)
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "test-v1",
            vec![VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?],
        )?))
        .config(config)
        .build()
}

async fn code(
    service: &AuthService,
    realm_id: RealmId,
    email: &str,
    password: &str,
) -> Option<ErrorCode> {
    let request = LoginRequest {
        realm_id,
        email: email.to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        device: DeviceContext::default(),
        trusted_device_token: None,
        device_token: None,
    };
    service.login(request).await.err().map(|error| error.code())
}

/// The refusal of an attempt held once, until the minimum counted from the
/// moment it came in; `None` when it was let in or not held like that.
async fn held(
    service: &AuthService,
    executor: &Recorder,
    realm_id: RealmId,
    (email, password): (&str, &str),
) -> Option<ErrorCode> {
    let before = Instant::now();
    let refusal = code(service, realm_id, email, password).await;
    let deadlines = before + FLOOR..=Instant::now() + FLOOR;
    match executor.take()[..] {
        [deadline] if deadlines.contains(&deadline) => refusal,
        _ => None,
    }
}

#[tokio::test]
async fn every_refusal_answered_alike_is_held_and_nothing_else_is() -> Result<(), AuthError> {
    let executor = Arc::new(Recorder::default());
    let service = service(Arc::clone(&executor))?;
    let realm_id = RealmId::new();
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    assert_eq!(
        held(&service, &executor, realm_id, (EMAIL, PASSWORD)).await,
        Some(ErrorCode::AccountUnverified)
    );
    let token = SecretString::new(registration.verification.token.expose_secret());
    service.verify_email(realm_id, &token).await?;
    assert_eq!(code(&service, realm_id, EMAIL, PASSWORD).await, None);
    assert!(executor.take().is_empty(), "a right password waited");

    let unknown = ("nobody@example.com", PASSWORD);
    let wrong = (EMAIL, "Another harbor lantern 58");
    for attempt in [unknown, wrong] {
        assert_eq!(
            held(&service, &executor, realm_id, attempt).await,
            Some(ErrorCode::InvalidCredentials)
        );
    }

    executor.busy.store(true, Ordering::SeqCst);
    let busy = code(&service, realm_id, EMAIL, PASSWORD).await;
    assert_eq!(busy, Some(ErrorCode::PoolExhausted));
    executor.busy.store(false, Ordering::SeqCst);
    assert!(executor.take().is_empty(), "a full queue waited");

    assert!(
        service
            .disable_account(realm_id, registration.user.id)
            .await?
    );
    assert_eq!(
        held(&service, &executor, realm_id, (EMAIL, PASSWORD)).await,
        Some(ErrorCode::AccountDisabled)
    );

    let mut refusal = None;
    for _ in 0..4 {
        executor.take();
        refusal = code(&service, realm_id, "nobody@example.com", PASSWORD).await;
    }
    assert_eq!(refusal, Some(ErrorCode::RateLimited));
    assert!(executor.take().is_empty(), "a rate limit waited");
    Ok(())
}

#[test]
fn the_minimum_is_bounded() {
    let with = |floor| AuthConfig {
        login_failure_floor: floor,
        ..AuthConfig::default()
    };
    for floor in [chrono::Duration::zero(), chrono::Duration::seconds(5)] {
        assert!(with(floor).validate().is_ok(), "{floor}");
    }
    for floor in [
        chrono::Duration::milliseconds(-1),
        chrono::Duration::milliseconds(5_001),
    ] {
        assert!(with(floor).validate().is_err(), "{floor}");
    }
}
