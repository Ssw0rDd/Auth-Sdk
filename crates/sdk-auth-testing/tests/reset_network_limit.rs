//! The per-network limit of `reset_password`: every call spends
//! `reset:net:{network}` before the breach source and the hash are asked,
//! whatever the token; and a wrong current password on a change asks the
//! source nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use sdk_auth_core::{
    AuthConfig, AuthService, BlockingExecutor, BlockingFuture, BlockingJob, BreachCheckMode,
    BreachUnavailable, ChangePasswordRequest, LoginOutcome, LoginRequest, PasswordBreachChecker,
    RegisterRequest, ResetPasswordRequest,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};
use zeroize::Zeroizing;

const STRONG: &str = "Unlisted harbor lantern 58";
const FRESH: &str = "Another unlisted passphrase 31";
const EMAIL: &str = "pat.reis@example.com";
const LIMIT: usize = 30;

/// Counts its calls; reports nothing breached, or an outage while `down`.
#[derive(Default)]
struct Source {
    calls: AtomicUsize,
    down: AtomicBool,
}

impl Source {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PasswordBreachChecker for Source {
    async fn check(&self, _sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(BreachUnavailable::Connect);
        }
        Ok(false)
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
    source: &Arc<Source>,
    hashes: &Arc<Hashes>,
    mode: BreachCheckMode,
) -> Result<AuthService, AuthError> {
    AuthService::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "reset-net",
            vec![VaultKey::new(
                "reset-net",
                SecretBytes::new(vec![0x42; 32]),
            )?],
        )?))
        .blocking_executor(Arc::clone(hashes) as Arc<dyn BlockingExecutor>)
        .password_breach_checker(Arc::clone(source) as Arc<dyn PasswordBreachChecker>, mode)
        .config(AuthConfig::default())
        .build()
}

fn from(network: Option<&str>) -> DeviceContext {
    DeviceContext {
        network_hash: network.map(str::to_owned),
        ..DeviceContext::default()
    }
}

fn reset(realm: RealmId, token: &str, network: Option<&str>) -> ResetPasswordRequest {
    ResetPasswordRequest {
        realm_id: realm,
        reset_token: SecretString::new(token),
        new_password: SecretString::new(FRESH),
        device: from(network),
    }
}

fn limited(outcome: &Result<(), AuthError>) -> bool {
    outcome
        .as_ref()
        .err()
        .is_some_and(|error| error.code() == ErrorCode::RateLimited)
}

#[tokio::test]
async fn sixty_unknown_links_from_one_network_cost_thirty_lookups_and_thirty_hashes()
-> Result<(), AuthError> {
    let (source, hashes) = (Arc::new(Source::default()), Arc::new(Hashes::default()));
    let service = service(&source, &hashes, BreachCheckMode::Api)?;
    let realm = RealmId::new();
    let mut blocked = 0;
    for _ in 0..60 {
        let outcome = service
            .reset_password(reset(realm, "unknown-reset-token", Some("net-a")))
            .await;
        if limited(&outcome) {
            blocked += 1;
        }
    }
    assert_eq!(blocked, 60 - LIMIT);
    assert_eq!((source.calls(), hashes.count()), (LIMIT, LIMIT));

    // Past the limit: no lookup and no hash, whatever the token.
    for token in ["unknown-reset-token", "another-unknown-token"] {
        let outcome = service
            .reset_password(reset(realm, token, Some("net-a")))
            .await;
        assert!(limited(&outcome));
    }
    assert_eq!((source.calls(), hashes.count()), (LIMIT, LIMIT));

    // Another network keeps its own budget.
    let outcome = service
        .reset_password(reset(realm, "unknown-reset-token", Some("net-b")))
        .await;
    assert!(!limited(&outcome));
    assert_eq!(source.calls(), LIMIT + 1);
    Ok(())
}

#[tokio::test]
async fn without_a_network_fingerprint_there_is_no_per_network_limit() -> Result<(), AuthError> {
    let (source, hashes) = (Arc::new(Source::default()), Arc::new(Hashes::default()));
    let service = service(&source, &hashes, BreachCheckMode::Api)?;
    let realm = RealmId::new();
    for _ in 0..(LIMIT + 5) {
        let outcome = service
            .reset_password(reset(realm, "unknown-reset-token", None))
            .await;
        assert!(!limited(&outcome));
    }
    assert_eq!(source.calls(), LIMIT + 5);
    Ok(())
}

#[tokio::test]
async fn a_source_that_cannot_answer_gives_the_attempt_back() -> Result<(), AuthError> {
    let (source, hashes) = (Arc::new(Source::default()), Arc::new(Hashes::default()));
    source.down.store(true, Ordering::SeqCst);
    let service = service(&source, &hashes, BreachCheckMode::Strict)?;
    let realm = RealmId::new();
    // Strict mode refuses while the source is down: nothing was checked, so
    // nothing is spent and the network never reaches the limit.
    for _ in 0..(LIMIT + 5) {
        let outcome = service
            .reset_password(reset(realm, "unknown-reset-token", Some("net-a")))
            .await;
        assert!(!limited(&outcome));
    }
    assert_eq!((source.calls(), hashes.count()), (LIMIT + 5, 0));
    Ok(())
}

#[tokio::test]
async fn a_wrong_current_password_asks_the_source_nothing() -> Result<(), AuthError> {
    let (source, hashes) = (Arc::new(Source::default()), Arc::new(Hashes::default()));
    let service = service(&source, &hashes, BreachCheckMode::Api)?;
    let realm = RealmId::new();
    let registration = service
        .register(RegisterRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(STRONG),
            device: DeviceContext::default(),
        })
        .await?;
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
    let looked_up = source.calls();
    for _ in 0..40 {
        let _ = service
            .change_password(ChangePasswordRequest {
                realm_id: realm,
                access_token: SecretString::new(&access),
                current_password: SecretString::new("not the current password 99"),
                second_factor: None,
                new_password: SecretString::new(FRESH),
            })
            .await;
    }
    assert_eq!(source.calls(), looked_up, "no lookup before the proof");
    Ok(())
}
