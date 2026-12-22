//! Deterministic login-rehash races against credential replacement.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use chrono::Utc;
use sdk_auth_core::{
    AuthService, AuthStore, Authentication, BeginTotpEnrollmentRequest, ChangePasswordRequest,
    CompleteLoginRequest, ConfirmTotpEnrollmentRequest, LoginOutcome, LoginRequest,
    ManageMfaRequest, MfaManagementProof, RegisterRequest, RehashPassword, ResetPasswordRequest,
    SecondFactorProof, TotpActivation,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, OsTokenGenerator, PasswordEngine, TokenGenerator, VaultKey,
    XChaCha20Vault,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;
use sdk_auth_types::{DeviceContext, OpaqueToken, RealmId, SecretBytes, SecretString, UserId};
use tokio::sync::Notify;

#[path = "support/totp.rs"]
mod totp_support;

const OLD: &str = "correct horse battery staple";
const NEW: &str = "a different secure replacement credential";

#[derive(Default)]
struct RehashGate {
    reached: Notify,
    released: Mutex<bool>,
    resume: Condvar,
}

impl RehashGate {
    fn pause(&self) -> Result<(), AuthError> {
        let released = self
            .released
            .lock()
            .map_err(|_| AuthError::crypto_failure())?;
        self.reached.notify_one();
        // A failing harness must never strand a runtime worker indefinitely.
        let (released, _) = self
            .resume
            .wait_timeout_while(released, Duration::from_secs(30), |released| !*released)
            .map_err(|_| AuthError::crypto_failure())?;
        if *released {
            Ok(())
        } else {
            Err(AuthError::crypto_failure())
        }
    }

    fn release(&self) -> Result<(), AuthError> {
        *self
            .released
            .lock()
            .map_err(|_| AuthError::crypto_failure())? = true;
        self.resume.notify_all();
        Ok(())
    }
}

struct PausedRehashEngine {
    inner: Argon2PasswordEngine,
    gate: Arc<RehashGate>,
}

struct PausedManagementVerifyEngine {
    inner: Argon2PasswordEngine,
    gate: Arc<RehashGate>,
    armed: AtomicBool,
}

impl PasswordEngine for PausedManagementVerifyEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        self.inner.hash(password)
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        let valid = self.inner.verify(password, encoded)?;
        if valid && self.armed.swap(false, Ordering::SeqCst) {
            self.gate.pause()?;
        }
        Ok(valid)
    }

    fn fake_verify(&self, password: &SecretString) -> Result<(), AuthError> {
        self.inner.fake_verify(password)
    }

    fn needs_rehash(&self, encoded: &str) -> bool {
        self.inner.needs_rehash(encoded)
    }
}

impl PasswordEngine for PausedRehashEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        let replacement = self.inner.hash(password)?;
        self.gate.pause()?;
        Ok(replacement)
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        self.inner.verify(password, encoded)
    }

    fn fake_verify(&self, password: &SecretString) -> Result<(), AuthError> {
        self.inner.fake_verify(password)
    }

    fn needs_rehash(&self, _encoded: &str) -> bool {
        true
    }
}

pub fn service(
    store: Arc<dyn AuthStore>,
    engine: Arc<dyn PasswordEngine>,
) -> Result<Arc<AuthService>, AuthError> {
    service_with_tokens(store, engine, Arc::new(OsTokenGenerator))
}

struct PausedTokenGenerator(Arc<RehashGate>);

impl TokenGenerator for PausedTokenGenerator {
    fn generate(&self) -> Result<OpaqueToken, AuthError> {
        let token = OsTokenGenerator.generate()?;
        self.0.pause()?;
        Ok(token)
    }
}

fn service_with_tokens(
    store: Arc<dyn AuthStore>,
    engine: Arc<dyn PasswordEngine>,
    tokens: Arc<dyn TokenGenerator>,
) -> Result<Arc<AuthService>, AuthError> {
    Ok(Arc::new(
        AuthService::builder()
            .store(store)
            .password_engine(engine)
            .secret_vault(Arc::new(XChaCha20Vault::new(
                "test-only",
                vec![VaultKey::new(
                    "test-only",
                    SecretBytes::new(vec![0x5A; 32]),
                )?],
            )?))
            .token_generator(tokens)
            .build()?,
    ))
}

fn login(realm_id: RealmId, password: &str) -> LoginRequest {
    LoginRequest {
        realm_id,
        email: "rehash@example.test".to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    }
}

fn authenticated(outcome: LoginOutcome) -> Result<sdk_auth_core::Authentication, AuthError> {
    match outcome {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(AuthError::storage_unavailable()),
    }
}

pub async fn exercise_rehash_race(store: Arc<dyn AuthStore>, reset: bool) -> Result<(), AuthError> {
    exercise_credential_race(store, reset, None).await
}

pub async fn exercise_late_grant_race(
    store: Arc<dyn AuthStore>,
    reset: bool,
    rehash: bool,
) -> Result<(), AuthError> {
    exercise_credential_race(store, reset, Some(rehash)).await
}

async fn exercise_credential_race(
    store: Arc<dyn AuthStore>,
    reset: bool,
    pause_grant: Option<bool>,
) -> Result<(), AuthError> {
    let realm = RealmId::new();
    let ordinary = service(
        Arc::clone(&store),
        Arc::new(Argon2PasswordEngine::recommended()?),
    )?;
    let registration = ordinary
        .register(RegisterRequest {
            realm_id: realm,
            email: "rehash@example.test".to_owned(),
            password: SecretString::new(OLD),
            device: Default::default(),
        })
        .await?;
    ordinary
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let initial = authenticated(ordinary.login(login(realm, OLD)).await?)?;
    let reset_dispatch = ordinary
        .request_password_reset(realm, "rehash@example.test".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let gate = Arc::new(RehashGate::default());
    let rehash_gate = if pause_grant.is_some() {
        let released = Arc::new(RehashGate::default());
        released.release()?;
        released
    } else {
        Arc::clone(&gate)
    };
    let engine: Arc<dyn PasswordEngine> = if pause_grant == Some(false) {
        Arc::new(Argon2PasswordEngine::recommended()?)
    } else {
        Arc::new(PausedRehashEngine {
            inner: Argon2PasswordEngine::recommended()?,
            gate: rehash_gate,
        })
    };
    let tokens: Arc<dyn TokenGenerator> = if pause_grant.is_some() {
        Arc::new(PausedTokenGenerator(Arc::clone(&gate)))
    } else {
        Arc::new(OsTokenGenerator)
    };
    let delayed = service_with_tokens(store, engine, tokens)?;
    // PasswordEngine and TokenGenerator are synchronous, so the pause blocks
    // its thread. Run the delayed login on a blocking thread, but on the SAME
    // runtime: a nested runtime would own any pool connection it opened, and
    // that connection stalls (idle in transaction) while the pause blocks the
    // nested runtime that drives its I/O.
    let runtime = tokio::runtime::Handle::current();
    let pending =
        tokio::task::spawn_blocking(move || runtime.block_on(delayed.login(login(realm, OLD))));
    tokio::time::timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .map_err(|_| AuthError::crypto_failure())?;

    // Both operations use the real service/store; only hash/token timing is paused.
    let mutation = if reset {
        ordinary
            .reset_password(ResetPasswordRequest {
                realm_id: realm,
                reset_token: SecretString::new(reset_dispatch.token.expose_secret()),
                new_password: SecretString::new(NEW),
                device: Default::default(),
            })
            .await
    } else {
        ordinary
            .change_password(ChangePasswordRequest {
                realm_id: realm,
                access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
                current_password: SecretString::new(OLD),
                new_password: SecretString::new(NEW),
                second_factor: None,
            })
            .await
    };
    gate.release()?;
    mutation?;
    let delayed_result = pending
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        delayed_result.err().map(|error| error.code()),
        Some(ErrorCode::InvalidCredentials),
        "an old-password login must not create a session after credential replacement"
    );
    assert!(
        ordinary
            .validate_access(
                realm,
                &SecretString::new(initial.tokens.access_token.expose_secret())
            )
            .await
            .is_err()
    );
    assert!(
        ordinary.login(login(realm, OLD)).await.is_err(),
        "old password must stay invalid"
    );
    let fresh = authenticated(ordinary.login(login(realm, NEW)).await?)?;
    assert_eq!(
        ordinary
            .list_sessions(
                realm,
                &SecretString::new(fresh.tokens.access_token.expose_secret())
            )
            .await?
            .iter()
            .filter(|session| session.revoked_at.is_none())
            .count(),
        1
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_rehash_cannot_overwrite_changed_password() -> Result<(), AuthError> {
    exercise_rehash_race(Arc::new(MemoryAuthStore::new()), false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_rehash_cannot_overwrite_changed_password() -> Result<(), AuthError> {
    exercise_rehash_race(Arc::new(SqliteAuthStore::in_memory()?), false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_rehash_cannot_overwrite_reset_password() -> Result<(), AuthError> {
    exercise_rehash_race(Arc::new(MemoryAuthStore::new()), true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_rehash_cannot_overwrite_reset_password() -> Result<(), AuthError> {
    exercise_rehash_race(Arc::new(SqliteAuthStore::in_memory()?), true).await
}

pub async fn exercise_rehash_contract(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let engine = Arc::new(Argon2PasswordEngine::recommended()?);
    let ordinary = service(Arc::clone(&store), engine.clone())?;
    let realm = RealmId::new();
    let registration = ordinary
        .register(RegisterRequest {
            realm_id: realm,
            email: "rehash@example.test".to_owned(),
            password: SecretString::new(OLD),
            device: Default::default(),
        })
        .await?;
    ordinary
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let initial = authenticated(ordinary.login(login(realm, OLD)).await?)?;
    let stored = store
        .find_user_by_id(realm, initial.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let command = RehashPassword {
        realm_id: realm,
        user_id: initial.user.id,
        expected_password_hash: stored
            .password_hash
            .ok_or_else(AuthError::storage_unavailable)?,
        new_password_hash: engine.hash(&SecretString::new(OLD))?,
        now: Utc::now(),
    };
    let mut foreign = command.clone();
    foreign.realm_id = RealmId::new();
    assert!(!store.rehash_password(foreign).await?);
    let mut absent = command.clone();
    absent.user_id = UserId::new();
    assert!(!store.rehash_password(absent).await?);
    let mut stale = command.clone();
    stale.expected_password_hash = command.new_password_hash.clone();
    assert!(!store.rehash_password(stale).await?);
    let (first, second) = tokio::join!(
        store.rehash_password(command.clone()),
        store.rehash_password(command.clone())
    );
    assert_eq!(usize::from(first?) + usize::from(second?), 1);
    assert!(!store.rehash_password(command.clone()).await?);
    let updated = store
        .find_user_by_id(realm, initial.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert!(updated.password_hash.as_deref() == Some(command.new_password_hash.as_str()));
    // Rehash is not credential revocation; existing sessions remain usable.
    assert!(
        ordinary
            .validate_access(
                realm,
                &SecretString::new(initial.tokens.access_token.expose_secret())
            )
            .await
            .is_ok()
    );
    let gate = Arc::new(RehashGate::default());
    gate.release()?;
    let upgrading = service(
        Arc::clone(&store),
        Arc::new(PausedRehashEngine {
            inner: Argon2PasswordEngine::recommended()?,
            gate,
        }),
    )?;
    let fresh = authenticated(upgrading.login(login(realm, OLD)).await?)?;
    assert!(
        ordinary
            .validate_access(
                realm,
                &SecretString::new(fresh.tokens.access_token.expose_secret())
            )
            .await
            .is_ok()
    );
    let final_user = store
        .find_user_by_id(realm, initial.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert!(final_user.password_hash != updated.password_hash);
    assert_eq!(
        store
            .find_password_user_by_email(realm, "rehash@example.test")
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .revision,
        0,
        "rehash must preserve the semantic credential revision"
    );
    assert!(
        ordinary
            .validate_access(
                realm,
                &SecretString::new(initial.tokens.access_token.expose_secret())
            )
            .await
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
async fn memory_rehash_is_atomic_scoped_and_preserves_sessions() -> Result<(), AuthError> {
    exercise_rehash_contract(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_rehash_is_atomic_scoped_and_preserves_sessions() -> Result<(), AuthError> {
    exercise_rehash_contract(Arc::new(SqliteAuthStore::in_memory()?)).await
}

macro_rules! late_grant_test {
    ($name:ident, $store:expr, $reset:expr, $rehash:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<(), AuthError> {
            exercise_late_grant_race(Arc::new($store), $reset, $rehash).await
        }
    };
}

late_grant_test!(
    memory_late_grant_after_change,
    MemoryAuthStore::new(),
    false,
    false
);
late_grant_test!(
    memory_late_grant_after_reset,
    MemoryAuthStore::new(),
    true,
    false
);
late_grant_test!(
    memory_rehashed_late_grant_after_change,
    MemoryAuthStore::new(),
    false,
    true
);
late_grant_test!(
    memory_rehashed_late_grant_after_reset,
    MemoryAuthStore::new(),
    true,
    true
);
late_grant_test!(
    sqlite_late_grant_after_change,
    SqliteAuthStore::in_memory()?,
    false,
    false
);
late_grant_test!(
    sqlite_late_grant_after_reset,
    SqliteAuthStore::in_memory()?,
    true,
    false
);
late_grant_test!(
    sqlite_rehashed_late_grant_after_change,
    SqliteAuthStore::in_memory()?,
    false,
    true
);
late_grant_test!(
    sqlite_rehashed_late_grant_after_reset,
    SqliteAuthStore::in_memory()?,
    true,
    true
);

pub async fn register_account(
    service: &AuthService,
    realm: RealmId,
    email: &str,
) -> Result<Authentication, AuthError> {
    let registration = service
        .register(RegisterRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(OLD),
            device: Default::default(),
        })
        .await?;
    service
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let mut request = login(realm, OLD);
    request.email = email.to_owned();
    authenticated(service.login(request).await?)
}

async fn enable_mfa(
    service: &AuthService,
    account: &Authentication,
) -> Result<TotpActivation, AuthError> {
    let access = || SecretString::new(account.tokens.access_token.expose_secret());
    let realm = account.user.realm_id;
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access(),
            password: SecretString::new(OLD),
            issuer: "Example".into(),
        })
        .await?;
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access(),
            enrollment_id: enrollment.id,
            code: SecretString::new(totp_support::test_totp(
                enrollment.base32_secret.expose_secret(),
                Utc::now().timestamp(),
            )?),
            trust_current_device: true,
        })
        .await
}

pub async fn exercise_management_reset_race(
    store: Arc<dyn AuthStore>,
    regenerate: bool,
) -> Result<(), AuthError> {
    let ordinary = service(
        store.clone(),
        Arc::new(Argon2PasswordEngine::recommended()?),
    )?;
    let realm = RealmId::new();
    let initial = register_account(&ordinary, realm, "rehash@example.test").await?;
    let activation = enable_mfa(&ordinary, &initial).await?;
    let user_id = initial.user.id;
    let recovery_for_login = SecretString::new(activation.recovery_codes[0].expose_secret());
    let dispatch = ordinary
        .request_password_reset(realm, "rehash@example.test".into())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;

    let gate = Arc::new(RehashGate::default());
    let delayed = service(
        store.clone(),
        Arc::new(PausedManagementVerifyEngine {
            inner: Argon2PasswordEngine::recommended()?,
            gate: gate.clone(),
            armed: AtomicBool::new(true),
        }),
    )?;
    let runtime = tokio::runtime::Handle::current();
    let pending = tokio::task::spawn_blocking(move || {
        runtime.block_on(async move {
            let request = ManageMfaRequest {
                realm_id: realm,
                access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
                proof: MfaManagementProof {
                    password: SecretString::new(OLD),
                    second_factor: SecondFactorProof::RecoveryCode(SecretString::new(
                        activation.recovery_codes[0].expose_secret(),
                    )),
                },
            };
            if regenerate {
                delayed.regenerate_recovery_codes(request).await.map(|_| ())
            } else {
                delayed.disable_mfa(request).await
            }
        })
    });
    tokio::time::timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .map_err(|_| AuthError::crypto_failure())?;
    let reset = ordinary
        .reset_password(ResetPasswordRequest {
            realm_id: realm,
            reset_token: SecretString::new(dispatch.token.expose_secret()),
            new_password: SecretString::new(NEW),
            device: Default::default(),
        })
        .await;
    gate.release()?;
    assert!(
        reset.is_ok(),
        "password reset failed: {:?}",
        reset.err().map(|e| e.code())
    );
    let result = pending
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        result.err().map(|e| e.code()),
        Some(ErrorCode::InvalidCredentials),
        "a revoked session must not change MFA after password reset"
    );
    assert!(store.find_totp_factor(realm, user_id).await?.is_some());
    let LoginOutcome::SecondFactorRequired(challenge) = ordinary.login(login(realm, NEW)).await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    ordinary
        .complete_login(CompleteLoginRequest {
            realm_id: realm,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::RecoveryCode(recovery_for_login),
            trust_device: false,
        })
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_reset_invalidates_inflight_mfa_disable() -> Result<(), AuthError> {
    exercise_management_reset_race(Arc::new(MemoryAuthStore::new()), false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_reset_invalidates_inflight_recovery_regeneration() -> Result<(), AuthError> {
    exercise_management_reset_race(Arc::new(MemoryAuthStore::new()), true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_reset_invalidates_inflight_mfa_disable() -> Result<(), AuthError> {
    exercise_management_reset_race(Arc::new(SqliteAuthStore::in_memory()?), false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_reset_invalidates_inflight_recovery_regeneration() -> Result<(), AuthError> {
    exercise_management_reset_race(Arc::new(SqliteAuthStore::in_memory()?), true).await
}

/// Pause AFTER factor selection but BEFORE a password-derived grant is persisted.
/// The real credential writer must win, without issuing even a pending MFA token.
pub async fn exercise_mfa_late_grant(
    store: Arc<dyn AuthStore>,
    reset: bool,
    trusted: bool,
) -> Result<(), AuthError> {
    let realm = RealmId::new();
    let ordinary = service(
        store.clone(),
        Arc::new(Argon2PasswordEngine::recommended()?),
    )?;
    let initial = register_account(&ordinary, realm, "rehash@example.test").await?;
    let activation = enable_mfa(&ordinary, &initial).await?;
    let mut request = login(realm, OLD);
    if trusted {
        request.trusted_device_token = Some(SecretString::new(
            activation
                .trusted_device_grant
                .as_ref()
                .ok_or_else(AuthError::storage_unavailable)?
                .token
                .expose_secret(),
        ));
    }
    let gate = Arc::new(RehashGate::default());
    let delayed = service_with_tokens(
        store.clone(),
        Arc::new(Argon2PasswordEngine::recommended()?),
        Arc::new(PausedTokenGenerator(gate.clone())),
    )?;
    let runtime = tokio::runtime::Handle::current();
    let pending = tokio::task::spawn_blocking(move || runtime.block_on(delayed.login(request)));
    tokio::time::timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .map_err(|_| AuthError::crypto_failure())?;
    let mutation = if reset {
        let dispatch = ordinary
            .request_password_reset(realm, "rehash@example.test".into())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        ordinary
            .reset_password(ResetPasswordRequest {
                realm_id: realm,
                reset_token: SecretString::new(dispatch.token.expose_secret()),
                new_password: SecretString::new(NEW),
                device: Default::default(),
            })
            .await
    } else {
        ordinary
            .change_password(ChangePasswordRequest {
                realm_id: realm,
                access_token: SecretString::new(initial.tokens.access_token.expose_secret()),
                current_password: SecretString::new(OLD),
                new_password: SecretString::new(NEW),
                second_factor: Some(SecondFactorProof::RecoveryCode(SecretString::new(
                    activation.recovery_codes[0].expose_secret(),
                ))),
            })
            .await
    };
    gate.release()?;
    mutation?;
    assert_eq!(
        pending
            .await
            .map_err(|_| AuthError::storage_unavailable())?
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidCredentials),
        "a stale password must not issue a session or MFA challenge"
    );
    assert_eq!(
        store
            .find_password_user_by_email(realm, "rehash@example.test")
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .revision,
        1
    );
    let LoginOutcome::SecondFactorRequired(challenge) = ordinary.login(login(realm, NEW)).await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    let fresh = ordinary
        .complete_login(CompleteLoginRequest {
            realm_id: realm,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::RecoveryCode(SecretString::new(
                activation.recovery_codes[1].expose_secret(),
            )),
            trust_device: false,
        })
        .await?;
    assert_eq!(
        ordinary
            .list_sessions(
                realm,
                &SecretString::new(fresh.tokens.access_token.expose_secret())
            )
            .await?
            .iter()
            .filter(|s| s.revoked_at.is_none())
            .count(),
        1
    );
    Ok(())
}

pub async fn exercise_factor_activation_race(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let realm = RealmId::new();
    let ordinary = service(
        store.clone(),
        Arc::new(Argon2PasswordEngine::recommended()?),
    )?;
    let initial = register_account(&ordinary, realm, "rehash@example.test").await?;
    let gate = Arc::new(RehashGate::default());
    let delayed = service_with_tokens(
        store,
        Arc::new(Argon2PasswordEngine::recommended()?),
        Arc::new(PausedTokenGenerator(gate.clone())),
    )?;
    let runtime = tokio::runtime::Handle::current();
    let pending =
        tokio::task::spawn_blocking(move || runtime.block_on(delayed.login(login(realm, OLD))));
    tokio::time::timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .map_err(|_| AuthError::crypto_failure())?;
    let activation = enable_mfa(&ordinary, &initial).await;
    gate.release()?;
    activation?;
    assert_eq!(
        pending
            .await
            .map_err(|_| AuthError::storage_unavailable())?
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidCredentials),
        "factor activation must close the password-only branch"
    );
    assert!(matches!(
        ordinary.login(login(realm, OLD)).await?,
        LoginOutcome::SecondFactorRequired(_)
    ));
    Ok(())
}

pub async fn exercise_foreign_trusted_replay(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let realm = RealmId::new();
    let service = service(store, Arc::new(Argon2PasswordEngine::recommended()?))?;
    let alice = register_account(&service, realm, "alice@example.test").await?;
    let bob = register_account(&service, realm, "bob@example.test").await?;
    enable_mfa(&service, &alice).await?;
    let bob_activation = enable_mfa(&service, &bob).await?;
    let original = bob_activation
        .trusted_device_grant
        .ok_or_else(AuthError::storage_unavailable)?;
    let request = |email: &str, token: &str| {
        let mut request = login(realm, OLD);
        request.email = email.into();
        request.trusted_device_token = Some(SecretString::new(token));
        request
    };
    let rotated = authenticated(
        service
            .login(request("bob@example.test", original.token.expose_secret()))
            .await?,
    )?;
    // Alice presents Bob's consumed token; even replay handling must be owner-scoped.
    assert!(matches!(
        service
            .login(request(
                "alice@example.test",
                original.token.expose_secret()
            ))
            .await?,
        LoginOutcome::SecondFactorRequired(_)
    ));
    let current = rotated
        .trusted_device_grant
        .ok_or_else(AuthError::storage_unavailable)?;
    authenticated(
        service
            .login(request("bob@example.test", current.token.expose_secret()))
            .await?,
    )?;
    Ok(())
}

pub async fn exercise_legacy_write_closes_mfa(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let realm = RealmId::new();
    let engine = Arc::new(Argon2PasswordEngine::recommended()?);
    let service = service(store.clone(), engine.clone())?;
    let initial = register_account(&service, realm, "rehash@example.test").await?;
    let activation = enable_mfa(&service, &initial).await?;
    let LoginOutcome::SecondFactorRequired(challenge) = service.login(login(realm, OLD)).await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    store
        .update_password_hash(
            realm,
            initial.user.id,
            engine.hash(&SecretString::new(NEW))?,
            Utc::now(),
        )
        .await?;
    assert_eq!(
        service
            .complete_login(CompleteLoginRequest {
                realm_id: realm,
                challenge_token: SecretString::new(challenge.token.expose_secret()),
                proof: SecondFactorProof::RecoveryCode(SecretString::new(
                    activation.recovery_codes[0].expose_secret()
                )),
                trust_device: true,
            })
            .await
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::SecondFactorInvalid)
    );
    Ok(())
}

macro_rules! mfa_grant_test {
    ($name:ident, $store:expr, $reset:expr, $trusted:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<(), AuthError> {
            exercise_mfa_late_grant(Arc::new($store), $reset, $trusted).await
        }
    };
}
mfa_grant_test!(
    memory_mfa_late_grant_change,
    MemoryAuthStore::new(),
    false,
    false
);
mfa_grant_test!(
    memory_mfa_late_grant_reset,
    MemoryAuthStore::new(),
    true,
    false
);
mfa_grant_test!(
    memory_trusted_late_grant_change,
    MemoryAuthStore::new(),
    false,
    true
);
mfa_grant_test!(
    memory_trusted_late_grant_reset,
    MemoryAuthStore::new(),
    true,
    true
);
mfa_grant_test!(
    sqlite_mfa_late_grant_change,
    SqliteAuthStore::in_memory()?,
    false,
    false
);
mfa_grant_test!(
    sqlite_mfa_late_grant_reset,
    SqliteAuthStore::in_memory()?,
    true,
    false
);
mfa_grant_test!(
    sqlite_trusted_late_grant_change,
    SqliteAuthStore::in_memory()?,
    false,
    true
);
mfa_grant_test!(
    sqlite_trusted_late_grant_reset,
    SqliteAuthStore::in_memory()?,
    true,
    true
);

macro_rules! grant_contract_test {
    ($name:ident, $store:expr, $contract:ident) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() -> Result<(), AuthError> {
            $contract(Arc::new($store)).await
        }
    };
}
grant_contract_test!(
    memory_factor_activation_race,
    MemoryAuthStore::new(),
    exercise_factor_activation_race
);
grant_contract_test!(
    sqlite_factor_activation_race,
    SqliteAuthStore::in_memory()?,
    exercise_factor_activation_race
);
grant_contract_test!(
    memory_foreign_trusted_replay,
    MemoryAuthStore::new(),
    exercise_foreign_trusted_replay
);
grant_contract_test!(
    sqlite_foreign_trusted_replay,
    SqliteAuthStore::in_memory()?,
    exercise_foreign_trusted_replay
);
grant_contract_test!(
    memory_legacy_write_closes_mfa,
    MemoryAuthStore::new(),
    exercise_legacy_write_closes_mfa
);
grant_contract_test!(
    sqlite_legacy_write_closes_mfa,
    SqliteAuthStore::in_memory()?,
    exercise_legacy_write_closes_mfa
);
