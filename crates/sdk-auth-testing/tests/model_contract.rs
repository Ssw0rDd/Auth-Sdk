//! Model-based contract: random operation sequences give the same observable
//! outcomes on every store.
//!
//! The memory store is the reference. Each case replays one sequence of
//! sign-ups, logins (right and wrong password), refreshes, logouts, "sign out
//! everywhere", resets, password changes and clock jumps on a fresh realm, and
//! records what each step returned: the error code or a short success tag.
//! A store that disagrees on any step fails with the shrunk sequence.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{Duration, TimeZone as _, Utc};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestCaseError, TestRunner};
use sdk_auth_core::{
    AuthConfig, AuthService, AuthStore, Authentication, ChangePasswordRequest, LoginOutcome,
    LoginRequest, RefreshRequest, RegisterRequest, ResetPasswordRequest,
};
use sdk_auth_crypto::{OsTokenGenerator, PasswordEngine, VaultKey, XChaCha20Vault};
use sdk_auth_error::AuthError;
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

const ACCOUNTS: usize = 2;
const SLOTS: usize = 3;

/// One step of a generated sequence. Indexes pick an account or a session
/// slot; a step whose input does not exist yet records `skip`.
#[derive(Debug, Clone)]
pub enum Step {
    /// Signs up an account (again, when it already exists).
    Register(usize),
    /// Redeems the account's latest verification link.
    Verify(usize),
    /// Logs in and keeps the session in a slot.
    Login {
        /// Account index.
        account: usize,
        /// Uses the current password, or a wrong one.
        correct: bool,
        /// Slot that keeps the session.
        slot: usize,
    },
    /// Rotates the slot's refresh token.
    Refresh(usize),
    /// Checks the slot's access token.
    Validate(usize),
    /// Ends the slot's session.
    Logout(usize),
    /// Ends every session of the slot's account.
    RevokeAll(usize),
    /// Asks for a reset link.
    RequestReset(usize),
    /// Redeems the account's latest reset link with a new password.
    Reset(usize),
    /// Changes the password from the slot's session.
    ChangePassword(usize),
    /// Moves the clock forward by some minutes.
    Advance(i64),
}

/// Sequences of up to 24 steps.
pub fn steps() -> impl Strategy<Value = Vec<Step>> {
    let account = 0..ACCOUNTS;
    let slot = 0..SLOTS;
    let step = prop_oneof![
        2 => account.clone().prop_map(Step::Register),
        2 => account.clone().prop_map(Step::Verify),
        4 => (account.clone(), any::<bool>(), slot.clone())
            .prop_map(|(account, correct, slot)| Step::Login { account, correct, slot }),
        2 => slot.clone().prop_map(Step::Refresh),
        2 => slot.clone().prop_map(Step::Validate),
        1 => slot.clone().prop_map(Step::Logout),
        1 => slot.clone().prop_map(Step::RevokeAll),
        1 => account.clone().prop_map(Step::RequestReset),
        1 => account.prop_map(Step::Reset),
        1 => slot.prop_map(Step::ChangePassword),
        1 => prop_oneof![Just(1_i64), Just(16), Just(61), Just(24 * 60)].prop_map(Step::Advance),
    ];
    prop::collection::vec(step, 1..24)
}

/// Replays `cases` random sequences on a fresh memory store and on `subject`.
///
/// `subject` is shared by all cases; each case uses a new realm, so nothing
/// leaks between them. Run on the runtime that owns `subject`'s connections.
pub fn assert_matches_memory(
    runtime: &tokio::runtime::Runtime,
    subject: Arc<dyn AuthStore>,
    cases: u32,
) -> Result<(), AuthError> {
    let mut runner = TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let outcome = runner.run(&steps(), |steps| {
        runtime.block_on(async {
            let expected = replay(Arc::new(MemoryAuthStore::new()), &steps)
                .await
                .map_err(|error| TestCaseError::fail(format!("reference: {error:?}")))?;
            let actual = replay(Arc::clone(&subject), &steps)
                .await
                .map_err(|error| TestCaseError::fail(format!("subject: {error:?}")))?;
            prop_assert_eq!(expected, actual);
            Ok(())
        })
    });
    match outcome {
        Ok(()) => Ok(()),
        Err(failure) => {
            eprintln!("model contract failed: {failure}");
            Err(AuthError::storage_unavailable())
        }
    }
}

/// Fast, deterministic stand-in for Argon2: outcomes, not hashing cost, are
/// under test here.
struct PlainPasswordEngine;

impl PasswordEngine for PlainPasswordEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        Ok(format!("$model${}", password.expose_secret()))
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        Ok(self.hash(password)? == encoded)
    }

    fn fake_verify(&self, _password: &SecretString) -> Result<(), AuthError> {
        Ok(())
    }

    fn needs_rehash(&self, _encoded: &str) -> bool {
        false
    }
}

struct Account {
    email: String,
    password: String,
    verification: Option<String>,
    reset: Option<String>,
}

/// Replays one sequence and returns what every step produced.
pub async fn replay(store: Arc<dyn AuthStore>, steps: &[Step]) -> Result<Vec<String>, AuthError> {
    let start = Utc
        .with_ymd_and_hms(2026, 10, 17, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(start));
    let service = AuthService::builder()
        .store(store)
        .password_engine(Arc::new(PlainPasswordEngine))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "model-v1",
            vec![VaultKey::new("model-v1", SecretBytes::new(vec![0x4D; 32]))?],
        )?))
        .clock(clock.clone())
        .config(AuthConfig::default())
        .build()?;
    let realm_id = RealmId::new();
    let mut accounts: Vec<Account> = (0..ACCOUNTS)
        .map(|index| Account {
            email: format!("model-{index}@example.com"),
            password: format!("model password number {index}"),
            verification: None,
            reset: None,
        })
        .collect();
    let mut slots: Vec<Option<Authentication>> = (0..SLOTS).map(|_| None).collect();
    let mut changes = 0_u32;
    let mut trace = Vec::with_capacity(steps.len());

    for step in steps {
        let outcome = match step {
            Step::Register(index) => {
                let account = &mut accounts[*index];
                tag(service
                    .register(RegisterRequest {
                        realm_id,
                        email: account.email.clone(),
                        password: SecretString::new(&account.password),
                        device: Default::default(),
                    })
                    .await
                    .map(|registration| {
                        account.verification =
                            Some(registration.verification.token.expose_secret().to_owned());
                        "registered"
                    }))
            }
            Step::Verify(index) => match &accounts[*index].verification {
                None => "skip".to_owned(),
                Some(token) => tag(service
                    .verify_email(realm_id, &SecretString::new(token))
                    .await
                    .map(|_| "verified")),
            },
            Step::Login {
                account,
                correct,
                slot,
            } => {
                let account = &accounts[*account];
                let password = if *correct {
                    account.password.clone()
                } else {
                    "definitely the wrong password".to_owned()
                };
                let result = service
                    .login(LoginRequest {
                        realm_id,
                        email: account.email.clone(),
                        password: SecretString::new(password),
                        remember_me: false,
                        trusted_device_token: None,
                        device: DeviceContext {
                            name: None,
                            network_hash: Some("model-network".to_owned()),
                            user_agent: None,
                        },
                        device_token: None,
                    })
                    .await;
                match result {
                    Ok(LoginOutcome::Authenticated(authentication)) => {
                        slots[*slot] = Some(*authentication);
                        "authenticated".to_owned()
                    }
                    Ok(_) => "second_factor".to_owned(),
                    Err(error) => code(&error),
                }
            }
            Step::Refresh(slot) => match &slots[*slot] {
                None => "skip".to_owned(),
                Some(current) => {
                    let result = service
                        .refresh(RefreshRequest {
                            realm_id,
                            refresh_token: SecretString::new(
                                current.tokens.refresh_token.expose_secret(),
                            ),
                        })
                        .await;
                    match result {
                        Ok(next) => {
                            slots[*slot] = Some(next);
                            "refreshed".to_owned()
                        }
                        Err(error) => code(&error),
                    }
                }
            },
            Step::Validate(slot) => match access(&slots[*slot]) {
                None => "skip".to_owned(),
                Some(token) => tag(service
                    .validate_access(realm_id, &token)
                    .await
                    .map(|_| "valid")),
            },
            Step::Logout(slot) => match access(&slots[*slot]) {
                None => "skip".to_owned(),
                Some(token) => tag(service.logout(realm_id, &token).await.map(|_| "logged_out")),
            },
            Step::RevokeAll(slot) => match access(&slots[*slot]) {
                None => "skip".to_owned(),
                Some(token) => match service.revoke_all_sessions(realm_id, &token).await {
                    Ok(count) => format!("revoked:{count}"),
                    Err(error) => code(&error),
                },
            },
            Step::RequestReset(index) => {
                let account = &mut accounts[*index];
                match service
                    .request_password_reset(realm_id, account.email.clone())
                    .await
                {
                    Ok(Some(dispatch)) => {
                        account.reset = Some(dispatch.token.expose_secret().to_owned());
                        "reset_sent".to_owned()
                    }
                    Ok(None) => "reset_silent".to_owned(),
                    Err(error) => code(&error),
                }
            }
            Step::Reset(index) => {
                changes += 1;
                let account = &mut accounts[*index];
                match account.reset.clone() {
                    None => "skip".to_owned(),
                    Some(token) => {
                        let replacement = format!("model replacement password {changes}");
                        let result = service
                            .reset_password(ResetPasswordRequest {
                                realm_id,
                                reset_token: SecretString::new(token),
                                new_password: SecretString::new(&replacement),
                                device: Default::default(),
                            })
                            .await;
                        if result.is_ok() {
                            account.password = replacement;
                        }
                        tag(result.map(|_| "reset"))
                    }
                }
            }
            Step::ChangePassword(slot) => {
                changes += 1;
                match &slots[*slot] {
                    None => "skip".to_owned(),
                    Some(current) => {
                        let owner = accounts
                            .iter_mut()
                            .find(|account| current.user.email.normalized() == account.email);
                        match owner {
                            None => "skip".to_owned(),
                            Some(account) => {
                                let replacement = format!("model changed password {changes}");
                                let result = service
                                    .change_password(ChangePasswordRequest {
                                        realm_id,
                                        access_token: SecretString::new(
                                            current.tokens.access_token.expose_secret(),
                                        ),
                                        current_password: SecretString::new(&account.password),
                                        second_factor: None,
                                        new_password: SecretString::new(&replacement),
                                    })
                                    .await;
                                if result.is_ok() {
                                    account.password = replacement;
                                }
                                tag(result.map(|_| "changed"))
                            }
                        }
                    }
                }
            }
            Step::Advance(minutes) => {
                clock.advance(Duration::minutes(*minutes))?;
                format!("advanced:{minutes}")
            }
        };
        trace.push(outcome);
    }
    Ok(trace)
}

fn access(slot: &Option<Authentication>) -> Option<SecretString> {
    slot.as_ref()
        .map(|current| SecretString::new(current.tokens.access_token.expose_secret()))
}

fn tag<T: std::fmt::Display>(result: Result<T, AuthError>) -> String {
    match result {
        Ok(success) => success.to_string(),
        Err(error) => code(&error),
    }
}

fn code(error: &AuthError) -> String {
    format!("error:{}", error.code().as_str())
}

#[test]
fn sqlite_matches_memory() -> Result<(), AuthError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| AuthError::storage_unavailable())?;
    let subject: Arc<dyn AuthStore> = Arc::new(SqliteAuthStore::in_memory()?);
    assert_matches_memory(&runtime, subject, 64)
}

/// A file database with the read pool: lookups run on read-only connections.
#[test]
fn sqlite_read_pool_matches_memory() -> Result<(), AuthError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| AuthError::storage_unavailable())?;
    let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
    let path = directory.path().join("model.sqlite3");
    sdk_auth_sqlite::SqliteMigrator::migrate(&path)?;
    let subject: Arc<dyn AuthStore> = Arc::new(SqliteAuthStore::open_with(
        &path,
        sdk_auth_sqlite::SqliteOptions {
            readers: 3,
            durability: sdk_auth_sqlite::SqliteDurability::Normal,
        },
    )?);
    assert_matches_memory(&runtime, subject, 32)
}
