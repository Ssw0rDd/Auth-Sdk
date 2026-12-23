//! Throttling contract: who can spend which attempt budget.
//!
//! Every exercise runs against Memory and SQLite here and against PostgreSQL
//! through `sdk-auth-postgres/tests/full_contract.rs`. Policies are shrunk so
//! each case needs only a handful of Argon2 verifications.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AttemptDecision, AttemptKey, AuthConfig, AuthService, AuthStore, BeginTotpEnrollmentRequest,
    Clock, CompleteLoginRequest, ConfirmTotpEnrollmentRequest, LoginAttemptPolicy, LoginOutcome,
    LoginRequest, MfaLoginChallenge, RateLimitStore, RegisterRequest, SecondFactorProof,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const EMAIL: &str = "owner@example.com";
const PASSWORD: &str = "correct horse battery staple";

fn policy(max_failures: u32, progressive: bool) -> LoginAttemptPolicy {
    LoginAttemptPolicy {
        max_failures,
        window: Duration::minutes(15),
        lockout: Duration::minutes(15),
        progressive,
    }
}

struct Harness {
    service: Arc<AuthService>,
    clock: Arc<ManualClock>,
    realm_id: RealmId,
}

impl Harness {
    async fn new(store: Arc<dyn AuthStore>, config: AuthConfig) -> Result<Self, AuthError> {
        let instant = Utc
            .with_ymd_and_hms(2026, 12, 6, 12, 0, 0)
            .single()
            .ok_or_else(AuthError::storage_unavailable)?;
        let clock = Arc::new(ManualClock::new(instant));
        let vault = XChaCha20Vault::new(
            "throttle-v1",
            vec![VaultKey::new("throttle-v1", SecretBytes::new(vec![9; 32]))?],
        )?;
        let service = Arc::new(
            AuthService::builder()
                .store(store)
                .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
                .token_generator(Arc::new(OsTokenGenerator))
                .secret_vault(Arc::new(vault))
                .clock(Arc::clone(&clock) as Arc<dyn Clock>)
                .config(config)
                .build()?,
        );
        let realm_id = RealmId::new();
        let registration = service
            .register(RegisterRequest {
                realm_id,
                email: EMAIL.to_owned(),
                password: SecretString::new(PASSWORD),
                device: Default::default(),
            })
            .await?;
        service
            .verify_email(
                realm_id,
                &SecretString::new(registration.verification.token.expose_secret()),
            )
            .await?;
        Ok(Self {
            service,
            clock,
            realm_id,
        })
    }

    async fn login(
        &self,
        password: &str,
        network: &str,
        trusted_device_token: Option<&str>,
    ) -> Result<LoginOutcome, AuthError> {
        self.service
            .login(LoginRequest {
                realm_id: self.realm_id,
                email: EMAIL.to_owned(),
                password: SecretString::new(password),
                remember_me: false,
                device: DeviceContext {
                    name: None,
                    network_hash: Some(network.to_owned()),
                    user_agent: None,
                },
                trusted_device_token: trusted_device_token.map(SecretString::new),
                device_token: None,
            })
            .await
    }

    /// Enrolls TOTP and returns its base32 secret.
    async fn enroll_totp(&self) -> Result<String, AuthError> {
        let LoginOutcome::Authenticated(session) = self.login(PASSWORD, "enroll", None).await?
        else {
            return Err(AuthError::storage_unavailable());
        };
        let access = session.tokens.access_token.expose_secret().to_owned();
        let enrollment = self
            .service
            .begin_totp_enrollment(BeginTotpEnrollmentRequest {
                realm_id: self.realm_id,
                access_token: SecretString::new(access.clone()),
                password: SecretString::new(PASSWORD),
                issuer: "Throttle Contract".to_owned(),
            })
            .await?;
        let secret = enrollment.base32_secret.expose_secret().to_owned();
        let code = test_totp(&secret, self.clock.now().timestamp())?;
        self.service
            .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
                realm_id: self.realm_id,
                access_token: SecretString::new(access),
                enrollment_id: enrollment.id,
                code: SecretString::new(code),
                trust_current_device: false,
            })
            .await?;
        self.clock.advance(Duration::seconds(30))?;
        Ok(secret)
    }

    async fn challenge(&self, network: &str) -> Result<MfaLoginChallenge, AuthError> {
        match self.login(PASSWORD, network, None).await? {
            LoginOutcome::SecondFactorRequired(challenge) => Ok(challenge),
            _ => Err(AuthError::storage_unavailable()),
        }
    }
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

/// Failures from one network lock that network out of the account, not the
/// owner signing in from somewhere else.
pub async fn exercise_pair_lock_spares_other_networks(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let config = AuthConfig {
        login_attempts: policy(2, false),
        ..AuthConfig::default()
    };
    let harness = Harness::new(store, config).await?;

    for _ in 0..2 {
        assert_eq!(
            code(harness.login("wrong guess", "attacker", None).await),
            Some(ErrorCode::InvalidCredentials)
        );
    }
    assert_eq!(
        code(harness.login("wrong guess", "attacker", None).await),
        Some(ErrorCode::RateLimited)
    );
    // Even the right password is refused from the locked pair.
    assert_eq!(
        code(harness.login(PASSWORD, "attacker", None).await),
        Some(ErrorCode::RateLimited)
    );
    assert!(matches!(
        harness.login(PASSWORD, "owner", None).await?,
        LoginOutcome::Authenticated(_)
    ));
    Ok(())
}

/// Spreading guesses over networks hits the progressive account key: over
/// the limit each try is still evaluated but starts a growing cooldown, so
/// the attack slows down without a fixed lockout of the owner.
pub async fn exercise_account_key_is_progressive(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let config = AuthConfig {
        account_attempts: policy(3, true),
        ..AuthConfig::default()
    };
    let harness = Harness::new(store, config).await?;

    for network in ["a", "b", "c"] {
        assert_eq!(
            code(harness.login("wrong guess", network, None).await),
            Some(ErrorCode::InvalidCredentials)
        );
    }
    // Fourth failure: over the limit by one, still evaluated, then 1 s cooldown.
    assert_eq!(
        code(harness.login("wrong guess", "d", None).await),
        Some(ErrorCode::InvalidCredentials)
    );
    assert_eq!(
        code(harness.login(PASSWORD, "owner", None).await),
        Some(ErrorCode::RateLimited)
    );
    harness.clock.advance(Duration::seconds(1))?;
    // Fifth: evaluated, and the next cooldown doubles to 2 s.
    assert_eq!(
        code(harness.login("wrong guess", "e", None).await),
        Some(ErrorCode::InvalidCredentials)
    );
    harness.clock.advance(Duration::seconds(1))?;
    assert_eq!(
        code(harness.login(PASSWORD, "owner", None).await),
        Some(ErrorCode::RateLimited)
    );
    harness.clock.advance(Duration::seconds(1))?;
    assert!(matches!(
        harness.login(PASSWORD, "owner", None).await?,
        LoginOutcome::Authenticated(_)
    ));
    Ok(())
}

/// A valid trusted-device token for the account skips the account-wide key,
/// so a distributed attack cannot keep the owner's own device out.
pub async fn exercise_trusted_device_skips_account_key(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let config = AuthConfig {
        account_attempts: policy(2, false),
        ..AuthConfig::default()
    };
    let harness = Harness::new(store, config).await?;
    let secret = harness.enroll_totp().await?;
    let challenge = harness.challenge("home").await?;
    let proof = test_totp(&secret, harness.clock.now().timestamp())?;
    let trusted = harness
        .service
        .complete_login(CompleteLoginRequest {
            realm_id: harness.realm_id,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::Totp(SecretString::new(proof)),
            trust_device: true,
        })
        .await?;
    let token = trusted
        .trusted_device_grant
        .ok_or_else(AuthError::storage_unavailable)?
        .token
        .expose_secret()
        .to_owned();

    for network in ["a", "b"] {
        assert_eq!(
            code(harness.login("wrong guess", network, None).await),
            Some(ErrorCode::InvalidCredentials)
        );
    }
    assert_eq!(
        code(harness.login("wrong guess", "c", None).await),
        Some(ErrorCode::RateLimited)
    );
    // A forged token does not unlock the account key.
    assert_eq!(
        code(
            harness
                .login(PASSWORD, "home", Some("forged-token-value"))
                .await
        ),
        Some(ErrorCode::RateLimited)
    );
    assert!(matches!(
        harness.login(PASSWORD, "home", Some(&token)).await?,
        LoginOutcome::Authenticated(_)
    ));
    Ok(())
}

/// Every password login opens a fresh challenge, so TOTP guesses are also
/// bounded per account across challenges.
pub async fn exercise_second_factor_budget_spans_challenges(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let config = AuthConfig {
        second_factor_attempts: policy(3, false),
        ..AuthConfig::default()
    };
    let harness = Harness::new(store, config).await?;
    let secret = harness.enroll_totp().await?;

    let wrong = |token: &str| CompleteLoginRequest {
        realm_id: harness.realm_id,
        challenge_token: SecretString::new(token),
        proof: SecondFactorProof::Totp(SecretString::new("000000")),
        trust_device: false,
    };
    let first = harness.challenge("home").await?;
    for _ in 0..2 {
        assert_eq!(
            code(
                harness
                    .service
                    .complete_login(wrong(first.token.expose_secret()))
                    .await
            ),
            Some(ErrorCode::SecondFactorInvalid)
        );
    }
    let second = harness.challenge("home").await?;
    assert_eq!(
        code(
            harness
                .service
                .complete_login(wrong(second.token.expose_secret()))
                .await
        ),
        Some(ErrorCode::SecondFactorInvalid)
    );
    // Budget spent across two challenges: even the right code waits.
    let right = test_totp(&secret, harness.clock.now().timestamp())?;
    assert_eq!(
        code(
            harness
                .service
                .complete_login(CompleteLoginRequest {
                    realm_id: harness.realm_id,
                    challenge_token: SecretString::new(second.token.expose_secret()),
                    proof: SecondFactorProof::Totp(SecretString::new(right)),
                    trust_device: false,
                })
                .await
        ),
        Some(ErrorCode::RateLimited)
    );
    Ok(())
}

/// Reset, verification and sign-up emails are bounded per address, with the
/// same answer whether or not the account exists.
pub async fn exercise_delivery_is_throttled_per_address(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let config = AuthConfig {
        delivery_attempts: policy(2, false),
        ..AuthConfig::default()
    };
    let harness = Harness::new(store, config).await?;
    let service = &harness.service;
    let realm_id = harness.realm_id;

    // Sign-up already spent one verification send for EMAIL.
    for (email, spent) in [(EMAIL, 1), ("nobody@example.com", 0)] {
        for _ in 0..2 {
            service
                .request_password_reset(realm_id, email.to_owned())
                .await?;
        }
        assert_eq!(
            code(
                service
                    .request_password_reset(realm_id, email.to_owned())
                    .await
            ),
            Some(ErrorCode::RateLimited)
        );
        for _ in spent..2 {
            service
                .request_email_verification(realm_id, email.to_owned())
                .await?;
        }
        assert_eq!(
            code(
                service
                    .request_email_verification(realm_id, email.to_owned())
                    .await
            ),
            Some(ErrorCode::RateLimited)
        );
    }
    // Sign-up shares the verification budget: the same answer for a taken
    // address and a free one, before any password hashing.
    for email in [EMAIL, "nobody@example.com"] {
        assert_eq!(
            code(
                service
                    .register(RegisterRequest {
                        realm_id,
                        email: email.to_owned(),
                        password: SecretString::new(PASSWORD),
                        device: Default::default(),
                    })
                    .await
            ),
            Some(ErrorCode::RateLimited)
        );
    }
    harness.clock.advance(Duration::hours(2))?;
    assert!(
        service
            .request_password_reset(realm_id, EMAIL.to_owned())
            .await?
            .is_some()
    );
    Ok(())
}

/// New accounts per network are capped, for password sign-up. A refused
/// sign-up spends nothing on the address, and other networks still sign up.
pub async fn exercise_signup_is_throttled_per_network(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let config = AuthConfig {
        signup_network_attempts: policy(2, false),
        ..AuthConfig::default()
    };
    let harness = Harness::new(store, config).await?;
    let service = &harness.service;
    let realm_id = harness.realm_id;
    let from = |network: &str| DeviceContext {
        name: None,
        network_hash: Some(network.to_owned()),
        user_agent: None,
    };
    let sign_up = |email: &str, network: &str| RegisterRequest {
        realm_id,
        email: email.to_owned(),
        password: SecretString::new(PASSWORD),
        device: from(network),
    };

    for email in ["one@example.com", "two@example.com"] {
        service.register(sign_up(email, "network-a")).await?;
    }
    assert_eq!(
        code(
            service
                .register(sign_up("three@example.com", "network-a"))
                .await
        ),
        Some(ErrorCode::RateLimited)
    );
    // The refused attempt recorded nothing for the address: it signs up
    // from another network with its full delivery budget.
    service
        .register(sign_up("three@example.com", "network-b"))
        .await?;
    harness.clock.advance(Duration::hours(2))?;
    service
        .register(sign_up("four@example.com", "network-a"))
        .await?;
    Ok(())
}

/// Drives `store` and the in-memory reference through the same pseudo-random
/// sequence of attempts, releases and clears, and requires the same decision
/// at every step. Adapters that evaluate the rules natively (one SQL
/// statement, one Lua script) must match the reference to the microsecond.
pub async fn exercise_attempts_match_reference(
    store: Arc<dyn RateLimitStore>,
) -> Result<(), AuthError> {
    attempts_match_reference(store, 1).await
}

/// [`exercise_attempts_match_reference`] for a store that keeps whole
/// milliseconds, such as Redis: every instant falls on a millisecond.
pub async fn exercise_attempts_match_reference_in_millis(
    store: Arc<dyn RateLimitStore>,
) -> Result<(), AuthError> {
    attempts_match_reference(store, 1_000).await
}

async fn attempts_match_reference(
    store: Arc<dyn RateLimitStore>,
    tick_micros: i64,
) -> Result<(), AuthError> {
    let reference = MemoryAuthStore::new();
    let realm = RealmId::new();
    // Three keys whose windows, limits and cooldowns interact differently:
    // a fixed lockout, a progressive key below its cap and one that hits it.
    let keys = [
        AttemptKey {
            subject: "differential:fixed",
            policy: LoginAttemptPolicy {
                max_failures: 2,
                window: Duration::seconds(20),
                lockout: Duration::seconds(30),
                progressive: false,
            },
        },
        AttemptKey {
            subject: "differential:progressive",
            policy: LoginAttemptPolicy {
                max_failures: 3,
                window: Duration::seconds(60),
                lockout: Duration::seconds(90),
                progressive: true,
            },
        },
        AttemptKey {
            subject: "differential:capped",
            policy: LoginAttemptPolicy {
                max_failures: 1,
                window: Duration::seconds(10),
                lockout: Duration::seconds(8),
                progressive: true,
            },
        },
    ];
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move |bound: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % bound
    };
    // Start on a whole tick: stores keep microseconds, Redis milliseconds.
    let start = Utc::now().timestamp_micros();
    let mut now = Utc
        .timestamp_micros(start - start.rem_euclid(tick_micros))
        .single()
        .ok_or_else(AuthError::invalid_input)?;
    let mut last_attempt = None;
    let mut refusals = 0;
    for step in 0..400 {
        let ticks = 4_000_000 / u64::try_from(tick_micros).unwrap_or(1);
        now += Duration::microseconds(i64::try_from(next(ticks)).unwrap_or(0) * tick_micros);
        let chosen: Vec<AttemptKey<'_>> = keys
            .iter()
            .enumerate()
            .filter(|(index, _)| next(2) == 0 || (*index == 0 && step % 3 == 0))
            .map(|(_, key)| *key)
            .collect();
        if chosen.is_empty() {
            continue;
        }
        match next(10) {
            0 => {
                if let Some(at) = last_attempt {
                    let clear: Vec<&str> = chosen
                        .iter()
                        .filter(|_| next(3) == 0)
                        .map(|key| key.subject)
                        .collect();
                    store.settle_attempts(realm, &chosen, &clear, at).await?;
                    reference
                        .settle_attempts(realm, &chosen, &clear, at)
                        .await?;
                }
            }
            1 => {
                if let Some(at) = last_attempt {
                    store.release_attempts(realm, &chosen, at).await?;
                    reference.release_attempts(realm, &chosen, at).await?;
                }
            }
            _ => {
                let actual = store.record_attempts(realm, &chosen, now).await?;
                let expected = reference.record_attempts(realm, &chosen, now).await?;
                assert_eq!(
                    format!("{actual:?}"),
                    format!("{expected:?}"),
                    "step {step}: {:?} at {now}",
                    chosen.iter().map(|key| key.subject).collect::<Vec<_>>()
                );
                if matches!(expected, AttemptDecision::BlockedUntil(_)) {
                    refusals += 1;
                }
                last_attempt = Some(now);
            }
        }
    }
    assert!(
        refusals >= 20,
        "the sequence must reach cooldowns, saw {refusals}"
    );
    Ok(())
}

macro_rules! throttle_tests {
    ($($exercise:ident => $memory:ident, $sqlite:ident;)*) => {$(
        #[tokio::test]
        async fn $memory() -> Result<(), AuthError> {
            $exercise(Arc::new(MemoryAuthStore::new())).await
        }

        #[tokio::test]
        async fn $sqlite() -> Result<(), AuthError> {
            $exercise(Arc::new(SqliteAuthStore::in_memory()?)).await
        }
    )*};
}

throttle_tests! {
    exercise_pair_lock_spares_other_networks =>
        memory_pair_lock_spares_other_networks, sqlite_pair_lock_spares_other_networks;
    exercise_account_key_is_progressive =>
        memory_account_key_is_progressive, sqlite_account_key_is_progressive;
    exercise_trusted_device_skips_account_key =>
        memory_trusted_device_skips_account_key, sqlite_trusted_device_skips_account_key;
    exercise_second_factor_budget_spans_challenges =>
        memory_second_factor_budget_spans_challenges,
        sqlite_second_factor_budget_spans_challenges;
    exercise_delivery_is_throttled_per_address =>
        memory_delivery_is_throttled_per_address, sqlite_delivery_is_throttled_per_address;
    exercise_signup_is_throttled_per_network =>
        memory_signup_is_throttled_per_network, sqlite_signup_is_throttled_per_network;
    exercise_attempts_match_reference =>
        memory_attempts_match_reference, sqlite_attempts_match_reference;
}
