//! Cross-adapter session lifetime contract: idle timeout, the refresh retry
//! window and parallel refreshes of one token.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AttemptKey, AuthConfig, AuthService, AuthStore, Authentication, Clock as _, LoginAttemptPolicy,
    LoginOutcome, LoginRequest, PurgeExpired, RefreshRequest, RegisterRequest,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

const PASSWORD: &str = "correct horse battery staple";

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn service(
    store: Arc<dyn AuthStore>,
    clock: Arc<ManualClock>,
    config: AuthConfig,
) -> Result<Arc<AuthService>, AuthError> {
    let vault = XChaCha20Vault::new(
        "session-v1",
        vec![VaultKey::new(
            "session-v1",
            SecretBytes::new(vec![9_u8; 32]),
        )?],
    )?;
    Ok(Arc::new(
        AuthService::builder()
            .store(store)
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(Arc::new(vault))
            .clock(clock)
            .config(config)
            .build()?,
    ))
}

async fn sign_in(service: &AuthService, realm_id: RealmId) -> Result<Authentication, AuthError> {
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: "session@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    login(service, realm_id).await
}

async fn login(service: &AuthService, realm_id: RealmId) -> Result<Authentication, AuthError> {
    match service
        .login(LoginRequest {
            realm_id,
            email: "session@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?
    {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(AuthError::invalid_credentials()),
    }
}

async fn refresh(
    service: &AuthService,
    realm_id: RealmId,
    token: &SecretString,
) -> Result<Authentication, ErrorCode> {
    service
        .refresh(RefreshRequest {
            realm_id,
            refresh_token: SecretString::new(token.expose_secret()),
        })
        .await
        .map_err(|error| error.code())
}

fn unexpected(code: ErrorCode) -> AuthError {
    AuthError::new(code, "refresh failed unexpectedly", false)
}

fn refresh_token(authentication: &Authentication) -> SecretString {
    SecretString::new(authentication.tokens.refresh_token.expose_secret())
}

fn access_token(authentication: &Authentication) -> SecretString {
    SecretString::new(authentication.tokens.access_token.expose_secret())
}

/// Idle sessions end; use within the touch interval writes nothing.
pub async fn exercise_session_idle_timeout(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let t0 = start()?;
    let clock = Arc::new(ManualClock::new(t0));
    let service = service(
        store,
        clock.clone(),
        AuthConfig {
            session_preset: sdk_auth_core::SessionPreset::Custom,
            access_token_ttl: Duration::hours(2),
            session_idle_timeout: Some(Duration::minutes(30)),
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();
    let first = sign_in(&service, realm_id).await?;
    let access = access_token(&first);

    clock.advance(Duration::minutes(20))?;
    let seen = service.validate_access(realm_id, &access).await?;
    assert_eq!(seen.session.last_seen_at, t0 + Duration::minutes(20));
    assert_eq!(seen.user.id, first.user.id);

    clock.advance(Duration::seconds(30))?;
    let within_interval = service.validate_access(realm_id, &access).await?;
    assert_eq!(
        within_interval.session.last_seen_at,
        t0 + Duration::minutes(20),
        "use inside the touch interval must not write last_seen_at"
    );

    clock.advance(Duration::minutes(25))?;
    let kept_alive = service.validate_access(realm_id, &access).await?;
    assert_eq!(
        kept_alive.session.last_seen_at,
        t0 + Duration::minutes(45) + Duration::seconds(30)
    );

    clock.advance(Duration::minutes(31))?;
    assert_eq!(
        service
            .validate_access(realm_id, &access)
            .await
            .map(|_| ())
            .map_err(|error| error.code()),
        Err(ErrorCode::TokenInvalid),
        "an idle session must not authenticate"
    );
    assert_eq!(
        refresh(&service, realm_id, &refresh_token(&first))
            .await
            .map(|_| ()),
        Err(ErrorCode::TokenExpired),
        "an idle session must not refresh"
    );

    let second = login(&service, realm_id).await?;
    service
        .validate_access(realm_id, &access_token(&second))
        .await?;
    Ok(())
}

/// A retry inside the grace window rotates again and retires the lost
/// replacement; outside it, or after the replacement was used, it is reuse.
pub async fn exercise_refresh_reuse_grace(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(
        store,
        clock.clone(),
        AuthConfig {
            refresh_reuse_grace: Some(Duration::seconds(30)),
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();

    // Lost response: the client never saw `lost`, and retries the old token.
    let first = sign_in(&service, realm_id).await?;
    let original = refresh_token(&first);
    let lost = refresh(&service, realm_id, &original)
        .await
        .map_err(unexpected)?;
    clock.advance(Duration::seconds(10))?;
    let retried = refresh(&service, realm_id, &original)
        .await
        .map_err(unexpected)?;
    let next = refresh(&service, realm_id, &refresh_token(&retried))
        .await
        .map_err(unexpected)?;
    assert_eq!(
        refresh(&service, realm_id, &refresh_token(&lost))
            .await
            .map(|_| ()),
        Err(ErrorCode::TokenReused),
        "the retired replacement must count as reuse"
    );
    assert_eq!(
        refresh(&service, realm_id, &refresh_token(&next))
            .await
            .map(|_| ()),
        Err(ErrorCode::SessionRevoked),
        "reuse of the retired replacement revokes the session"
    );

    // The replacement was used: a late retry of the original is reuse.
    let second = login(&service, realm_id).await?;
    let original = refresh_token(&second);
    let used = refresh(&service, realm_id, &original)
        .await
        .map_err(unexpected)?;
    refresh(&service, realm_id, &refresh_token(&used))
        .await
        .map_err(unexpected)?;
    assert_eq!(
        refresh(&service, realm_id, &original).await.map(|_| ()),
        Err(ErrorCode::TokenReused)
    );

    // Outside the window: reuse.
    let third = login(&service, realm_id).await?;
    let original = refresh_token(&third);
    refresh(&service, realm_id, &original)
        .await
        .map_err(unexpected)?;
    clock.advance(Duration::seconds(31))?;
    assert_eq!(
        refresh(&service, realm_id, &original).await.map(|_| ()),
        Err(ErrorCode::TokenReused)
    );
    Ok(())
}

async fn rotate(
    service: &AuthService,
    realm_id: RealmId,
    token: &mut SecretString,
) -> Result<Authentication, AuthError> {
    let rotated = refresh(service, realm_id, token)
        .await
        .map_err(unexpected)?;
    *token = refresh_token(&rotated);
    Ok(rotated)
}

/// Nodes share the store and their clocks disagree. A `last_seen_at`
/// stamped by a node at most `MAX_CLOCK_SKEW` ahead survives a refresh
/// elsewhere; one further ahead gives way to the refreshing node's time, so a
/// wrong clock cannot stretch the idle timeout.
pub async fn exercise_refresh_last_seen_under_skew(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let t0 = start()?;
    let idle = Duration::hours(2);
    let config = || AuthConfig {
        session_idle_timeout: Some(idle),
        ..AuthConfig::default()
    };
    let clock = Arc::new(ManualClock::new(t0));
    let local = service(store.clone(), clock.clone(), config())?;
    let hour_ahead = service(
        store.clone(),
        Arc::new(ManualClock::new(t0 + Duration::hours(1))),
        config(),
    )?;
    let second_ahead = service(
        store,
        Arc::new(ManualClock::new(t0 + Duration::seconds(1))),
        config(),
    )?;
    let realm_id = RealmId::new();
    let mut token = refresh_token(&sign_in(&local, realm_id).await?);

    let stamped = rotate(&hour_ahead, realm_id, &mut token).await?;
    assert_eq!(stamped.session.last_seen_at, t0 + Duration::hours(1));
    let here = rotate(&local, realm_id, &mut token).await?;
    assert_eq!(
        here.session.last_seen_at, t0,
        "an hour ahead is not trusted"
    );
    assert_eq!(
        local
            .validate_access(realm_id, &access_token(&here))
            .await?
            .session
            .last_seen_at,
        t0
    );

    rotate(&second_ahead, realm_id, &mut token).await?;
    assert_eq!(
        rotate(&local, realm_id, &mut token)
            .await?
            .session
            .last_seen_at,
        t0 + Duration::seconds(1),
        "a second ahead is kept, so last_seen_at never goes back"
    );
    clock.advance(Duration::seconds(10))?;
    assert_eq!(
        rotate(&local, realm_id, &mut token)
            .await?
            .session
            .last_seen_at,
        t0 + Duration::seconds(10)
    );

    // Idle time counts from this node's refresh, not from the stamp an hour
    // ahead that came before it.
    rotate(&hour_ahead, realm_id, &mut token).await?;
    rotate(&local, realm_id, &mut token).await?;
    clock.advance(idle + Duration::seconds(1))?;
    assert_eq!(
        refresh(&local, realm_id, &token).await.map(|_| ()),
        Err(ErrorCode::TokenExpired)
    );
    Ok(())
}

/// Access validation applies the refresh rule too. A `last_seen_at` stamped
/// by a node at most `MAX_CLOCK_SKEW` ahead is kept; one further ahead is
/// rewritten to the validating node's time at once, touch interval or not, so
/// a fast node cannot stretch the idle timeout on the correct ones.
pub async fn exercise_access_touch_under_skew(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let t0 = start()?;
    let idle = Duration::hours(2);
    let config = || AuthConfig {
        session_idle_timeout: Some(idle),
        ..AuthConfig::default()
    };
    let clock = Arc::new(ManualClock::new(t0));
    let local = service(store.clone(), clock.clone(), config())?;
    let hour_ahead = service(
        store.clone(),
        Arc::new(ManualClock::new(t0 + Duration::hours(1))),
        config(),
    )?;
    let second_ahead = service(
        store,
        Arc::new(ManualClock::new(t0 + Duration::seconds(1))),
        config(),
    )?;
    let realm_id = RealmId::new();
    let mut token = refresh_token(&sign_in(&local, realm_id).await?);
    let validating = &local;
    let last_seen = |authentication: &Authentication| {
        let access = access_token(authentication);
        async move {
            validating
                .validate_access(realm_id, &access)
                .await
                .map(|validated| validated.session.last_seen_at)
        }
    };

    let near = rotate(&second_ahead, realm_id, &mut token).await?;
    assert_eq!(
        last_seen(&near).await?,
        t0 + Duration::seconds(1),
        "a second ahead is kept, so last_seen_at never goes back"
    );

    let far = rotate(&hour_ahead, realm_id, &mut token).await?;
    assert_eq!(far.session.last_seen_at, t0 + Duration::hours(1));
    clock.advance(Duration::minutes(1))?;
    assert_eq!(
        last_seen(&far).await?,
        t0 + Duration::minutes(1),
        "an hour ahead is not trusted"
    );
    // Stored, not only returned: within the touch interval it reads back.
    assert_eq!(last_seen(&far).await?, t0 + Duration::minutes(1));

    clock.advance(idle + Duration::seconds(1))?;
    assert_eq!(
        refresh(&local, realm_id, &token).await.map(|_| ()),
        Err(ErrorCode::TokenExpired)
    );
    Ok(())
}

/// A refresh token consumed by a node whose clock runs far ahead gets no
/// retry window elsewhere: presenting it again revokes the family. Up to
/// `MAX_CLOCK_SKEW` ahead, the window still applies.
pub async fn exercise_refresh_reuse_grace_under_skew(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let t0 = start()?;
    let config = || AuthConfig {
        refresh_reuse_grace: Some(Duration::seconds(30)),
        ..AuthConfig::default()
    };
    let local = service(store.clone(), Arc::new(ManualClock::new(t0)), config())?;
    let hour_ahead = service(
        store.clone(),
        Arc::new(ManualClock::new(t0 + Duration::hours(1))),
        config(),
    )?;
    let second_ahead = service(
        store,
        Arc::new(ManualClock::new(t0 + Duration::seconds(1))),
        config(),
    )?;
    let realm_id = RealmId::new();

    let original = refresh_token(&sign_in(&local, realm_id).await?);
    refresh(&second_ahead, realm_id, &original)
        .await
        .map_err(unexpected)?;
    let retried = refresh(&local, realm_id, &original)
        .await
        .map_err(unexpected)?;
    refresh(&local, realm_id, &refresh_token(&retried))
        .await
        .map_err(unexpected)?;

    let original = refresh_token(&login(&local, realm_id).await?);
    let ahead = refresh(&hour_ahead, realm_id, &original)
        .await
        .map_err(unexpected)?;
    assert_eq!(
        refresh(&local, realm_id, &original).await.map(|_| ()),
        Err(ErrorCode::TokenReused),
        "a consumed_at an hour ahead is outside the retry window"
    );
    assert_eq!(
        refresh(&hour_ahead, realm_id, &refresh_token(&ahead))
            .await
            .map(|_| ()),
        Err(ErrorCode::SessionRevoked)
    );
    Ok(())
}

/// Without a grace window, a second use is reuse even right away.
pub async fn exercise_refresh_reuse_without_grace(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(store, clock, AuthConfig::default())?;
    let realm_id = RealmId::new();
    let first = sign_in(&service, realm_id).await?;
    let original = refresh_token(&first);
    let rotated = refresh(&service, realm_id, &original)
        .await
        .map_err(unexpected)?;
    assert_eq!(
        refresh(&service, realm_id, &original).await.map(|_| ()),
        Err(ErrorCode::TokenReused)
    );
    assert_eq!(
        refresh(&service, realm_id, &refresh_token(&rotated))
            .await
            .map(|_| ()),
        Err(ErrorCode::SessionRevoked)
    );
    Ok(())
}

/// Parallel refreshes of one token: exactly one wins, the rest are reuse,
/// and none fails with a storage error or a deadlock.
pub async fn exercise_parallel_refresh_single_winner(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    const RACERS: usize = 8;
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(store, clock, AuthConfig::default())?;
    let realm_id = RealmId::new();
    let mut signed = sign_in(&service, realm_id).await?;
    for round in 0..4 {
        if round > 0 {
            signed = login(&service, realm_id).await?;
        }
        let token = signed.tokens.refresh_token.expose_secret().to_owned();
        let barrier = Arc::new(tokio::sync::Barrier::new(RACERS));
        let mut racers = tokio::task::JoinSet::new();
        for _ in 0..RACERS {
            let service = service.clone();
            let barrier = barrier.clone();
            let token = SecretString::new(token.clone());
            racers.spawn(async move {
                barrier.wait().await;
                refresh(&service, realm_id, &token).await.map(|_| ())
            });
        }
        let outcomes = tokio::time::timeout(std::time::Duration::from_secs(20), racers.join_all())
            .await
            .map_err(|_| AuthError::storage_unavailable())?;
        let winners = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
        assert_eq!(winners, 1, "exactly one refresh must win: {outcomes:?}");
        assert!(
            outcomes
                .iter()
                .all(|outcome| matches!(outcome, Ok(()) | Err(ErrorCode::TokenReused))),
            "losers must see reuse, not a storage error: {outcomes:?}"
        );
    }
    Ok(())
}

/// Logout with an expired access token still ends its session. Only a
/// genuine token of this realm does; a second logout changes nothing.
pub async fn exercise_logout_with_expired_access(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(
        store,
        clock.clone(),
        AuthConfig {
            access_token_ttl: Duration::minutes(15),
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();
    let first = sign_in(&service, realm_id).await?;
    let expired = access_token(&first);
    clock.advance(Duration::minutes(16))?;
    let logout = async |realm_id: RealmId, token: &SecretString| {
        service
            .logout(realm_id, token)
            .await
            .map_err(|error| error.code())
    };
    assert_eq!(
        service
            .validate_access(realm_id, &expired)
            .await
            .map(|_| ())
            .map_err(|error| error.code()),
        Err(ErrorCode::TokenInvalid),
        "the access token has expired"
    );

    // Another realm, a forged token and an empty one end nothing.
    assert_eq!(
        logout(RealmId::new(), &expired).await,
        Err(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        logout(realm_id, &SecretString::new("forged-access-token-value")).await,
        Err(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        logout(realm_id, &SecretString::new("")).await,
        Err(ErrorCode::TokenInvalid)
    );
    let second = refresh(&service, realm_id, &refresh_token(&first))
        .await
        .map_err(unexpected)?;

    // The genuine token of this realm ends the session after expiry, even
    // an access token older than the latest rotation.
    clock.advance(Duration::minutes(16))?;
    assert_eq!(logout(realm_id, &expired).await, Ok(()));
    assert_eq!(
        refresh(&service, realm_id, &refresh_token(&second))
            .await
            .map(|_| ()),
        Err(ErrorCode::SessionRevoked),
        "the refresh token dies with the session"
    );

    // Idempotent: a second logout is refused and changes nothing.
    assert_eq!(
        logout(realm_id, &access_token(&second)).await,
        Err(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        refresh(&service, realm_id, &refresh_token(&second))
            .await
            .map(|_| ()),
        Err(ErrorCode::SessionRevoked)
    );

    // Other sessions of the account are untouched.
    let other = login(&service, realm_id).await?;
    service
        .validate_access(realm_id, &access_token(&other))
        .await?;
    Ok(())
}

/// Purge removes what nobody can use and keeps live sessions working.
pub async fn exercise_purge_expired(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let t0 = start()?;
    let clock = Arc::new(ManualClock::new(t0));
    // Idle longer than the three days the clock jumps: this test is about
    // purging, not about the idle timeout.
    let config = AuthConfig {
        session_idle_timeout: Some(Duration::days(7)),
        ..AuthConfig::default()
    };
    let service = service(store.clone(), clock.clone(), config)?;
    let realm_id = RealmId::new();

    let revoked = sign_in(&service, realm_id).await?;
    service.logout(realm_id, &access_token(&revoked)).await?;
    let live = login(&service, realm_id).await?;
    let wrong = service
        .login(LoginRequest {
            realm_id,
            email: "session@example.com".to_owned(),
            password: SecretString::new("not the password at all"),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await;
    assert!(wrong.is_err());
    service
        .register(RegisterRequest {
            realm_id,
            email: "pending@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;

    assert_eq!(
        service
            .purge_expired(Duration::minutes(10), 100)
            .await
            .map(|_| ())
            .map_err(|error| error.code()),
        Err(ErrorCode::InvalidInput),
        "a retention shorter than the attempt windows must be refused"
    );

    clock.advance(Duration::days(3))?;
    let report = service.purge_expired(Duration::days(1), 100).await?;
    assert_eq!(report.sessions, 1, "the revoked session goes: {report:?}");
    assert_eq!(
        report.tokens, 1,
        "the live session's first access token expired: {report:?}"
    );
    assert_eq!(
        report.challenges, 2,
        "both verification challenges expired: {report:?}"
    );
    assert!(report.attempts >= 1, "idle attempt counters go: {report:?}");

    // The live session still refreshes.
    let refreshed = refresh(&service, realm_id, &refresh_token(&live))
        .await
        .map_err(unexpected)?;
    service
        .validate_access(realm_id, &access_token(&refreshed))
        .await?;

    // Batches end: repeated calls drain to an empty report.
    let mut rounds = 0;
    while service.purge_expired(Duration::days(1), 1).await?.total() > 0 {
        rounds += 1;
        assert!(rounds < 50, "purge must terminate");
    }

    // The counters have a cutoff of their own, older than the other rows'.
    let now = clock.now();
    let key = AttemptKey {
        subject: "pw:streak:purge@example.com",
        policy: LoginAttemptPolicy {
            max_failures: 100,
            window: Duration::days(30),
            lockout: Duration::days(400),
            progressive: false,
        },
    };
    store.record_attempts(realm_id, &[key], now).await?;
    for (attempts_before, gone) in [
        (now - Duration::days(30), 0),
        (now + Duration::seconds(1), 1),
    ] {
        let report = store
            .purge_expired(PurgeExpired {
                before: now + Duration::seconds(1),
                attempts_before,
                limit: 100,
            })
            .await?;
        assert_eq!(report.attempts, gone, "{report:?}");
    }
    Ok(())
}

macro_rules! session_tests {
    ($($name:ident => $exercise:ident),* $(,)?) => {
        $(
            mod $name {
                use super::*;

                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn memory() -> Result<(), AuthError> {
                    $exercise(Arc::new(MemoryAuthStore::new())).await
                }

                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn sqlite() -> Result<(), AuthError> {
                    $exercise(Arc::new(SqliteAuthStore::in_memory()?)).await
                }

                /// File database with read-only connections beside the writer.
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn sqlite_read_pool() -> Result<(), AuthError> {
                    let directory =
                        tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
                    let path = directory.path().join("session.sqlite3");
                    sdk_auth_sqlite::SqliteMigrator::migrate(&path)?;
                    let store = SqliteAuthStore::open_with(
                        &path,
                        sdk_auth_sqlite::SqliteOptions {
                            readers: 4,
                            durability: sdk_auth_sqlite::SqliteDurability::Normal,
                        },
                    )?;
                    $exercise(Arc::new(store)).await
                }
            }
        )*
    };
}

session_tests! {
    idle_timeout => exercise_session_idle_timeout,
    reuse_grace => exercise_refresh_reuse_grace,
    reuse_without_grace => exercise_refresh_reuse_without_grace,
    last_seen_under_skew => exercise_refresh_last_seen_under_skew,
    access_touch_under_skew => exercise_access_touch_under_skew,
    reuse_grace_under_skew => exercise_refresh_reuse_grace_under_skew,
    parallel_refresh => exercise_parallel_refresh_single_winner,
    purge_expired => exercise_purge_expired,
    logout_with_expired_access => exercise_logout_with_expired_access,
}
