//! Deterministic fixtures shared by SDK-Auth adapter contract tests.
#![cfg_attr(docsrs, feature(doc_cfg))]

// The contract files below refer to this crate by name, as they do when they
// are compiled as this crate's own integration tests.
extern crate self as sdk_auth_testing;

use std::sync::{Arc, Mutex};

/// Contract suites shared by every storage adapter.
///
/// Each file under `tests/` is also an integration-test crate of this package,
/// where it runs its exercises against memory and SQLite. Database adapters
/// enable the `contracts` feature and call the same `exercise*` functions with
/// their own store, so they no longer recompile and rerun the memory and SQLite
/// tests. Lints run in full on the integration-test build; here, helpers used
/// only by those local tests are unused by design.
///
/// The `path` on the module itself makes the child paths relative to
/// `tests/`. Without it they would be relative to a `src/contracts/`
/// directory that does not exist: Windows resolves `contracts/../..` by
/// text, but Linux and macOS need every directory on the way to exist.
#[cfg(all(feature = "contracts", not(test)))]
#[allow(
    dead_code,
    missing_docs,
    unused_imports,
    clippy::duplicate_mod,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]
#[path = "../tests"]
pub mod contracts {
    #[path = "account_contract.rs"]
    pub mod account;
    #[path = "auth_contract.rs"]
    pub mod auth;
    #[path = "federation_contract.rs"]
    pub mod federation;
    #[path = "flow_contract.rs"]
    pub mod flow;
    #[path = "flow_clock_skew_contract.rs"]
    pub mod flow_clock_skew;
    #[path = "flow_password_contract.rs"]
    pub mod flow_password;
    #[path = "iam_contract.rs"]
    pub mod iam;
    #[path = "key_check_contract.rs"]
    pub mod key_check;
    #[path = "model_contract.rs"]
    pub mod model;
    #[path = "passkey_contract.rs"]
    pub mod passkey;
    #[path = "password_rehash_race.rs"]
    pub mod password_rehash;
    #[path = "password_seal_contract.rs"]
    pub mod password_seal;
    #[path = "session_contract.rs"]
    pub mod session;
    #[path = "throttle_contract.rs"]
    pub mod throttle;
    #[path = "support/totp.rs"]
    pub mod totp;
}

/// Returns a service URL from the environment, or `None` to skip the test.
///
/// With `SDK_AUTH_REQUIRE_SERVICES=1` (set by CI and `scripts/test-services`),
/// a missing variable fails the test instead of letting it pass without
/// running.
///
/// # Panics
///
/// When services are required and `variable` is unset or empty.
#[must_use]
pub fn service_url(variable: &str) -> Option<String> {
    let value = std::env::var(variable).ok().filter(|url| !url.is_empty());
    let required = std::env::var("SDK_AUTH_REQUIRE_SERVICES").is_ok_and(|flag| flag == "1");
    assert!(
        value.is_some() || !required,
        "SDK_AUTH_REQUIRE_SERVICES=1 but {variable} is not set"
    );
    value
}

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AttemptDecision, AttemptKey, AuditStore, AuthConfig, AuthService, ChallengeKind,
    ClaimEventsRequest, Clock, CreateUser, EventStore, IdentityStore, LeasedEventStore,
    LoginAttemptPolicy, OneTimeChallenge, RateLimitStore,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, OsTokenGenerator, TokenDigest, VaultKey, XChaCha20Vault,
};
use sdk_auth_error::AuthError;
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::{
    AuditRecord, AuthEvent, AuthEventKind, EmailAddress, EventId, OutboxClaimId, RealmId,
    SecretBytes, User, UserId,
};

/// Thread-safe clock controlled by a test.
pub struct ManualClock {
    now: Mutex<DateTime<Utc>>,
}

impl ManualClock {
    /// Creates a clock at a known instant.
    #[must_use]
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            now: Mutex::new(now),
        }
    }

    /// Advances the clock without waiting.
    pub fn advance(&self, duration: Duration) -> Result<(), AuthError> {
        let mut guard = self
            .now
            .lock()
            .map_err(|_| AuthError::storage_unavailable())?;
        *guard += duration;
        Ok(())
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        match self.now.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }
}

/// Builds a production-policy service backed by a fresh in-memory adapter.
pub fn memory_service() -> Result<AuthService, AuthError> {
    AuthService::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "test-v1",
            vec![VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?],
        )?))
        .config(AuthConfig::default())
        .build()
}

/// Verifies exact sliding-window, independent account/network buckets and clear semantics.
pub async fn verify_rate_limit_contract(store: &dyn RateLimitStore) -> Result<(), AuthError> {
    let exact_realm = RealmId::new();
    for second in [0, 10, 20, 30, 40] {
        assert_eq!(
            store
                .record_login_attempt(exact_realm, "exact", None, instant(second)?, policy())
                .await?,
            AttemptDecision::Allowed
        );
    }
    assert_eq!(
        store
            .record_login_attempt(exact_realm, "exact", None, instant(61)?, policy())
            .await?,
        AttemptDecision::Allowed
    );
    assert!(matches!(
        store
            .record_login_attempt(exact_realm, "exact", None, instant(70)?, policy())
            .await?,
        AttemptDecision::BlockedUntil(_)
    ));

    let account_realm = RealmId::new();
    for attempt in 0..5 {
        assert_eq!(
            store
                .record_login_attempt(account_realm, "account", None, instant(attempt)?, policy())
                .await?,
            AttemptDecision::Allowed
        );
    }
    assert!(matches!(
        store
            .record_login_attempt(account_realm, "account", None, instant(5)?, policy())
            .await?,
        AttemptDecision::BlockedUntil(_)
    ));

    let network_realm = RealmId::new();
    for attempt in 0..5 {
        assert_eq!(
            store
                .record_login_attempt(
                    network_realm,
                    &format!("account-{attempt}"),
                    Some("network-a"),
                    instant(attempt)?,
                    policy(),
                )
                .await?,
            AttemptDecision::Allowed
        );
    }
    assert!(matches!(
        store
            .record_login_attempt(
                network_realm,
                "different-account",
                Some("network-a"),
                instant(5)?,
                policy(),
            )
            .await?,
        AttemptDecision::BlockedUntil(_)
    ));

    let missing_network_realm = RealmId::new();
    for attempt in 0..6 {
        assert_eq!(
            store
                .record_login_attempt(
                    missing_network_realm,
                    &format!("isolated-{attempt}"),
                    None,
                    instant(attempt)?,
                    policy(),
                )
                .await?,
            AttemptDecision::Allowed
        );
    }

    let clear_realm = RealmId::new();
    for attempt in 0..5 {
        assert_eq!(
            store
                .record_login_attempt(
                    clear_realm,
                    "clear-me",
                    Some("shared-network"),
                    instant(attempt)?,
                    policy(),
                )
                .await?,
            AttemptDecision::Allowed
        );
    }
    store.clear_login_attempts(clear_realm, "clear-me").await?;
    assert!(matches!(
        store
            .record_login_attempt(
                clear_realm,
                "other-account",
                Some("shared-network"),
                instant(5)?,
                policy(),
            )
            .await?,
        AttemptDecision::BlockedUntil(_)
    ));
    Ok(())
}

/// Verifies [`AuditStore::append_audit`]: a published record is stored with
/// its outbox event (same id, its metadata as the payload), an unpublished
/// one alone. Lists the store's pending events, so give it a store no other
/// test drains.
pub async fn verify_append_audit_contract<S>(store: &S) -> Result<(), AuthError>
where
    S: IdentityStore + AuditStore + EventStore + Send + Sync,
{
    let realm_id = RealmId::new();
    let user_id = UserId::new();
    let now = instant(500)?;
    store
        .create_user(CreateUser {
            user: User {
                realm_id,
                id: user_id,
                email: EmailAddress::parse(format!(
                    "audit-{}@example.com",
                    realm_id.as_uuid().simple()
                ))?,
                email_verified: true,
                created_at: now,
                updated_at: now,
            },
            password_hash: "$argon2id$test-only".to_owned(),
            challenge: OneTimeChallenge {
                digest: TokenDigest::from_slice(&[0xA7; 32])?,
                kind: ChallengeKind::EmailVerification,
                user_id,
                expires_at: now + Duration::minutes(5),
            },
            event: AuthEvent {
                id: EventId::new(),
                realm_id,
                user_id,
                kind: AuthEventKind::EmailVerificationRequested,
                payload: "{}".to_owned(),
                created_at: now,
            },
        })
        .await?;
    let compromised = |at| {
        AuditRecord::succeeded_system_action(
            realm_id,
            user_id,
            AuthEventKind::PasswordCompromised,
            at,
        )
    };
    let mut published = compromised(now + Duration::seconds(1)).published();
    r#"{"stage":"login"}"#.clone_into(&mut published.metadata_json);
    let quiet = compromised(now + Duration::seconds(2));
    let (published_id, quiet_id) = (published.id.as_uuid(), quiet.id.as_uuid());
    store.append_audit(published).await?;
    store.append_audit(quiet).await?;

    let records = store.list_audit_records(realm_id, None, 10).await?;
    for id in [published_id, quiet_id] {
        let record = records
            .iter()
            .find(|record| record.id.as_uuid() == id)
            .ok_or_else(AuthError::storage_unavailable)?;
        assert_eq!(record.kind, AuthEventKind::PasswordCompromised);
        assert_eq!(record.subject_user_id, Some(user_id));
    }
    let events = store.pending_events(100).await?;
    let event = events
        .iter()
        .find(|event| event.id.as_uuid() == published_id)
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(
        (event.kind, event.user_id, event.payload.as_str()),
        (
            AuthEventKind::PasswordCompromised,
            user_id,
            r#"{"stage":"login"}"#
        )
    );
    assert!(events.iter().all(|event| event.id.as_uuid() != quiet_id));
    Ok(())
}

/// Verifies exclusive leasing, claim-bound acknowledgement, expiry and release behavior.
pub async fn verify_outbox_contract<S>(store: &S) -> Result<(), AuthError>
where
    S: IdentityStore + LeasedEventStore + Send + Sync,
{
    drain_test_outbox(store, instant(1_000_000_000)?).await?;
    for index in 1..=3 {
        seed_event(store, index).await?;
    }
    let now = instant(100)?;
    let first_claim = OutboxClaimId::new();
    let first = store
        .claim_events(
            ClaimEventsRequest {
                consumer_id: "worker-a".to_owned(),
                limit: 2,
                lease_duration: Duration::seconds(60),
            },
            first_claim,
            now,
        )
        .await?;
    assert_eq!(first.len(), 2);

    let second_claim = OutboxClaimId::new();
    let second = store
        .claim_events(
            ClaimEventsRequest {
                consumer_id: "worker-b".to_owned(),
                limit: 3,
                lease_duration: Duration::seconds(60),
            },
            second_claim,
            now,
        )
        .await?;
    assert_eq!(second.len(), 1);
    assert!(
        first
            .iter()
            .all(|claimed| claimed.event.id != second[0].event.id)
    );
    assert!(
        !store
            .acknowledge_claim(first[0].event.id, OutboxClaimId::new(), now)
            .await?
    );
    assert!(!EventStore::acknowledge_event(store, first[0].event.id, now).await?);
    assert!(
        store
            .acknowledge_claim(first[0].event.id, first_claim, now)
            .await?
    );

    let reclaimed_id = OutboxClaimId::new();
    let reclaimed = store
        .claim_events(
            ClaimEventsRequest {
                consumer_id: "worker-c".to_owned(),
                limit: 3,
                lease_duration: Duration::seconds(60),
            },
            reclaimed_id,
            now + Duration::seconds(61),
        )
        .await?;
    assert_eq!(reclaimed.len(), 2);
    assert!(
        !store
            .acknowledge_claim(first[1].event.id, first_claim, now + Duration::seconds(61))
            .await?
    );
    assert_eq!(store.release_claim(reclaimed_id).await?, 2);
    let final_claim_id = OutboxClaimId::new();
    let final_claim = store
        .claim_events(
            ClaimEventsRequest {
                consumer_id: "worker-d".to_owned(),
                limit: 3,
                lease_duration: Duration::seconds(60),
            },
            final_claim_id,
            now + Duration::seconds(62),
        )
        .await?;
    assert_eq!(final_claim.len(), 2);
    for claimed in final_claim {
        assert!(
            store
                .acknowledge_claim(
                    claimed.event.id,
                    final_claim_id,
                    now + Duration::seconds(62),
                )
                .await?
        );
    }
    Ok(())
}

async fn drain_test_outbox<S>(store: &S, now: DateTime<Utc>) -> Result<(), AuthError>
where
    S: LeasedEventStore + Send + Sync,
{
    loop {
        let claim_id = OutboxClaimId::new();
        let events = store
            .claim_events(
                ClaimEventsRequest {
                    consumer_id: "contract-cleanup".to_owned(),
                    limit: 100,
                    lease_duration: Duration::seconds(60),
                },
                claim_id,
                now,
            )
            .await?;
        if events.is_empty() {
            return Ok(());
        }
        for claimed in events {
            if !store
                .acknowledge_claim(claimed.event.id, claim_id, now)
                .await?
            {
                return Err(AuthError::storage_unavailable());
            }
        }
    }
}

/// Verifies that parallel attempts never get past a limit.
///
/// Run it on a multi-threaded runtime: the point is real parallelism inside
/// the adapter (row locks in SQL, a single script in Redis). Two races:
///
/// 1. Every request hits one shared counter: exactly `max_failures` pass.
/// 2. Every request hits its own counter plus two shared ones, half of them in
///    the order `[a, b]` and half in `[b, a]`. Nothing deadlocks and the shared
///    limit still holds.
pub async fn verify_concurrent_rate_limit_contract(
    store: Arc<dyn RateLimitStore>,
) -> Result<(), AuthError> {
    const RACERS: usize = 32;
    let limit = usize::try_from(policy().max_failures).map_err(|_| AuthError::invalid_input())?;

    let allowed = race_attempts(&store, RACERS, |_| vec!["shared".to_owned()]).await?;
    assert_eq!(allowed, limit, "one shared counter");

    let allowed = race_attempts(&store, RACERS, |index| {
        let (first, second) = if index % 2 == 0 {
            ("network-a", "network-b")
        } else {
            ("network-b", "network-a")
        };
        vec![format!("pair-{index}"), first.to_owned(), second.to_owned()]
    })
    .await?;
    assert_eq!(allowed, limit, "overlapping counters in opposite orders");
    Ok(())
}

/// Starts `racers` attempts at once in a fresh realm and counts how many pass.
async fn race_attempts(
    store: &Arc<dyn RateLimitStore>,
    racers: usize,
    subjects: impl Fn(usize) -> Vec<String>,
) -> Result<usize, AuthError> {
    let realm_id = RealmId::new();
    let now = instant(0)?;
    let start = Arc::new(tokio::sync::Barrier::new(racers));
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..racers {
        let store = Arc::clone(store);
        let subjects = subjects(index);
        let start = Arc::clone(&start);
        tasks.spawn(async move {
            start.wait().await;
            let keys: Vec<AttemptKey<'_>> = subjects
                .iter()
                .map(|subject| AttemptKey {
                    subject,
                    policy: policy(),
                })
                .collect();
            store.record_attempts(realm_id, &keys, now).await
        });
    }
    let mut allowed = 0;
    while let Some(joined) = tasks.join_next().await {
        let decision = joined.map_err(|_| AuthError::storage_unavailable())??;
        if decision == AttemptDecision::Allowed {
            allowed += 1;
        }
    }
    Ok(allowed)
}

fn instant(seconds: i64) -> Result<DateTime<Utc>, AuthError> {
    Utc.timestamp_opt(1_800_000_000 + seconds, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn policy() -> LoginAttemptPolicy {
    LoginAttemptPolicy {
        max_failures: 5,
        window: Duration::seconds(60),
        lockout: Duration::seconds(30),
        progressive: false,
    }
}

async fn seed_event<S>(store: &S, index: u8) -> Result<EventId, AuthError>
where
    S: IdentityStore + Send + Sync,
{
    let realm_id = RealmId::new();
    let user_id = UserId::new();
    let now = instant(i64::from(index))?;
    let event_id = EventId::new();
    store
        .create_user(CreateUser {
            user: User {
                realm_id,
                id: user_id,
                email: EmailAddress::parse(format!(
                    "outbox-{index}-{}@example.com",
                    realm_id.as_uuid().simple()
                ))?,
                email_verified: false,
                created_at: now,
                updated_at: now,
            },
            password_hash: "$argon2id$test-only".to_owned(),
            challenge: OneTimeChallenge {
                digest: TokenDigest::from_slice(&[index; 32])?,
                kind: ChallengeKind::EmailVerification,
                user_id,
                expires_at: now + Duration::minutes(5),
            },
            event: AuthEvent {
                id: event_id,
                realm_id,
                user_id,
                kind: AuthEventKind::EmailVerificationRequested,
                payload: "{}".to_owned(),
                created_at: now,
            },
        })
        .await?;
    Ok(event_id)
}
