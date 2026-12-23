//! Cross-adapter contract of the root key check values: a database recognizes
//! the keys it was used with.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{RootKeyStore, check_root_keys, verify_root_key_backup};
use sdk_auth_crypto::{Generation, KeyState, RootKeyring};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;

const OURS: [u8; 32] = [0x42; 32];
const OTHER: [u8; 32] = [0x43; 32];
const NEXT: [u8; 32] = [0x44; 32];

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn generation(value: u16) -> Result<Generation, AuthError> {
    Generation::new(value).ok_or_else(AuthError::invalid_input)
}

fn root(material: &[u8], number: u16, state: KeyState) -> Result<RootKeyring, AuthError> {
    RootKeyring::from_root(material, generation(number)?, state)
}

fn refused(result: Result<(), AuthError>, number: u16) {
    let named = format!("generation {number} ");
    assert!(
        result.as_ref().is_err_and(|error| {
            error.code() == ErrorCode::Misconfigured && error.message().contains(&named)
        }),
        "another key under a known number must be refused: {result:?}"
    );
}

pub async fn exercise_root_keys_are_recognized<S: RootKeyStore>(
    store: Arc<S>,
) -> Result<(), AuthError> {
    let now = start()?;
    let store = store.as_ref();
    // A standby key claims nothing, so a wrong one cannot take the number.
    check_root_keys(store, Some(&root(&OTHER, 1, KeyState::Standby)?), now).await?;
    assert_eq!(store.key_checks().await?, []);

    let ours = root(&OURS, 1, KeyState::Active)?;
    for _start in 0..2 {
        check_root_keys(store, Some(&ours), now).await?;
    }
    let recorded = store.key_checks().await?;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].generation, generation(1)?);
    assert_eq!(Some(recorded[0].kcv), ours.kcv(generation(1)?)?);
    assert_eq!(recorded[0].backup_verified_at, None);

    for state in [KeyState::Active, KeyState::Standby] {
        refused(
            check_root_keys(store, Some(&root(&OTHER, 1, state)?), now).await,
            1,
        );
    }
    assert_eq!(
        store.key_checks().await?,
        recorded,
        "a refusal writes nothing"
    );

    // Rotation: the next generation is recorded when it becomes the active.
    let both = |active| -> Result<RootKeyring, AuthError> {
        RootKeyring::from_roots(
            [(generation(1)?, &OURS[..]), (generation(2)?, &NEXT[..])],
            Some(generation(active)?),
            None,
        )
    };
    check_root_keys(store, Some(&both(1)?), now).await?;
    assert_eq!(store.key_checks().await?.len(), 1);
    check_root_keys(store, Some(&both(2)?), now).await?;
    assert_eq!(store.key_checks().await?.len(), 2);
    refused(
        check_root_keys(store, Some(&root(&OURS, 2, KeyState::Active)?), now).await,
        2,
    );
    Ok(())
}

pub async fn exercise_one_key_wins_a_generation<S: RootKeyStore>(
    store: Arc<S>,
) -> Result<(), AuthError> {
    let now = start()?;
    let (ours, other) = (
        root(&OURS, 1, KeyState::Active)?,
        root(&OTHER, 1, KeyState::Active)?,
    );
    let (first, second) = tokio::join!(
        check_root_keys(store.as_ref(), Some(&ours), now),
        check_root_keys(store.as_ref(), Some(&other), now),
    );
    assert_ne!(first.is_ok(), second.is_ok(), "{first:?} {second:?}");
    // A write that comes late changes nothing either.
    let recorded = store.key_checks().await?;
    store.record_key_check(generation(1)?, [0; 16], now).await?;
    assert_eq!(store.key_checks().await?, recorded);
    Ok(())
}

pub async fn exercise_backups_are_verified<S: RootKeyStore>(
    store: Arc<S>,
) -> Result<(), AuthError> {
    let now = start()?;
    let store = store.as_ref();
    let first = generation(1)?;
    let ours = root(&OURS, 1, KeyState::Active)?;
    assert!(
        verify_root_key_backup(store, &ours, first, now)
            .await
            .is_err(),
        "the generation never served here"
    );
    check_root_keys(store, Some(&ours), now).await?;
    for wrong in [
        root(&OTHER, 1, KeyState::Standby)?,
        root(&OURS, 2, KeyState::Standby)?,
    ] {
        let error = verify_root_key_backup(store, &wrong, first, now).await;
        assert_eq!(
            error.map_err(|error| error.code()),
            Err(ErrorCode::Misconfigured)
        );
        assert_eq!(store.key_checks().await?[0].backup_verified_at, None);
    }
    let later = now + Duration::hours(1);
    verify_root_key_backup(store, &root(&OURS, 1, KeyState::Standby)?, first, later).await?;
    check_root_keys(store, Some(&ours), later + Duration::hours(1)).await?;
    assert_eq!(store.key_checks().await?[0].backup_verified_at, Some(later));
    Ok(())
}

macro_rules! key_check_tests {
    ($($name:ident => $exercise:ident),* $(,)?) => {
        $(
            mod $name {
                use super::*;

                #[tokio::test]
                async fn memory() -> Result<(), AuthError> {
                    $exercise(Arc::new(MemoryAuthStore::new())).await
                }

                #[tokio::test]
                async fn sqlite() -> Result<(), AuthError> {
                    $exercise(Arc::new(SqliteAuthStore::in_memory()?)).await
                }
            }
        )*
    };
}

key_check_tests! {
    root_keys => exercise_root_keys_are_recognized,
    race => exercise_one_key_wins_a_generation,
    backup => exercise_backups_are_verified,
}
