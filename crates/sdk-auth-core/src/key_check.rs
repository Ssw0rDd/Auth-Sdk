use chrono::{DateTime, Utc};
use sdk_auth_crypto::{Generation, RootKeyring};
use sdk_auth_error::{AuthError, ErrorCode};

use crate::ports::{KeyCheck, RootKeyStore};

/// Compares the root keys with the check values this database recorded, and
/// records the active generation the first time it serves.
///
/// Call it at start-up, before the service handles anything: with another key
/// under a known generation number, sealed values would no longer open and
/// new ones would be sealed under the wrong key. That fails with
/// `Misconfigured`, naming the generation. A standby generation is compared
/// and never recorded, so a wrong one cannot claim its number.
pub async fn check_root_keys(
    store: &(impl RootKeyStore + ?Sized),
    keyring: &RootKeyring,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    let recorded = store.key_checks().await?;
    compare(keyring, &recorded)?;
    let Some(active) = keyring.active() else {
        return Ok(());
    };
    if let Some(check) = recorded.iter().find(|check| check.generation == active) {
        if check.backup_verified_at.is_none() {
            warn_without_backup(active);
        }
        return Ok(());
    }
    let Some(kcv) = keyring.kcv(active)? else {
        return Ok(());
    };
    store.record_key_check(active, kcv, now).await?;
    // Another instance may have recorded its own key first.
    compare(keyring, &store.key_checks().await?)?;
    warn_without_backup(active);
    Ok(())
}

/// Records that `backup` holds the root key generation `active`, after
/// comparing it with the check value this database has for it.
///
/// Fails with `Misconfigured` when the backup misses the generation, holds
/// another key under its number, or the generation never served here.
pub async fn verify_root_key_backup(
    store: &(impl RootKeyStore + ?Sized),
    backup: &RootKeyring,
    active: Generation,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    let recorded = store.key_checks().await?;
    compare(backup, &recorded)?;
    let known = recorded.iter().any(|check| check.generation == active);
    if !known || backup.kcv(active)?.is_none() {
        return Err(AuthError::new(
            ErrorCode::Misconfigured,
            "the backup does not hold the root key generation in use",
            false,
        ));
    }
    store.mark_key_backup(active, now).await
}

fn compare(keyring: &RootKeyring, recorded: &[KeyCheck]) -> Result<(), AuthError> {
    for check in recorded {
        let kcv = keyring.kcv(check.generation)?;
        if kcv.is_some_and(|kcv| kcv != check.kcv) {
            return Err(AuthError::with_message(
                ErrorCode::Misconfigured,
                format!(
                    "root key generation {} is not the key this database has used under that number; a new key needs a new number",
                    check.generation
                ),
                false,
            ));
        }
    }
    Ok(())
}

fn warn_without_backup(generation: Generation) {
    tracing::warn!(
        "no verified backup of root key generation {generation}: losing it loses everything it seals"
    );
}
