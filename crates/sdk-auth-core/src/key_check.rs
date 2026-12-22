use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sdk_auth_crypto::{Generation, PasswordSealMode, PasswordSealer, RootKeyring};
use sdk_auth_error::{AuthError, ErrorCode};

use crate::ports::{KeyCheck, RootKeyStore};

/// Longest time ahead that unsealed passwords may still be accepted.
const LEGACY_PASSWORD_DAYS: i64 = 90;

/// How a host seals passwords. Without one it opens sealed passwords and
/// seals none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSeal {
    /// Seals every password it writes or signs in with, and still accepts one
    /// without a seal. From `until` on, at most 90 days ahead, the service
    /// does not start in this mode.
    AcceptLegacy {
        /// The end of the transition.
        until: DateTime<Utc>,
    },
    /// Seals every password it writes, and refuses one without a seal.
    Require,
}

impl PasswordSeal {
    /// Reads `SDK_AUTH_PASSWORD_SEAL` and `SDK_AUTH_PASSWORD_SEAL_UNTIL`.
    pub fn parse(mode: Option<&str>, until: Option<&str>) -> Result<Option<Self>, AuthError> {
        match (mode, until) {
            (None, None) => Ok(None),
            (Some("require"), None) => Ok(Some(Self::Require)),
            (Some("accept-legacy"), Some(until)) => DateTime::parse_from_rfc3339(until)
                .map(|until| {
                    Some(Self::AcceptLegacy {
                        until: until.with_timezone(&Utc),
                    })
                })
                .map_err(|_| {
                    misconfigured(
                        "the end of accept-legacy (SDK_AUTH_PASSWORD_SEAL_UNTIL) must be an RFC 3339 time with an offset (Z or +hh:mm)",
                    )
                }),
            (Some("accept-legacy"), None) => Err(misconfigured(
                "accept-legacy needs its end date (SDK_AUTH_PASSWORD_SEAL_UNTIL)",
            )),
            (Some("require") | None, Some(_)) => Err(misconfigured(
                "SDK_AUTH_PASSWORD_SEAL_UNTIL goes only with SDK_AUTH_PASSWORD_SEAL=accept-legacy",
            )),
            (Some(_), _) => Err(misconfigured(
                "password sealing (SDK_AUTH_PASSWORD_SEAL) must be accept-legacy or require",
            )),
        }
    }
}

/// What `reseal_passwords` did with the password hashes of a realm.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResealedPasswords {
    /// Hashes sealed now with the active root key.
    pub moved: u64,
    /// Hashes that no root key in use opens for their account. Those accounts
    /// need a password reset, or the missing key.
    pub unopened: u64,
    /// Hashes without a seal, left alone because the service requires one:
    /// `accept-legacy` seals them, or those accounts reset their password.
    pub unsealed: u64,
}

/// The sealer of a service with these root keys. `None` when there is no
/// generation to open or seal with.
///
/// Fails with `Misconfigured` when `seal` is given without an active root key,
/// and when its `accept-legacy` is over or ends more than 90 days after `now`.
pub fn password_sealer(
    keyring: Option<&RootKeyring>,
    seal: Option<PasswordSeal>,
    now: DateTime<Utc>,
) -> Result<Option<Arc<PasswordSealer>>, AuthError> {
    let mode = match seal {
        None => PasswordSealMode::OpenOnly,
        Some(PasswordSeal::Require) => PasswordSealMode::Require,
        Some(PasswordSeal::AcceptLegacy { until }) if until <= now => {
            return Err(misconfigured(
                "accept-legacy is over (SDK_AUTH_PASSWORD_SEAL_UNTIL): move the date, seal the remaining passwords, then set SDK_AUTH_PASSWORD_SEAL=require",
            ));
        }
        Some(PasswordSeal::AcceptLegacy { until })
            if until > now + Duration::days(LEGACY_PASSWORD_DAYS) =>
        {
            return Err(misconfigured(
                "accept-legacy (SDK_AUTH_PASSWORD_SEAL_UNTIL) can end at most 90 days from now",
            ));
        }
        Some(PasswordSeal::AcceptLegacy { until }) => {
            tracing::warn!(
                "passwords without a seal are accepted until {until}; from then on the service does not start in this mode"
            );
            PasswordSealMode::AcceptLegacy
        }
    };
    match keyring {
        Some(keyring) => {
            // Instances of one database that disagree are a hole: say it.
            tracing::info!(?mode, "password seal");
            Ok(PasswordSealer::new(keyring, mode)?.map(Arc::new))
        }
        None if seal.is_some() => Err(misconfigured("sealing passwords needs an active root key")),
        None => Ok(None),
    }
}

fn misconfigured(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

/// Compares the root keys with the check values this database recorded, and
/// records the active generation the first time it serves.
///
/// Call it at start-up, before the service handles anything: with another key
/// under a known generation number, sealed values would no longer open and
/// new ones would be sealed under the wrong key. That fails with
/// `Misconfigured`, naming the generation. A standby generation is compared
/// and never recorded, so a wrong one cannot claim its number.
///
/// Call it without a keyring too: a generation that is gone while passwords
/// are still sealed under it would refuse every one of those sign-ins, so
/// that is `Misconfigured` as well.
pub async fn check_root_keys(
    store: &(impl RootKeyStore + ?Sized),
    keyring: Option<&RootKeyring>,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    let recorded = store.key_checks().await?;
    for check in &recorded {
        let known = keyring.is_some_and(|keyring| {
            keyring
                .generations()
                .any(|(generation, _)| generation == check.generation)
        });
        let prefix = PasswordSealer::prefix(&check.generation.key_id());
        // shortcut: one scan of the accounts per retired generation at each
        // start; index the prefix if that gets slow on a large table.
        if !known && store.has_password_prefix(&prefix).await? {
            return Err(AuthError::with_message(
                ErrorCode::Misconfigured,
                format!(
                    "root key generation {} is missing, and passwords are still sealed under it; every process on this database needs the same root keys",
                    check.generation
                ),
                false,
            ));
        }
    }
    let Some(keyring) = keyring else {
        return Ok(());
    };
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
