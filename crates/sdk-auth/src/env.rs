//! Configuration from the process environment: [`AuthKit::from_env`].
//!
//! Every secret may instead come from a file named by the same variable with
//! a `_FILE` suffix (Docker and Kubernetes secrets). Setting both is an error.
//! The file must be a regular file of at most 64 KiB; a link to one is
//! followed.
//!
//! | Variable | Meaning |
//! |---|---|
//! | `SDK_AUTH_ROOT_KEY_B64` | 32-byte root key: every other key is derived from it, and one of the variables below that is still set wins or keeps opening older data |
//! | `SDK_AUTH_ROOT_KEY_GENERATION` | its number, 1 to 32767 (required with it) |
//! | `SDK_AUTH_ROOT_KEY_STATE` | `active` (default), or `standby`: only opens, and the variables below stay required |
//! | `SDK_AUTH_KEYRING` | several root generations as a JSON document, instead of the three above |
//! | `SDK_AUTH_VAULT_KEY_B64` | active 32-byte vault key (required without an active root key) |
//! | `SDK_AUTH_VAULT_KEY_ID` | its identifier, default `auth-v1` |
//! | `SDK_AUTH_RETIRED_VAULT_KEY_B64`, `SDK_AUTH_RETIRED_VAULT_KEY_ID` | previous key during rotation |
//! | `SDK_AUTH_STORE` | `postgres`, `sqlite` or `memory`; inferred from the URL or path when unset |
//! | `SDK_AUTH_POSTGRES_URL` | PostgreSQL URL (`verify-full` TLS unless the next flag) |
//! | `SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST` | `1` allows plaintext to a loopback database |
//! | `SDK_AUTH_POSTGRES_MAX_CONNECTIONS` | pool size, default 16 |
//! | `SDK_AUTH_SQLITE_PATH` | SQLite file, migrated on open |
//! | `SDK_AUTH_REDIS_URL`, `SDK_AUTH_REDIS_PRIVACY_KEY_B64` | distributed rate limiter (the key is optional with an active root key) |
//! | `SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST` | `1` allows plaintext to a loopback Redis |
//! | `SDK_AUTH_EMAIL_OTP_KEY_B64` | email-OTP pepper (feature `email-otp`) |
//! | `SDK_AUTH_SESSION_ISSUED_AFTER` | RFC 3339 instant; sessions created earlier are refused (after a restore or a key compromise) |
//! | `SDK_AUTH_MAX_CONCURRENT_HASHES` | password hashes at once, 1 to 256 (feature `tokio`) |
//! | `SDK_AUTH_HASH_QUEUE_TIMEOUT_MS` | wait for a hashing slot, 100 to 30000, default 2000 (feature `tokio`) |
//! | `SDK_AUTH_LOGIN_FAILURE_FLOOR_MS` | least time a failed password sign-in takes, 0 to 5000, default 250 (feature `tokio`) |
//! | `SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES` | wrong passwords in a row before the account's password stops until a reset, 10 to 100, or 0 for no limit (the default); needs an active root key |
//! | `SDK_AUTH_PASSWORD_SEAL`, `SDK_AUTH_PASSWORD_SEAL_UNTIL` | `accept-legacy` until an RFC 3339 instant at most 90 days ahead, or `require`: seal password hashes to their account; needs an active root key |
//! | `SDK_AUTH_ARGON2_MEMORY_KIB`, `SDK_AUTH_ARGON2_ITERATIONS`, `SDK_AUTH_ARGON2_PARALLELISM` | Argon2id cost: all three or none, default 19456, 2, 1; must sit on the OWASP equivalence table, at most 1 GiB, 10 passes and 8 lanes |
//! | `SDK_AUTH_PASSWORD_MIN_LENGTH` | fewest characters a new password may have, 8 to 64, default 12 |
//! | `SDK_AUTH_PASSWORD_CONTEXT_WORDS` | comma-separated words a new password must not be (product, company, brand): at most 100, each of 3 to 64 characters |
//! | `SDK_AUTH_APP_NAME` | name users see for the service, which a new password must not be either |
//! | `SDK_AUTH_BREACH_CHECK` | `api` (default), `strict` or `off`: look new passwords up in HIBP Pwned Passwords (feature `breach-check`) |
//! | `SDK_AUTH_BREACH_CHECK_URL` | the range API or an operator's mirror, `https`, ending in `/` |
//! | `SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST` | `1` allows `http` and loopback for the URL above |
//! | `SDK_AUTH_BREACH_CHECK_TIMEOUT_MS` | one lookup, resolution included, 500 to 5000, default 1500 |
//! | `SDK_AUTH_BREACH_CHECK_MIN_COUNT` | fewest reports that make a password breached, 1 to 1000, default 1 |
//! | `SDK_AUTH_COMPROMISED_PASSWORD` | `require_change` (default), `flag` or `off`: what a correct sign-in does when the account's password is found breached; needs the breach check. A source outage never refuses a sign-in, whatever `SDK_AUTH_BREACH_CHECK` says: `strict` governs new passwords only |
//! | `SDK_AUTH_BREACH_RECHECK_DAYS` | days a sign-in's clean breach mark is trusted before the password is looked up again, 1 to 90, default 30; a breached mark lasts until the password changes |
//!
//! The memory store is never chosen implicitly: it needs
//! `SDK_AUTH_STORE=memory` and loses every account on restart.

use std::sync::Arc;

use sdk_auth_crypto::{Purpose, RootKeyring};
use sdk_auth_error::{AuthError, ErrorCode};
use zeroize::Zeroizing;

use crate::keys;
use crate::kit::{AuthKit, AuthKitBuilder};

/// Chooses the store: `postgres`, `sqlite` or `memory`.
pub const STORE_ENV: &str = "SDK_AUTH_STORE";
/// PostgreSQL connection URL.
pub const POSTGRES_URL_ENV: &str = "SDK_AUTH_POSTGRES_URL";
/// `1` allows plaintext PostgreSQL to a loopback address.
pub const POSTGRES_INSECURE_LOCALHOST_ENV: &str = "SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST";
/// PostgreSQL pool size.
pub const POSTGRES_MAX_CONNECTIONS_ENV: &str = "SDK_AUTH_POSTGRES_MAX_CONNECTIONS";
/// SQLite database file.
pub const SQLITE_PATH_ENV: &str = "SDK_AUTH_SQLITE_PATH";
/// Redis URL of the distributed rate limiter.
pub const REDIS_URL_ENV: &str = "SDK_AUTH_REDIS_URL";
/// 32-byte key that hides emails and networks in Redis key names.
pub const REDIS_PRIVACY_KEY_ENV: &str = "SDK_AUTH_REDIS_PRIVACY_KEY_B64";
/// `1` allows plaintext Redis to a loopback address.
pub const REDIS_INSECURE_LOCALHOST_ENV: &str = "SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST";
/// Previous vault key, kept while ciphertexts are rewrapped.
pub const RETIRED_VAULT_KEY_ENV: &str = "SDK_AUTH_RETIRED_VAULT_KEY_B64";
/// Identifier of the previous vault key.
pub const RETIRED_VAULT_KEY_ID_ENV: &str = "SDK_AUTH_RETIRED_VAULT_KEY_ID";
/// Session lifetimes preset: `aal1` (default), `aal2`, `aal3` or `custom`.
pub const SESSION_PRESET_ENV: &str = "SDK_AUTH_SESSION_PRESET";
/// Access token lifetime in seconds.
pub const SESSION_ACCESS_TTL_ENV: &str = "SDK_AUTH_SESSION_ACCESS_TTL_SECONDS";
/// Session lifetime without remember-me, in seconds.
pub const SESSION_TTL_ENV: &str = "SDK_AUTH_SESSION_TTL_SECONDS";
/// Session lifetime with remember-me, in seconds (not for `aal2` or `aal3`).
pub const SESSION_REMEMBER_ME_TTL_ENV: &str = "SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS";
/// Idle timeout in seconds; `0` turns it off (the `custom` preset only).
pub const SESSION_IDLE_TIMEOUT_ENV: &str = "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS";
/// Seconds between two writes of a session's last use.
pub const SESSION_TOUCH_INTERVAL_ENV: &str = "SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS";
/// RFC 3339 instant; sessions created earlier are refused.
pub const SESSION_ISSUED_AFTER_ENV: &str = "SDK_AUTH_SESSION_ISSUED_AFTER";
/// How far ahead of now the session floor may be. A later floor would
/// refuse every new session until that moment.
const MAX_SESSION_FLOOR_LEAD_MINUTES: i64 = 5;
/// Password hashes computed at once, 1 to 256.
pub const MAX_CONCURRENT_HASHES_ENV: &str = "SDK_AUTH_MAX_CONCURRENT_HASHES";
/// Longest wait for a hashing slot in milliseconds, 100 to 30000.
pub const HASH_QUEUE_TIMEOUT_MS_ENV: &str = "SDK_AUTH_HASH_QUEUE_TIMEOUT_MS";
/// Least time a failed password sign-in takes in milliseconds, 0 to 5000.
pub const LOGIN_FAILURE_FLOOR_MS_ENV: &str = "SDK_AUTH_LOGIN_FAILURE_FLOOR_MS";
/// Wrong passwords in a row before the account's password stops.
pub const LOGIN_MAX_CONSECUTIVE_FAILURES_ENV: &str = "SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES";
/// `accept-legacy` or `require`: seals password hashes to their account.
pub const PASSWORD_SEAL_ENV: &str = "SDK_AUTH_PASSWORD_SEAL";
/// The RFC 3339 instant at which `accept-legacy` ends.
pub const PASSWORD_SEAL_UNTIL_ENV: &str = "SDK_AUTH_PASSWORD_SEAL_UNTIL";
/// Argon2id memory in KiB; set with the two variables below, or none of the three.
pub const ARGON2_MEMORY_KIB_ENV: &str = "SDK_AUTH_ARGON2_MEMORY_KIB";
/// Argon2id iterations.
pub const ARGON2_ITERATIONS_ENV: &str = "SDK_AUTH_ARGON2_ITERATIONS";
/// Argon2id degree of parallelism.
pub const ARGON2_PARALLELISM_ENV: &str = "SDK_AUTH_ARGON2_PARALLELISM";
/// What `Clear-Site-Data` asks the browser to remove when a request ends its
/// session: `storage`, `cookies` and `cache` separated by commas, or `off`.
pub const CLEAR_SITE_DATA_ENV: &str = "SDK_AUTH_CLEAR_SITE_DATA";
/// Fewest characters a new password may have, 8 to 64, default 12.
pub const PASSWORD_MIN_LENGTH_ENV: &str = "SDK_AUTH_PASSWORD_MIN_LENGTH";
/// Comma-separated words a new password must not be: at most 100, each of
/// 3 to 64 characters.
pub const PASSWORD_CONTEXT_WORDS_ENV: &str = "SDK_AUTH_PASSWORD_CONTEXT_WORDS";
/// Name users see for the service, which a new password must not be either.
pub const APP_NAME_ENV: &str = "SDK_AUTH_APP_NAME";
/// `api`, `strict` or `off`: whether and how new passwords are looked up in
/// the breach source. `api` by default when the feature `breach-check` is
/// compiled in.
pub const BREACH_CHECK_ENV: &str = "SDK_AUTH_BREACH_CHECK";
/// The breach source: the Pwned Passwords range API or a mirror of it.
pub const BREACH_CHECK_URL_ENV: &str = "SDK_AUTH_BREACH_CHECK_URL";
/// `1` allows an `http` or loopback breach source (a local mirror or a stub).
pub const BREACH_CHECK_INSECURE_LOCALHOST_ENV: &str =
    "SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST";
/// Time one breach lookup may take in milliseconds, 500 to 5000.
pub const BREACH_CHECK_TIMEOUT_MS_ENV: &str = "SDK_AUTH_BREACH_CHECK_TIMEOUT_MS";
/// Fewest reports that make a password breached, 1 to 1000.
pub const BREACH_CHECK_MIN_COUNT_ENV: &str = "SDK_AUTH_BREACH_CHECK_MIN_COUNT";
/// `require_change`, `flag` or `off`: what a correct sign-in does when the
/// account's password is found breached. `require_change` by default.
pub const COMPROMISED_PASSWORD_ENV: &str = "SDK_AUTH_COMPROMISED_PASSWORD";
/// Days a sign-in's clean breach mark is trusted before the password is
/// looked up again, 1 to 90. A breached mark lasts until the password changes.
pub const BREACH_RECHECK_DAYS_ENV: &str = "SDK_AUTH_BREACH_RECHECK_DAYS";

/// Where configuration values come from. The process environment by default;
/// tests pass a map instead of mutating global state.
pub trait EnvSource: Send + Sync {
    /// The value of `name`, if set.
    fn var(&self, name: &str) -> Option<String>;
}

/// The real process environment.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnv;

impl EnvSource for ProcessEnv {
    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

impl<S: std::hash::BuildHasher + Send + Sync> EnvSource
    for std::collections::HashMap<String, String, S>
{
    fn var(&self, name: &str) -> Option<String> {
        self.get(name).cloned()
    }
}

fn misconfigured(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

/// A plain (non-secret) variable, trimmed; empty counts as unset.
pub fn plain_var(env: &dyn EnvSource, name: &str) -> Option<String> {
    env.var(name)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn plain(env: &dyn EnvSource, name: &str) -> Option<String> {
    plain_var(env, name)
}

/// A flag: unset, `0` or `false` is off; `1` or `true` is on; anything else
/// is an error rather than a guess.
pub fn flag_var(env: &dyn EnvSource, name: &str) -> Result<bool, AuthError> {
    flag(env, name)
}

/// A whole number written as one to ten ASCII digits: no sign, no space, no
/// `_`, as the TypeScript host reads the same variables. `parse` alone takes
/// `+7168` and `00000019456`. `None` when `text` is anything else or the
/// number does not fit `T`.
#[must_use]
pub fn digits<T: std::str::FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || text.len() > 10 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn flag(env: &dyn EnvSource, name: &str) -> Result<bool, AuthError> {
    match plain(env, name).as_deref() {
        None | Some("0" | "false") => Ok(false),
        Some("1" | "true") => Ok(true),
        Some(_) => Err(misconfigured("boolean SDK-Auth variable must be 0 or 1")),
    }
}

/// Largest secret file [`secret_var`] reads. A key, a URL or a webhook
/// secret is far smaller.
const SECRET_FILE_MAX_BYTES: u64 = 64 * 1024;

/// Reads a secret from `name` or from the file named by `name_FILE`.
///
/// Empty values count as unset. Both set, or an unreadable file, is an
/// error, never a silent fallback. The file must be a regular file of at
/// most 64 KiB, checked through the open handle after links are followed (a
/// Kubernetes secret mount is a link); a directory, a FIFO or a device is
/// refused without being read.
pub fn secret_var(env: &dyn EnvSource, name: &str) -> Result<Option<Zeroizing<String>>, AuthError> {
    let direct = env
        .var(name)
        .map(Zeroizing::new)
        .filter(|value| !value.trim().is_empty());
    let file = plain(env, &format!("{name}_FILE"));
    match (direct, file) {
        (Some(_), Some(_)) => Err(named(
            name,
            "an SDK-Auth secret is set both directly and through _FILE",
        )),
        (Some(value), None) => Ok(Some(Zeroizing::new(value.trim().to_owned()))),
        (None, Some(path)) => {
            let content = read_secret_file(name, &path)?;
            let trimmed = content.trim();
            if trimmed.is_empty() {
                return Err(named(name, "an SDK-Auth secret file is empty"));
            }
            Ok(Some(Zeroizing::new(trimmed.to_owned())))
        }
        (None, None) => Ok(None),
    }
}

/// A refusal about the secret `name`, which says which variable it is:
/// `<name>_FILE: <what>`. Never the path or the content. The error owns the
/// text, so a host that retries `from_env` in a loop keeps nothing per failure.
fn named(name: &str, what: &str) -> AuthError {
    AuthError::with_message(
        ErrorCode::Misconfigured,
        format!("{name}_FILE: {what}"),
        false,
    )
}

/// The UTF-8 content of the secret file at `path`, measured and read through
/// one handle.
fn read_secret_file(name: &str, path: &str) -> Result<Zeroizing<String>, AuthError> {
    use std::io::Read as _;

    let unreadable = || named(name, "an SDK-Auth secret file cannot be read");
    let not_regular = || named(name, "an SDK-Auth secret file is not a regular file");
    let too_large = || named(name, "an SDK-Auth secret file is larger than 64 KiB");

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Without O_NONBLOCK, opening a FIFO waits for a writer and startup hangs
    // before the handle can be checked. Reads of a regular file ignore it.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        // Windows does not open a directory as a file.
        Err(_) if std::fs::metadata(path).is_ok_and(|metadata| !metadata.is_file()) => {
            return Err(not_regular());
        }
        Err(_) => return Err(unreadable()),
    };
    // A named pipe or a device opens like a file and its metadata says file,
    // but a read can wait forever: only a disk file is read.
    #[cfg(windows)]
    if !winapi_util::file::typ(&file).is_ok_and(|kind| kind.is_disk()) {
        return Err(not_regular());
    }
    let metadata = file.metadata().map_err(|_| unreadable())?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    // Only "others": a Kubernetes mount with `defaultMode: 0440` is readable
    // by its group. Windows has no mode; the file inherits its folder's ACL.
    #[cfg(unix)]
    if [keys::ROOT_KEY_ENV, keys::KEYRING_ENV].contains(&name)
        && std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o007 != 0
    {
        return Err(named(
            name,
            "the key file is readable by other users; use mode 0400 (or defaultMode 0440)",
        ));
    }
    if metadata.len() > SECRET_FILE_MAX_BYTES {
        return Err(too_large());
    }
    // One allocation the bounded read never outgrows, so no reallocation
    // leaves a copy of the secret behind.
    let capacity = usize::try_from(SECRET_FILE_MAX_BYTES + 1).map_err(|_| unreadable())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(SECRET_FILE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    // The file may have grown since it was measured.
    if bytes.len() >= capacity {
        return Err(too_large());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| unreadable())?;
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(feature = "postgres")]
fn required_secret(env: &dyn EnvSource, name: &str) -> Result<Zeroizing<String>, AuthError> {
    secret_var(env, name)?.ok_or_else(|| misconfigured("required SDK-Auth variable is missing"))
}

/// The store selected by the environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKind {
    /// `SDK_AUTH_POSTGRES_URL`.
    Postgres,
    /// `SDK_AUTH_SQLITE_PATH`.
    Sqlite,
    /// `SDK_AUTH_STORE=memory`, development only.
    Memory,
}

/// Decides the store without connecting to it.
pub fn store_kind(env: &dyn EnvSource) -> Result<StoreKind, AuthError> {
    let postgres = secret_var(env, POSTGRES_URL_ENV)?.is_some();
    let sqlite = plain(env, SQLITE_PATH_ENV).is_some();
    match plain(env, STORE_ENV)
        .map(|kind| kind.to_ascii_lowercase())
        .as_deref()
    {
        Some("postgres") if postgres && !sqlite => Ok(StoreKind::Postgres),
        Some("sqlite") if sqlite && !postgres => Ok(StoreKind::Sqlite),
        Some("memory") if !postgres && !sqlite => Ok(StoreKind::Memory),
        Some("postgres" | "sqlite" | "memory") => Err(misconfigured(
            "SDK_AUTH_STORE does not match the configured database variables",
        )),
        Some(_) => Err(misconfigured(
            "SDK_AUTH_STORE must be postgres, sqlite or memory",
        )),
        None => match (postgres, sqlite) {
            (true, false) => Ok(StoreKind::Postgres),
            (false, true) => Ok(StoreKind::Sqlite),
            (true, true) => Err(misconfigured(
                "both SDK_AUTH_POSTGRES_URL and SDK_AUTH_SQLITE_PATH are set",
            )),
            (false, false) => Err(misconfigured(
                "no SDK-Auth store configured: set SDK_AUTH_POSTGRES_URL or SDK_AUTH_SQLITE_PATH",
            )),
        },
    }
}

impl AuthKitBuilder {
    /// A builder configured from the process environment (see the
    /// [module documentation](crate::env)), with the store already
    /// connected. Add providers or policies, then call `build`.
    pub async fn from_env() -> Result<Self, AuthError> {
        Self::from_env_source(&ProcessEnv).await
    }

    /// Like [`Self::from_env`], reading from `env`.
    pub async fn from_env_source(env: &dyn EnvSource) -> Result<Self, AuthError> {
        Self::from_env_source_with(env, keys::keyring_from_env(env)?).await
    }

    /// Like [`Self::from_env_source`], with the root keyring the host already
    /// loaded ([`keys::keyring_from_env`]) and shares with its other parts.
    /// The root variables are not read again: `None` means no root.
    pub async fn from_env_source_with(
        env: &dyn EnvSource,
        keyring: Option<Arc<RootKeyring>>,
    ) -> Result<Self, AuthError> {
        let root = keyring.as_deref();
        let vault = keys::purpose_vault_key(
            env,
            keys::VAULT_KEY_ENV,
            keys::VAULT_KEY_ID_ENV,
            Some(keys::DEFAULT_VAULT_KEY_ID),
            root,
        )?;
        let retired = keys::purpose_vault_key(
            env,
            RETIRED_VAULT_KEY_ENV,
            RETIRED_VAULT_KEY_ID_ENV,
            None,
            root,
        )?;
        if vault.is_none() && root.is_none_or(|root| root.active().is_none()) {
            return Err(keys::key_required(keys::VAULT_KEY_ENV, root, ""));
        }
        if let (Some(vault), Some(retired)) = (&vault, &retired)
            && vault.id() == retired.id()
        {
            return Err(misconfigured(
                "retired and active vault keys need different ids",
            ));
        }
        keys::log_overrides(
            env,
            root,
            &[
                (REDIS_PRIVACY_KEY_ENV, Purpose::RedisPrivacy),
                (keys::EMAIL_OTP_KEY_ENV, Purpose::EmailOtp),
            ],
        );
        let mut builder = Self::default();
        if let Some(key) = vault {
            builder = builder.vault_key(key);
        }
        if let Some(key) = retired {
            builder = builder.retired_vault_key(key);
        }
        if let Some(floor) = session_floor(env, chrono::Utc::now())? {
            builder = builder.session_issued_after(floor);
        }
        if let Some(times) = session_settings(env)? {
            builder = builder.configure(move |config| {
                config.session_preset = times.session_preset;
                config.access_token_ttl = times.access_token_ttl;
                config.session_ttl = times.session_ttl;
                config.remember_me_ttl = times.remember_me_ttl;
                config.session_idle_timeout = times.session_idle_timeout;
                config.session_touch_interval = times.session_touch_interval;
            });
        }
        if let Some(settings) = argon2_settings(env)? {
            builder = builder.argon2(settings);
        }
        builder = with_hashing(builder, env)?;
        if let Some(limit) = login_max_consecutive_failures(env)?.filter(|limit| *limit > 0) {
            if root.is_none_or(|root| root.active().is_none()) {
                return Err(misconfigured(
                    "SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES needs an active root key (SDK_AUTH_ROOT_KEY_B64): it signs the cookies that keep strangers from stopping the owner",
                ));
            }
            builder = builder.configure(|config| config.max_consecutive_failures = Some(limit));
        }
        let seal = plain(env, PASSWORD_SEAL_ENV);
        let until = plain(env, PASSWORD_SEAL_UNTIL_ENV);
        if let Some(seal) = sdk_auth_core::PasswordSeal::parse(seal.as_deref(), until.as_deref())? {
            builder = builder.password_seal(seal);
        }
        builder = with_password_policy(builder, env)?;
        builder = with_breach_check(builder, env)?;
        builder = with_store(builder, env).await?;
        builder = with_redis(builder, env, root).await?;
        builder = with_email_otp(builder, env, root)?;
        Ok(match keyring {
            Some(keyring) => builder.keyring(keyring),
            None => builder,
        })
    }
}

/// Applies the configured store's schema migrations without starting the
/// SDK: PostgreSQL through its migrator; SQLite migrates on open; the memory
/// store has none. Run it before deploying a new version.
pub async fn migrate(env: &dyn EnvSource) -> Result<(), AuthError> {
    match store_kind(env)? {
        StoreKind::Postgres => migrate_postgres(env).await,
        StoreKind::Sqlite => migrate_sqlite(env),
        StoreKind::Memory => Ok(()),
    }
}

#[cfg(feature = "postgres")]
async fn migrate_postgres(env: &dyn EnvSource) -> Result<(), AuthError> {
    sdk_auth_postgres::PostgresMigrator::migrate(&postgres_config(env)?)
        .await
        .map(|_| ())
}

#[cfg(not(feature = "postgres"))]
async fn migrate_postgres(_env: &dyn EnvSource) -> Result<(), AuthError> {
    Err(misconfigured(
        "PostgreSQL support is not compiled in (feature postgres)",
    ))
}

#[cfg(feature = "sqlite")]
fn migrate_sqlite(env: &dyn EnvSource) -> Result<(), AuthError> {
    let path = plain(env, SQLITE_PATH_ENV)
        .ok_or_else(|| misconfigured("SDK_AUTH_SQLITE_PATH is required"))?;
    sdk_auth_sqlite::SqliteMigrator::migrate(path).map(|_| ())
}

#[cfg(not(feature = "sqlite"))]
fn migrate_sqlite(_env: &dyn EnvSource) -> Result<(), AuthError> {
    Err(misconfigured(
        "SQLite support is not compiled in (feature sqlite)",
    ))
}

impl AuthKit {
    /// Builds a kit entirely from the process environment. See the
    /// [module documentation](crate::env) for the variables.
    pub async fn from_env() -> Result<Self, AuthError> {
        AuthKitBuilder::from_env().await?.build().await
    }
}

async fn with_store(
    builder: AuthKitBuilder,
    env: &dyn EnvSource,
) -> Result<AuthKitBuilder, AuthError> {
    match store_kind(env)? {
        StoreKind::Postgres => postgres_store(builder, env).await,
        StoreKind::Sqlite => sqlite_store(builder, env),
        StoreKind::Memory => memory_store(builder),
    }
}

#[cfg(feature = "postgres")]
fn postgres_config(env: &dyn EnvSource) -> Result<sdk_auth_postgres::PostgresConfig, AuthError> {
    let url = required_secret(env, POSTGRES_URL_ENV)?;
    let mut config =
        sdk_auth_postgres::PostgresConfig::new(sdk_auth_types::SecretString::new(url.as_str()));
    config.allow_insecure_localhost = flag(env, POSTGRES_INSECURE_LOCALHOST_ENV)?;
    if let Some(size) = plain(env, POSTGRES_MAX_CONNECTIONS_ENV) {
        config.pool.max_connections = digits(&size)
            .ok_or_else(|| misconfigured("SDK_AUTH_POSTGRES_MAX_CONNECTIONS must be a number"))?;
    }
    Ok(config)
}

#[cfg(feature = "postgres")]
async fn postgres_store(
    builder: AuthKitBuilder,
    env: &dyn EnvSource,
) -> Result<AuthKitBuilder, AuthError> {
    let config = postgres_config(env)?;
    let store = std::sync::Arc::new(sdk_auth_postgres::PostgresAuthStore::connect(config).await?);
    let probed = std::sync::Arc::clone(&store);
    Ok(builder
        .store(store)
        .health_probe(std::sync::Arc::new(move || {
            let store = std::sync::Arc::clone(&probed);
            Box::pin(async move { store.health_check().await })
        })))
}

#[cfg(not(feature = "postgres"))]
async fn postgres_store(
    _builder: AuthKitBuilder,
    _env: &dyn EnvSource,
) -> Result<AuthKitBuilder, AuthError> {
    Err(misconfigured(
        "PostgreSQL support is not compiled in (feature postgres)",
    ))
}

#[cfg(feature = "sqlite")]
fn sqlite_store(builder: AuthKitBuilder, env: &dyn EnvSource) -> Result<AuthKitBuilder, AuthError> {
    let path = plain(env, SQLITE_PATH_ENV)
        .ok_or_else(|| misconfigured("SDK_AUTH_SQLITE_PATH is required"))?;
    Ok(builder.store(crate::storage::sqlite(path)?))
}

#[cfg(not(feature = "sqlite"))]
fn sqlite_store(
    _builder: AuthKitBuilder,
    _env: &dyn EnvSource,
) -> Result<AuthKitBuilder, AuthError> {
    Err(misconfigured(
        "SQLite support is not compiled in (feature sqlite)",
    ))
}

#[cfg(feature = "memory")]
fn memory_store(builder: AuthKitBuilder) -> Result<AuthKitBuilder, AuthError> {
    Ok(builder.store(crate::storage::memory()))
}

#[cfg(not(feature = "memory"))]
fn memory_store(_builder: AuthKitBuilder) -> Result<AuthKitBuilder, AuthError> {
    Err(misconfigured(
        "the memory store is not compiled in (feature memory)",
    ))
}

#[cfg(feature = "redis")]
fn redis_privacy_key(
    env: &dyn EnvSource,
    root: Option<&RootKeyring>,
) -> Result<Option<sdk_auth_types::SecretBytes>, AuthError> {
    keys::purpose_key_or_derived(env, REDIS_PRIVACY_KEY_ENV, root, Purpose::RedisPrivacy)
}

#[cfg(feature = "redis")]
async fn with_redis(
    builder: AuthKitBuilder,
    env: &dyn EnvSource,
    root: Option<&RootKeyring>,
) -> Result<AuthKitBuilder, AuthError> {
    let Some(url) = secret_var(env, REDIS_URL_ENV)? else {
        if keys::purpose_key(env, REDIS_PRIVACY_KEY_ENV, root)?.is_some() {
            return Err(misconfigured(
                "SDK_AUTH_REDIS_PRIVACY_KEY_B64 needs SDK_AUTH_REDIS_URL",
            ));
        }
        return Ok(builder);
    };
    let key = redis_privacy_key(env, root)?
        .ok_or_else(|| keys::key_required(REDIS_PRIVACY_KEY_ENV, root, " with a Redis URL"))?;
    let mut config = sdk_auth_redis::RedisRateLimitConfig::new(
        sdk_auth_types::SecretString::new(url.as_str()),
        key,
    );
    config.allow_insecure_localhost = flag(env, REDIS_INSECURE_LOCALHOST_ENV)?;
    let store = std::sync::Arc::new(sdk_auth_redis::RedisRateLimitStore::connect(config).await?);
    let probed = std::sync::Arc::clone(&store);
    // The replicas share the sign-in breach marks too, so a password is
    // looked up once, not once per replica.
    #[cfg(any(feature = "tokio", feature = "breach-check"))]
    let builder = builder.breach_marks(std::sync::Arc::clone(&store) as _);
    Ok(builder
        .rate_limit_store(store)
        .health_probe(std::sync::Arc::new(move || {
            let store = std::sync::Arc::clone(&probed);
            Box::pin(async move { store.health_check().await })
        })))
}

#[cfg(not(feature = "redis"))]
async fn with_redis(
    builder: AuthKitBuilder,
    env: &dyn EnvSource,
    _root: Option<&RootKeyring>,
) -> Result<AuthKitBuilder, AuthError> {
    if secret_var(env, REDIS_URL_ENV)?.is_some() {
        return Err(misconfigured(
            "Redis support is not compiled in (feature redis)",
        ));
    }
    Ok(builder)
}

/// The session floor, if set: an RFC 3339 instant with an offset, at most
/// five minutes after `now`.
fn session_floor(
    env: &dyn EnvSource,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, AuthError> {
    let Some(value) = plain(env, SESSION_ISSUED_AFTER_ENV) else {
        return Ok(None);
    };
    let floor = chrono::DateTime::parse_from_rfc3339(&value)
        .map_err(|_| {
            misconfigured(
                "SDK_AUTH_SESSION_ISSUED_AFTER must be an RFC 3339 time with an offset (Z or +hh:mm)",
            )
        })?
        .with_timezone(&chrono::Utc);
    if floor > now + chrono::Duration::minutes(MAX_SESSION_FLOOR_LEAD_MINUTES) {
        return Err(misconfigured(
            "SDK_AUTH_SESSION_ISSUED_AFTER is more than 5 minutes in the future",
        ));
    }
    Ok(Some(floor))
}

/// The session lifetimes named by the six session variables
/// (preset and five times), as an [`sdk_auth_core::AuthConfig`] whose other
/// fields are the defaults. `None` when none of them is set, and the kit
/// keeps its own. The limits of the preset are checked when the kit is built.
///
/// # Errors
///
/// `Misconfigured` for an unknown preset, a value that is not whole seconds, a
/// remember-me time with `aal2` or `aal3`, or a time outside the preset's range
/// ([`sdk_auth_core::AuthConfig::with_session`]); the message names the
/// variable, never the value.
pub fn session_settings(
    env: &dyn EnvSource,
) -> Result<Option<sdk_auth_core::AuthConfig>, AuthError> {
    let preset_text = plain(env, SESSION_PRESET_ENV);
    let names = [
        SESSION_ACCESS_TTL_ENV,
        SESSION_TTL_ENV,
        SESSION_REMEMBER_ME_TTL_ENV,
        SESSION_IDLE_TIMEOUT_ENV,
        SESSION_TOUCH_INTERVAL_ENV,
    ];
    let values = names.map(|name| plain(env, name));
    if preset_text.is_none() && values.iter().all(Option::is_none) {
        return Ok(None);
    }
    let preset = match preset_text {
        None => sdk_auth_core::SessionPreset::Aal1,
        Some(text) => sdk_auth_core::SessionPreset::parse(&text).ok_or_else(|| {
            misconfigured("SDK_AUTH_SESSION_PRESET must be aal1, aal2, aal3 or custom")
        })?,
    };
    let seconds = |index: usize| -> Result<Option<chrono::Duration>, AuthError> {
        values[index]
            .as_deref()
            .map(|text| {
                digits::<u32>(text)
                    .map(|value| chrono::Duration::seconds(i64::from(value)))
                    .ok_or_else(|| match index {
                        0 => misconfigured(
                            "SDK_AUTH_SESSION_ACCESS_TTL_SECONDS must be whole seconds",
                        ),
                        1 => misconfigured("SDK_AUTH_SESSION_TTL_SECONDS must be whole seconds"),
                        2 => misconfigured(
                            "SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS must be whole seconds",
                        ),
                        3 => misconfigured(
                            "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS must be whole seconds",
                        ),
                        _ => misconfigured(
                            "SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS must be whole seconds",
                        ),
                    })
            })
            .transpose()
    };
    let idle = seconds(3)?.map(|idle| (idle > chrono::Duration::zero()).then_some(idle));
    let overrides = sdk_auth_core::SessionOverrides {
        access_token_ttl: seconds(0)?,
        session_ttl: seconds(1)?,
        remember_me_ttl: seconds(2)?,
        idle_timeout: idle,
        touch_interval: seconds(4)?,
    };
    sdk_auth_core::AuthConfig::default()
        .with_session(preset, overrides)
        .map(Some)
}

/// The password minimum, the host's context words and the service name.
/// Their limits are checked when the kit is built.
fn with_password_policy(
    mut builder: AuthKitBuilder,
    env: &dyn EnvSource,
) -> Result<AuthKitBuilder, AuthError> {
    if let Some(value) = plain(env, PASSWORD_MIN_LENGTH_ENV) {
        let chars = digits::<usize>(&value)
            .ok_or_else(|| misconfigured("SDK_AUTH_PASSWORD_MIN_LENGTH must be 8 to 64"))?;
        builder = builder.password_min_length(chars);
    }
    if let Some(words) = plain(env, PASSWORD_CONTEXT_WORDS_ENV) {
        builder = builder.password_context_words(
            words
                .split(',')
                .map(str::trim)
                .filter(|word| !word.is_empty())
                .map(str::to_owned),
        );
    }
    if let Some(name) = plain(env, APP_NAME_ENV) {
        builder = builder.app_name(name);
    }
    Ok(builder)
}

/// The breach source: on by default with the feature `breach-check`, in
/// `api` mode against the Pwned Passwords API.
#[cfg(feature = "breach-check")]
fn with_breach_check(
    builder: AuthKitBuilder,
    env: &dyn EnvSource,
) -> Result<AuthKitBuilder, AuthError> {
    use crate::breach::{BREACH_CHECK_MIN_COUNT, BREACH_CHECK_TIMEOUT_MS, HibpBreachChecker};
    let policy = compromised_password(env)?;
    let mode = match plain(env, BREACH_CHECK_ENV).as_deref() {
        None | Some("api") => sdk_auth_core::BreachCheckMode::Api,
        Some("strict") => sdk_auth_core::BreachCheckMode::Strict,
        Some("off") => return Ok(builder.breach_check_off()),
        Some(_) => {
            return Err(misconfigured(
                "SDK_AUTH_BREACH_CHECK must be api, strict or off",
            ));
        }
    };
    let allow_insecure = flag(env, BREACH_CHECK_INSECURE_LOCALHOST_ENV)?;
    let mut checker = match plain(env, BREACH_CHECK_URL_ENV) {
        Some(url) => HibpBreachChecker::with_url(&url, allow_insecure)?,
        None => HibpBreachChecker::new()?,
    };
    if let Some(value) = plain(env, BREACH_CHECK_TIMEOUT_MS_ENV) {
        let millis = digits::<u64>(&value)
            .filter(|millis| BREACH_CHECK_TIMEOUT_MS.contains(millis))
            .ok_or_else(|| misconfigured("SDK_AUTH_BREACH_CHECK_TIMEOUT_MS must be 500 to 5000"))?;
        checker = checker.timeout(std::time::Duration::from_millis(millis))?;
    }
    if let Some(value) = plain(env, BREACH_CHECK_MIN_COUNT_ENV) {
        let count = digits::<u32>(&value)
            .filter(|count| BREACH_CHECK_MIN_COUNT.contains(count))
            .ok_or_else(|| misconfigured("SDK_AUTH_BREACH_CHECK_MIN_COUNT must be 1 to 1000"))?;
        checker = checker.min_count(count)?;
    }
    let mut builder = builder.breach_check(std::sync::Arc::new(checker), mode);
    // Named, the policy is a promise that the check runs, and a kit built
    // outside a Tokio runtime refuses to start; left to the default, it only
    // warns.
    if plain(env, COMPROMISED_PASSWORD_ENV).is_some() {
        builder = builder.compromised_password(policy);
    }
    if let Some(value) = plain(env, BREACH_RECHECK_DAYS_ENV) {
        let days = digits::<i64>(&value)
            .filter(|days| (1..=90).contains(days))
            .ok_or_else(|| misconfigured("SDK_AUTH_BREACH_RECHECK_DAYS must be 1 to 90"))?;
        builder = builder.breach_recheck_after(chrono::Duration::days(days));
    }
    Ok(builder)
}

/// The limit of `SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES`: `Some(0)` turns it
/// off, `None` leaves the choice to the host.
pub fn login_max_consecutive_failures(env: &dyn EnvSource) -> Result<Option<u32>, AuthError> {
    plain(env, LOGIN_MAX_CONSECUTIVE_FAILURES_ENV)
        .map(|value| {
            digits::<u32>(&value)
                .filter(|limit| *limit == 0 || sdk_auth_core::CONSECUTIVE_FAILURES.contains(limit))
                .ok_or_else(|| {
                    misconfigured(
                        "SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES must be 10 to 100, or 0 for no limit",
                    )
                })
        })
        .transpose()
}

/// What a correct password sign-in does when the account's password is found
/// breached, from `SDK_AUTH_COMPROMISED_PASSWORD`: `require_change` by
/// default, and `off` when nothing looks passwords up
/// (`SDK_AUTH_BREACH_CHECK=off`, or the feature `breach-check` left out).
/// Naming another policy while nothing looks passwords up is
/// `MISCONFIGURED`, rather than a sign-in check that silently never runs.
pub fn compromised_password(
    env: &dyn EnvSource,
) -> Result<sdk_auth_core::CompromisedPasswordPolicy, AuthError> {
    use sdk_auth_core::CompromisedPasswordPolicy as Policy;
    let named = match plain(env, COMPROMISED_PASSWORD_ENV).as_deref() {
        None => None,
        Some("require_change") => Some(Policy::RequireChange),
        Some("flag") => Some(Policy::Flag),
        Some("off") => Some(Policy::Off),
        Some(_) => {
            return Err(misconfigured(
                "SDK_AUTH_COMPROMISED_PASSWORD must be require_change, flag or off",
            ));
        }
    };
    let looked_up =
        cfg!(feature = "breach-check") && plain(env, BREACH_CHECK_ENV).as_deref() != Some("off");
    match named {
        Some(policy) if policy != Policy::Off && !looked_up => Err(misconfigured(
            "SDK_AUTH_COMPROMISED_PASSWORD needs the breach check",
        )),
        Some(policy) => Ok(policy),
        None if looked_up => Ok(Policy::RequireChange),
        None => Ok(Policy::Off),
    }
}

/// Without the feature, asking for a breach source is an error rather than
/// a silent lack of one; `off` is accepted.
#[cfg(not(feature = "breach-check"))]
fn with_breach_check(
    builder: AuthKitBuilder,
    env: &dyn EnvSource,
) -> Result<AuthKitBuilder, AuthError> {
    let mode = plain(env, BREACH_CHECK_ENV);
    let asked = mode.is_some()
        || [
            BREACH_CHECK_URL_ENV,
            BREACH_CHECK_INSECURE_LOCALHOST_ENV,
            BREACH_CHECK_TIMEOUT_MS_ENV,
            BREACH_CHECK_MIN_COUNT_ENV,
            BREACH_RECHECK_DAYS_ENV,
        ]
        .into_iter()
        .any(|name| plain(env, name).is_some());
    if asked && mode.as_deref() != Some("off") {
        return Err(misconfigured(
            "the breach check is not compiled in (feature breach-check)",
        ));
    }
    compromised_password(env)?;
    Ok(builder)
}

/// A kind of site data the `Clear-Site-Data` header of a sign-out asks the
/// browser to remove. The header is sent only on a request that ends this
/// browser's session, never on a passive expiry or a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearSiteData {
    /// `"storage"`: localStorage, sessionStorage, IndexedDB and service workers
    /// of the origin. The default.
    Storage,
    /// `"cookies"`: every cookie of the whole registered domain, subdomains
    /// included, so a sign-out on `app.example.com` also signs the user out of
    /// `shop.example.com`. Opt-in.
    Cookies,
    /// `"cache"`: the HTTP cache. The specification calls it potentially
    /// prohibitively expensive and browsers support it unevenly. Opt-in.
    Cache,
}

impl ClearSiteData {
    /// The quoted header token: `"storage"`, `"cookies"` or `"cache"`.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Storage => "\"storage\"",
            Self::Cookies => "\"cookies\"",
            Self::Cache => "\"cache\"",
        }
    }

    /// Parses `storage`, `cookies` and `cache` separated by commas, or `off`
    /// (an empty list). `*`, `executionContexts` and anything else is refused:
    /// the specification warns against the wildcard, whose meaning may grow.
    ///
    /// # Errors
    ///
    /// `Misconfigured` for an unknown or empty entry.
    pub fn parse_list(text: &str) -> Result<Vec<Self>, AuthError> {
        if text.trim() == "off" {
            return Ok(Vec::new());
        }
        text.split(',')
            .map(|item| match item.trim() {
                "storage" => Ok(Self::Storage),
                "cookies" => Ok(Self::Cookies),
                "cache" => Ok(Self::Cache),
                _ => Err(misconfigured(
                    "SDK_AUTH_CLEAR_SITE_DATA must be storage, cookies and cache separated by commas, or off",
                )),
            })
            .collect()
    }
}

/// The kinds of site data a sign-out clears: `[Storage]` when
/// `SDK_AUTH_CLEAR_SITE_DATA` is unset, empty for `off`.
///
/// # Errors
///
/// `Misconfigured` for `*` or any value other than the three kinds and `off`.
pub fn clear_site_data(env: &dyn EnvSource) -> Result<Vec<ClearSiteData>, AuthError> {
    match plain_var(env, CLEAR_SITE_DATA_ENV) {
        None => Ok(vec![ClearSiteData::Storage]),
        Some(value) => ClearSiteData::parse_list(&value),
    }
}

/// The Argon2id cost named by the three Argon2 variables: `None` when none of the three
/// is set (the kit then uses its default), an error when only some are set or
/// the values fall outside the OWASP equivalence table
/// ([`sdk_auth_crypto::Argon2Settings::validate`]).
///
/// # Errors
///
/// `Misconfigured` for a partial set, a value that is not a number, or a cost
/// outside the table.
pub fn argon2_settings(
    env: &dyn EnvSource,
) -> Result<Option<sdk_auth_crypto::Argon2Settings>, AuthError> {
    let names = [
        ARGON2_MEMORY_KIB_ENV,
        ARGON2_ITERATIONS_ENV,
        ARGON2_PARALLELISM_ENV,
    ];
    let values = names.map(|name| plain(env, name));
    if values.iter().all(Option::is_none) {
        return Ok(None);
    }
    let [Some(memory), Some(iterations), Some(parallelism)] = values else {
        return Err(misconfigured(
            "SDK_AUTH_ARGON2_MEMORY_KIB, SDK_AUTH_ARGON2_ITERATIONS and SDK_AUTH_ARGON2_PARALLELISM are set all together or not at all",
        ));
    };
    let number = |text: &str| {
        digits::<u32>(text)
            .ok_or_else(|| misconfigured("the Argon2 cost variables must be whole numbers"))
    };
    let settings = sdk_auth_crypto::Argon2Settings {
        memory_kib: number(&memory)?,
        iterations: number(&iterations)?,
        parallelism: number(&parallelism)?,
    };
    settings.validate()?;
    Ok(Some(settings))
}

#[cfg(feature = "tokio")]
fn with_hashing(
    mut builder: AuthKitBuilder,
    env: &dyn EnvSource,
) -> Result<AuthKitBuilder, AuthError> {
    if let Some(value) = plain(env, MAX_CONCURRENT_HASHES_ENV) {
        let limit = digits::<usize>(&value)
            .filter(|limit| sdk_auth_crypto::CONCURRENT_HASHES.contains(limit))
            .and_then(std::num::NonZeroUsize::new)
            .ok_or_else(|| misconfigured("SDK_AUTH_MAX_CONCURRENT_HASHES must be 1 to 256"))?;
        builder = builder.max_concurrent_hashes(limit);
    }
    if let Some(value) = plain(env, HASH_QUEUE_TIMEOUT_MS_ENV) {
        let millis = digits::<u64>(&value)
            .filter(|millis| sdk_auth_crypto::HASH_QUEUE_TIMEOUT_MS.contains(millis))
            .ok_or_else(|| misconfigured("SDK_AUTH_HASH_QUEUE_TIMEOUT_MS must be 100 to 30000"))?;
        builder = builder.hash_queue_timeout(std::time::Duration::from_millis(millis));
    }
    if let Some(value) = plain(env, LOGIN_FAILURE_FLOOR_MS_ENV) {
        let millis = digits::<i64>(&value)
            .filter(|millis| sdk_auth_core::LOGIN_FAILURE_FLOOR_MS.contains(millis))
            .ok_or_else(|| misconfigured("SDK_AUTH_LOGIN_FAILURE_FLOOR_MS must be 0 to 5000"))?;
        builder = builder.configure(|config| {
            config.login_failure_floor = chrono::Duration::milliseconds(millis);
        });
    }
    Ok(builder)
}

#[cfg(not(feature = "tokio"))]
fn with_hashing(builder: AuthKitBuilder, env: &dyn EnvSource) -> Result<AuthKitBuilder, AuthError> {
    if plain(env, MAX_CONCURRENT_HASHES_ENV).is_some()
        || plain(env, HASH_QUEUE_TIMEOUT_MS_ENV).is_some()
        || plain(env, LOGIN_FAILURE_FLOOR_MS_ENV).is_some()
    {
        return Err(misconfigured(
            "the hashing queue and the login failure floor are not compiled in (feature tokio)",
        ));
    }
    Ok(builder)
}

#[cfg(feature = "email-otp")]
fn with_email_otp(
    builder: AuthKitBuilder,
    env: &dyn EnvSource,
    root: Option<&RootKeyring>,
) -> Result<AuthKitBuilder, AuthError> {
    Ok(
        match keys::purpose_key(env, keys::EMAIL_OTP_KEY_ENV, root)? {
            Some(key) => builder.email_otp_key(key),
            None => builder,
        },
    )
}

#[cfg(not(feature = "email-otp"))]
fn with_email_otp(
    builder: AuthKitBuilder,
    env: &dyn EnvSource,
    _root: Option<&RootKeyring>,
) -> Result<AuthKitBuilder, AuthError> {
    if secret_var(env, keys::EMAIL_OTP_KEY_ENV)?.is_some() {
        return Err(misconfigured(
            "email OTP is not compiled in (feature email-otp)",
        ));
    }
    Ok(builder)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// A wrong purpose would still limit logins, with every counter elsewhere.
    #[cfg(feature = "redis")]
    #[test]
    fn redis_names_use_the_key_derived_for_them() -> Result<(), AuthError> {
        let root = RootKeyring::published_test_keyring(sdk_auth_crypto::Generation::new(1), None)?;
        let expected = root.active_subkey(Purpose::RedisPrivacy)?;
        assert!(expected.is_some());
        let key = redis_privacy_key(&env(&[]), Some(&root))?;
        assert_eq!(
            key.as_ref().map(|key| key.expose_secret()),
            expected.as_ref().map(|key| key.expose_secret())
        );
        assert!(redis_privacy_key(&env(&[]), None)?.is_none());
        Ok(())
    }

    #[test]
    fn digits_takes_one_to_ten_ascii_digits_and_nothing_else() {
        assert_eq!(digits::<u32>("19456"), Some(19_456));
        assert_eq!(digits::<u32>("0"), Some(0));
        assert_eq!(digits::<u64>("4294967296"), Some(4_294_967_296));
        for refused in [
            "",
            "+7168",
            "-1",
            " 7168",
            "7168 ",
            "7_168",
            "7.5",
            "0x10",
            "٣",
            "00000019456",
        ] {
            assert_eq!(digits::<u64>(refused), None, "{refused:?}");
        }
        // Ten digits that do not fit the type.
        assert_eq!(digits::<u32>("4294967296"), None);
    }

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn the_session_variables_pick_a_preset_and_adjust_it() -> Result<(), AuthError> {
        use sdk_auth_core::SessionPreset;
        assert!(session_settings(&env(&[]))?.is_none());
        let aal2 = session_settings(&env(&[(SESSION_PRESET_ENV, "aal2")]))?
            .ok_or_else(|| misconfigured("none"))?;
        assert_eq!(aal2.session_preset, SessionPreset::Aal2);
        assert_eq!(aal2.session_ttl, chrono::Duration::hours(12));
        assert_eq!(aal2.remember_me_ttl, aal2.session_ttl);
        assert_eq!(
            aal2.session_idle_timeout,
            Some(chrono::Duration::minutes(30))
        );
        assert!(aal2.validate().is_ok());
        // A session time without remember-me moves the remember-me one with it.
        let shorter = session_settings(&env(&[
            (SESSION_PRESET_ENV, "aal3"),
            (SESSION_TTL_ENV, "3600"),
        ]))?
        .ok_or_else(|| misconfigured("none"))?;
        assert_eq!(shorter.remember_me_ttl, chrono::Duration::hours(1));
        assert!(shorter.validate().is_ok());
        // `custom` with idle 0 is the 0.9 behaviour.
        let custom = session_settings(&env(&[
            (SESSION_PRESET_ENV, "custom"),
            (SESSION_IDLE_TIMEOUT_ENV, "0"),
        ]))?
        .ok_or_else(|| misconfigured("none"))?;
        assert_eq!(custom.session_idle_timeout, None);
        assert!(custom.validate().is_ok());
        Ok(())
    }

    #[test]
    fn a_session_variable_out_of_range_names_itself_and_never_its_value() {
        let refused = |pairs: &[(&str, &str)]| -> Option<String> {
            let settings = match session_settings(&env(pairs)) {
                Err(error) => return Some(error.to_string()),
                Ok(settings) => settings,
            };
            settings?.validate().err().map(|error| error.to_string())
        };
        for (pairs, name) in [
            (
                vec![(SESSION_PRESET_ENV, "aal4")],
                "SDK_AUTH_SESSION_PRESET",
            ),
            (
                vec![
                    (SESSION_PRESET_ENV, "aal2"),
                    (SESSION_REMEMBER_ME_TTL_ENV, "86400"),
                ],
                "SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS",
            ),
            (
                vec![(SESSION_PRESET_ENV, "aal2"), (SESSION_TTL_ENV, "86401")],
                "SDK_AUTH_SESSION_TTL_SECONDS",
            ),
            (
                vec![
                    (SESSION_PRESET_ENV, "aal3"),
                    (SESSION_IDLE_TIMEOUT_ENV, "901"),
                ],
                "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS",
            ),
            (
                vec![
                    (SESSION_PRESET_ENV, "aal1"),
                    (SESSION_IDLE_TIMEOUT_ENV, "0"),
                ],
                "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS",
            ),
            (
                vec![
                    (SESSION_PRESET_ENV, "aal3"),
                    (SESSION_ACCESS_TTL_ENV, "301"),
                ],
                "SDK_AUTH_SESSION_ACCESS_TTL_SECONDS",
            ),
            (
                vec![(SESSION_TOUCH_INTERVAL_ENV, "901")],
                "SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS",
            ),
            (
                vec![(SESSION_TTL_ENV, "12x")],
                "SDK_AUTH_SESSION_TTL_SECONDS",
            ),
        ] {
            let message = refused(&pairs);
            let message = message.unwrap_or_default();
            assert!(message.contains(name), "{pairs:?}: {message}");
            for (_, value) in &pairs {
                if value.len() > 3 && value.bytes().all(|byte| byte.is_ascii_digit()) {
                    assert!(!message.contains(value), "{pairs:?}: {message}");
                }
            }
        }
        // The edges themselves pass.
        assert!(
            refused(&[
                (SESSION_PRESET_ENV, "aal2"),
                (SESSION_TTL_ENV, "86400"),
                (SESSION_IDLE_TIMEOUT_ENV, "3600")
            ])
            .is_none()
        );
        assert!(
            refused(&[
                (SESSION_PRESET_ENV, "aal3"),
                (SESSION_IDLE_TIMEOUT_ENV, "900"),
                (SESSION_ACCESS_TTL_ENV, "300")
            ])
            .is_none()
        );
    }

    #[test]
    fn whole_numbers_are_ascii_digits_only() {
        assert_eq!(digits::<u32>("19456"), Some(19_456));
        assert_eq!(digits::<u32>("0000019456"), Some(19_456));
        for text in [
            "+7168",
            "-1",
            " 7168",
            "7168 ",
            "7_168",
            "7e3",
            "0x10",
            "",
            "00000019456",
            "\u{662}",
            "4294967296",
        ] {
            assert_eq!(digits::<u32>(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_signed_or_padded_argon2_number_is_refused() {
        let with = |memory: &str| {
            let source = env(&[
                (ARGON2_MEMORY_KIB_ENV, memory),
                (ARGON2_ITERATIONS_ENV, "2"),
                (ARGON2_PARALLELISM_ENV, "1"),
            ]);
            argon2_settings(&source)
        };
        assert!(with("19456").is_ok());
        for memory in ["+19456", "00000019456", "19_456"] {
            assert!(with(memory).is_err(), "{memory}");
        }
    }

    #[test]
    fn argon2_cost_is_all_three_variables_or_none() -> Result<(), AuthError> {
        assert_eq!(argon2_settings(&env(&[]))?, None);
        let settings = argon2_settings(&env(&[
            (ARGON2_MEMORY_KIB_ENV, " 7168 "),
            (ARGON2_ITERATIONS_ENV, "5"),
            (ARGON2_PARALLELISM_ENV, "1"),
        ]))?
        .ok_or_else(|| misconfigured("expected settings"))?;
        assert_eq!(
            (
                settings.memory_kib,
                settings.iterations,
                settings.parallelism
            ),
            (7_168, 5, 1)
        );
        let all = [
            (ARGON2_MEMORY_KIB_ENV, "19456"),
            (ARGON2_ITERATIONS_ENV, "2"),
            (ARGON2_PARALLELISM_ENV, "1"),
        ];
        for skipped in 0..all.len() {
            let partial: Vec<_> = all
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != skipped)
                .map(|(_, pair)| *pair)
                .collect();
            assert!(
                argon2_settings(&env(&partial)).is_err(),
                "without {skipped}"
            );
            assert!(argon2_settings(&env(&partial[..1])).is_err());
        }
        for garbage in ["twelve", "-1", "1.5", "4294967296"] {
            let bad = [
                (ARGON2_MEMORY_KIB_ENV, garbage),
                (ARGON2_ITERATIONS_ENV, "2"),
                (ARGON2_PARALLELISM_ENV, "1"),
            ];
            assert!(argon2_settings(&env(&bad)).is_err(), "{garbage}");
        }
        Ok(())
    }

    /// The shared vectors of `security/conformance/argon2-floor.json`, through the
    /// environment variables.
    #[test]
    fn the_shared_argon2_vectors_hold_for_the_environment() -> Result<(), Box<dyn std::error::Error>>
    {
        #[derive(serde::Deserialize)]
        struct Vector {
            name: String,
            memory_kib: u32,
            iterations: u32,
            parallelism: u32,
            accepted: bool,
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../security/conformance/argon2-floor.json"
        );
        let vectors: Vec<Vector> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
        assert!(!vectors.is_empty());
        for vector in &vectors {
            let (memory, iterations, parallelism) = (
                vector.memory_kib.to_string(),
                vector.iterations.to_string(),
                vector.parallelism.to_string(),
            );
            let result = argon2_settings(&env(&[
                (ARGON2_MEMORY_KIB_ENV, memory.as_str()),
                (ARGON2_ITERATIONS_ENV, iterations.as_str()),
                (ARGON2_PARALLELISM_ENV, parallelism.as_str()),
            ]));
            assert_eq!(result.is_ok(), vector.accepted, "{}", vector.name);
            if let Err(error) = result {
                assert_eq!(error.code(), ErrorCode::Misconfigured, "{}", vector.name);
            }
        }
        Ok(())
    }

    #[test]
    fn store_is_inferred_and_never_memory_by_default() -> Result<(), AuthError> {
        assert_eq!(
            store_kind(&env(&[(POSTGRES_URL_ENV, "postgres://db")]))?,
            StoreKind::Postgres
        );
        assert_eq!(
            store_kind(&env(&[(SQLITE_PATH_ENV, "auth.db")]))?,
            StoreKind::Sqlite
        );
        assert_eq!(
            store_kind(&env(&[(STORE_ENV, "memory")]))?,
            StoreKind::Memory
        );
        assert!(store_kind(&env(&[])).is_err());
        assert!(
            store_kind(&env(&[
                (POSTGRES_URL_ENV, "postgres://db"),
                (SQLITE_PATH_ENV, "auth.db")
            ]))
            .is_err()
        );
        assert!(store_kind(&env(&[(STORE_ENV, "memory"), (SQLITE_PATH_ENV, "auth.db")])).is_err());
        assert!(store_kind(&env(&[(STORE_ENV, "mysql")])).is_err());
        Ok(())
    }

    #[test]
    fn secrets_come_from_the_variable_or_a_file_but_not_both() -> Result<(), AuthError> {
        let path = std::env::temp_dir().join(format!("sdk-auth-env-{}", uuid_like()));
        std::fs::write(&path, format!("{KEY}\n")).map_err(|_| misconfigured("test"))?;
        let file_name = path.to_string_lossy().into_owned();

        let from_file = env(&[("SDK_AUTH_VAULT_KEY_B64_FILE", file_name.as_str())]);
        assert_eq!(
            secret_var(&from_file, keys::VAULT_KEY_ENV)?
                .as_deref()
                .map(String::as_str),
            Some(KEY)
        );
        let both = env(&[
            ("SDK_AUTH_VAULT_KEY_B64", KEY),
            ("SDK_AUTH_VAULT_KEY_B64_FILE", file_name.as_str()),
        ]);
        assert!(secret_var(&both, keys::VAULT_KEY_ENV).is_err());
        let missing = env(&[("SDK_AUTH_VAULT_KEY_B64_FILE", "does/not/exist")]);
        assert!(secret_var(&missing, keys::VAULT_KEY_ENV).is_err());
        assert!(
            secret_var(
                &env(&[("SDK_AUTH_VAULT_KEY_B64", "  ")]),
                keys::VAULT_KEY_ENV
            )?
            .is_none()
        );
        let _removed = std::fs::remove_file(path);
        Ok(())
    }

    /// The vault key read through `SDK_AUTH_VAULT_KEY_B64_FILE=path`.
    fn vault_key_file(path: &str) -> Result<Option<Zeroizing<String>>, AuthError> {
        secret_var(
            &env(&[("SDK_AUTH_VAULT_KEY_B64_FILE", path)]),
            keys::VAULT_KEY_ENV,
        )
    }

    /// The `MISCONFIGURED` message for `path`, or `None` when it is accepted.
    fn vault_key_file_refusal(path: &str) -> Option<String> {
        vault_key_file(path).err().map(|error| {
            assert_eq!(error.code(), ErrorCode::Misconfigured);
            error.message().to_owned()
        })
    }

    #[test]
    fn a_secret_file_is_a_regular_file_of_at_most_64_kib() -> Result<(), AuthError> {
        let path = std::env::temp_dir().join(format!("sdk-auth-env-size-{}", uuid_like()));
        let name = path.to_string_lossy().into_owned();
        let write =
            |content: &[u8]| std::fs::write(&path, content).map_err(|_| misconfigured("test"));

        // Exactly 64 KiB: the key, then blanks the trim removes.
        let mut content = format!("{KEY}\n").into_bytes();
        content.resize(64 * 1024, b' ');
        write(&content)?;
        assert_eq!(
            vault_key_file(&name)?.as_deref().map(String::as_str),
            Some(KEY)
        );
        content.push(b' ');
        write(&content)?;
        assert_eq!(
            vault_key_file_refusal(&name).as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file is larger than 64 KiB")
        );
        write(&vec![b'A'; 1024 * 1024])?;
        assert_eq!(
            vault_key_file_refusal(&name).as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file is larger than 64 KiB")
        );
        write(b" \n\t")?;
        assert_eq!(
            vault_key_file_refusal(&name).as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file is empty")
        );
        write(&[0xff, 0xfe, b'A'])?;
        assert_eq!(
            vault_key_file_refusal(&name).as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file cannot be read")
        );
        let _removed = std::fs::remove_file(&path);

        let directory = std::env::temp_dir();
        assert_eq!(
            vault_key_file_refusal(&directory.to_string_lossy()).as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file is not a regular file")
        );
        assert_eq!(
            vault_key_file_refusal("does/not/exist").as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file cannot be read")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_device_a_fifo_and_a_link_are_judged_by_the_open_handle() -> Result<(), AuthError> {
        let harness = |_| misconfigured("test harness failed");
        // `/dev/zero` never ends: refused without a read.
        assert_eq!(
            vault_key_file_refusal("/dev/zero").as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file is not a regular file")
        );

        // A FIFO with no writer: a blocking open would hang startup.
        let fifo = std::env::temp_dir().join(format!("sdk-auth-env-fifo-{}", uuid_like()));
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map_err(harness)?;
        assert!(made.success(), "mkfifo failed");
        let fifo_name = fifo.to_string_lossy().into_owned();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _sent = sender.send(vault_key_file_refusal(&fifo_name));
        });
        let outcome = receiver.recv_timeout(std::time::Duration::from_secs(5));
        let _removed = std::fs::remove_file(&fifo);
        assert_eq!(
            outcome.ok().flatten().as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file is not a regular file")
        );

        // A link to a regular file, as Kubernetes mounts a secret, is followed.
        let target = std::env::temp_dir().join(format!("sdk-auth-env-target-{}", uuid_like()));
        let link = std::env::temp_dir().join(format!("sdk-auth-env-link-{}", uuid_like()));
        std::fs::write(&target, format!("{KEY}\n")).map_err(harness)?;
        std::os::unix::fs::symlink(&target, &link).map_err(harness)?;
        let read = vault_key_file(&link.to_string_lossy());
        let _removed = std::fs::remove_file(&link);
        let _removed = std::fs::remove_file(&target);
        assert_eq!(read?.as_deref().map(String::as_str), Some(KEY));
        Ok(())
    }

    /// A named pipe opens like a file and reports itself as one, and a read
    /// from a server that never writes would hang startup: the handle's type
    /// refuses it at once.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_named_pipe_is_not_a_regular_file() -> Result<(), AuthError> {
        use tokio::net::windows::named_pipe::ServerOptions;

        let name = format!(r"\\.\pipe\sdk-auth-env-pipe-{}", uuid_like());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .map_err(|_| misconfigured("test harness failed"))?;
        // Takes the client and never writes.
        let serve = tokio::spawn(async move {
            let _connected = server.connect().await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            drop(server);
        });
        let (sender, receiver) = std::sync::mpsc::channel();
        let path = name.clone();
        std::thread::spawn(move || {
            let _sent = sender.send(vault_key_file_refusal(&path));
        });
        let outcome = tokio::task::spawn_blocking(move || {
            receiver.recv_timeout(std::time::Duration::from_secs(5))
        })
        .await
        .map_err(|_| misconfigured("test harness failed"))?;
        serve.abort();
        assert_eq!(
            outcome.ok().flatten().as_deref(),
            Some("SDK_AUTH_VAULT_KEY_B64_FILE: an SDK-Auth secret file is not a regular file")
        );
        Ok(())
    }

    #[test]
    fn session_floor_is_rfc3339_and_not_far_ahead() -> Result<(), AuthError> {
        use chrono::TimeZone as _;
        let now = chrono::Utc
            .with_ymd_and_hms(2026, 12, 8, 10, 0, 0)
            .single()
            .ok_or_else(|| misconfigured("test clock"))?;
        let floor = |value: &str| session_floor(&env(&[(SESSION_ISSUED_AFTER_ENV, value)]), now);

        assert_eq!(session_floor(&env(&[]), now)?, None);
        assert_eq!(
            session_floor(&env(&[(SESSION_ISSUED_AFTER_ENV, " ")]), now)?,
            None
        );
        assert_eq!(
            floor("2026-12-08T09:00:00Z")?,
            Some(now - chrono::Duration::hours(1))
        );
        assert_eq!(floor("2026-12-08T07:00:00-03:00")?, Some(now));
        assert_eq!(
            floor("2026-12-08T10:05:00Z")?,
            Some(now + chrono::Duration::minutes(5))
        );
        for value in [
            "2026-12-08T10:05:01Z",
            "2027-01-01T00:00:00Z",
            "2026-12-08T10:00:00",
            "2026-12-08",
            "yesterday",
        ] {
            let error = floor(value).err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::Misconfigured)
            );
            let message = error.as_ref().map(AuthError::message).unwrap_or_default();
            assert!(message.contains(SESSION_ISSUED_AFTER_ENV), "{message}");
            assert!(!message.contains(value), "{message}");
        }
        Ok(())
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn hashing_limits_are_bounded_and_never_echo_the_value() {
        let message = |pairs: &[(&str, &str)]| {
            with_hashing(AuthKitBuilder::default(), &env(pairs))
                .err()
                .map(|error| (error.code(), error.message().to_owned()))
        };
        for (name, value) in [
            (MAX_CONCURRENT_HASHES_ENV, "0"),
            (MAX_CONCURRENT_HASHES_ENV, "257"),
            (MAX_CONCURRENT_HASHES_ENV, "-1"),
            (MAX_CONCURRENT_HASHES_ENV, "eight"),
            (HASH_QUEUE_TIMEOUT_MS_ENV, "99"),
            (HASH_QUEUE_TIMEOUT_MS_ENV, "30001"),
            (HASH_QUEUE_TIMEOUT_MS_ENV, "2s"),
            (LOGIN_FAILURE_FLOOR_MS_ENV, "5001"),
            (LOGIN_FAILURE_FLOOR_MS_ENV, "-1"),
        ] {
            let (code, text) =
                message(&[(name, value)]).unwrap_or((ErrorCode::Internal, String::new()));
            assert_eq!(code, ErrorCode::Misconfigured, "{name}={value}");
            assert!(text.contains(name), "{text}");
            assert!(!text.contains(value), "{text}");
        }
        for pairs in [
            &[][..],
            &[
                (MAX_CONCURRENT_HASHES_ENV, "1"),
                (HASH_QUEUE_TIMEOUT_MS_ENV, "100"),
                (LOGIN_FAILURE_FLOOR_MS_ENV, "0"),
            ][..],
            &[
                (MAX_CONCURRENT_HASHES_ENV, "256"),
                (HASH_QUEUE_TIMEOUT_MS_ENV, "30000"),
                (LOGIN_FAILURE_FLOOR_MS_ENV, "5000"),
            ][..],
            &[(MAX_CONCURRENT_HASHES_ENV, " 4 ")][..],
        ] {
            assert!(message(pairs).is_none(), "{pairs:?}");
        }
    }

    #[cfg(not(feature = "tokio"))]
    #[test]
    fn hashing_limits_need_the_tokio_feature() {
        for name in [MAX_CONCURRENT_HASHES_ENV, LOGIN_FAILURE_FLOOR_MS_ENV] {
            assert!(with_hashing(AuthKitBuilder::default(), &env(&[(name, "4")])).is_err());
        }
    }

    #[tokio::test]
    async fn the_failure_limit_is_10_to_100_and_needs_an_active_root() {
        let read = |value| {
            login_max_consecutive_failures(&env(&[(LOGIN_MAX_CONSECUTIVE_FAILURES_ENV, value)]))
        };
        for (value, limit) in [("0", 0), ("10", 10), ("100", 100)] {
            assert!(read(value).is_ok_and(|read| read == Some(limit)), "{value}");
        }
        for value in ["1", "9", "101", "-1", "ten"] {
            assert!(read(value).is_err(), "{value}");
        }
        assert!(login_max_consecutive_failures(&env(&[])).is_ok_and(|limit| limit.is_none()));

        let vault = sdk_auth_types::SecretBytes::new(vec![5; 32]);
        let vault = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            vault.expose_secret(),
        );
        let root = |active| {
            RootKeyring::published_test_keyring(active, None)
                .ok()
                .map(Arc::new)
        };
        for (limit, keyring, built) in [
            ("100", root(sdk_auth_crypto::Generation::new(1)), true),
            ("100", root(None), false),
            ("100", None, false),
            ("0", None, true),
        ] {
            let source = env(&[
                ("SDK_AUTH_STORE", "memory"),
                ("SDK_AUTH_BREACH_CHECK", "off"),
                (keys::VAULT_KEY_ENV, &vault),
                (LOGIN_MAX_CONSECUTIVE_FAILURES_ENV, limit),
            ]);
            let kit = async {
                AuthKitBuilder::from_env_source_with(&source, keyring)
                    .await?
                    .build()
                    .await
            };
            assert_eq!(kit.await.is_ok(), built, "{limit}");
        }
    }

    #[test]
    fn flags_accept_only_explicit_values() {
        assert!(matches!(flag(&env(&[("F", "1")]), "F"), Ok(true)));
        assert!(matches!(flag(&env(&[]), "F"), Ok(false)));
        assert!(flag(&env(&[("F", "yes")]), "F").is_err());
    }

    fn uuid_like() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        format!("{nanos}-{}", std::process::id())
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn builds_a_memory_kit_and_requires_the_vault_key() -> Result<(), AuthError> {
        let kit = AuthKitBuilder::from_env_source(&env(&[
            (STORE_ENV, "memory"),
            (keys::VAULT_KEY_ENV, KEY),
        ]))
        .await?
        .build()
        .await;
        assert!(kit?.health_check().await.is_ok());
        assert!(
            AuthKitBuilder::from_env_source(&env(&[(STORE_ENV, "memory")]))
                .await
                .is_err()
        );
        let mismatched_redis = AuthKitBuilder::from_env_source(&env(&[
            (STORE_ENV, "memory"),
            (keys::VAULT_KEY_ENV, KEY),
            (REDIS_URL_ENV, "redis://127.0.0.1:6380"),
        ]))
        .await;
        assert!(mismatched_redis.is_err());
        Ok(())
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn the_password_policy_comes_from_the_environment() -> Result<(), AuthError> {
        use crate::{PasswordRejectedReason, RealmId, SecretString};

        let kit = |pairs: &[(&str, &str)]| {
            let mut vars = env(&[(STORE_ENV, "memory"), (keys::VAULT_KEY_ENV, KEY)]);
            vars.extend(env(pairs));
            async move { AuthKitBuilder::from_env_source(&vars).await?.build().await }
        };
        let realm = RealmId::new();
        let reason = |kit: &AuthKit, password: &str| {
            kit.recovery()
                .check_password(realm, None, &SecretString::new(password))
                .err()
                .and_then(|error| error.password_rejected_reason())
        };

        let default = kit(&[]).await?;
        assert_eq!(
            reason(&default, "Vq3-mZt9-Hw"),
            Some(PasswordRejectedReason::TooShort)
        );
        assert_eq!(reason(&default, "Orbit-2024!!"), None);
        let configured = kit(&[
            (PASSWORD_MIN_LENGTH_ENV, " 8 "),
            (PASSWORD_CONTEXT_WORDS_ENV, " Orbit , ,Nimbus Labs"),
            (APP_NAME_ENV, "Acme Cloud"),
        ])
        .await?;
        assert_eq!(reason(&configured, "Vq3-mZt9"), None);
        for password in ["Orbit-2024!!", "nimbus_labs99", "ACME-CLOUD-7"] {
            assert_eq!(
                reason(&configured, password),
                Some(PasswordRejectedReason::Context),
                "{password}"
            );
        }

        let too_many = vec!["word"; 101].join(",");
        for (name, value) in [
            (PASSWORD_MIN_LENGTH_ENV, "7"),
            (PASSWORD_MIN_LENGTH_ENV, "65"),
            (PASSWORD_MIN_LENGTH_ENV, "-1"),
            (PASSWORD_MIN_LENGTH_ENV, "twelve"),
            (PASSWORD_CONTEXT_WORDS_ENV, "ab"),
            (PASSWORD_CONTEXT_WORDS_ENV, too_many.as_str()),
        ] {
            let error = kit(&[(name, value)]).await.err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::Misconfigured),
                "{name}={value}"
            );
            let message = error.as_ref().map(AuthError::message).unwrap_or_default();
            assert!(message.contains(name), "{message}");
            assert!(!message.contains(value), "{message}");
        }
        Ok(())
    }

    /// `require_change` unless named otherwise, `off` when nothing looks
    /// passwords up, and a named policy with nothing to run it refused.
    #[test]
    fn the_compromised_password_policy_needs_the_breach_check() {
        use sdk_auth_core::CompromisedPasswordPolicy as Policy;
        let policy = |pairs: &[(&str, &str)]| compromised_password(&env(pairs));
        let looked_up = cfg!(feature = "breach-check");
        let default = if looked_up {
            Policy::RequireChange
        } else {
            Policy::Off
        };
        assert_eq!(policy(&[]), Ok(default));
        assert_eq!(
            policy(&[(COMPROMISED_PASSWORD_ENV, "off")]),
            Ok(Policy::Off)
        );
        assert_eq!(policy(&[(BREACH_CHECK_ENV, "off")]), Ok(Policy::Off));
        for named in ["require_change", "flag"] {
            let expected = if looked_up {
                Ok(if named == "flag" {
                    Policy::Flag
                } else {
                    Policy::RequireChange
                })
            } else {
                Err(ErrorCode::Misconfigured)
            };
            assert_eq!(
                policy(&[(COMPROMISED_PASSWORD_ENV, named)]).map_err(|error| error.code()),
                expected,
                "{named}"
            );
            assert_eq!(
                policy(&[(BREACH_CHECK_ENV, "off"), (COMPROMISED_PASSWORD_ENV, named)])
                    .map_err(|error| error.code()),
                Err(ErrorCode::Misconfigured),
                "{named} with the breach check off"
            );
        }
        for wrong in ["on", "FLAG", "require-change"] {
            assert_eq!(
                policy(&[(COMPROMISED_PASSWORD_ENV, wrong)]).map_err(|error| error.code()),
                Err(ErrorCode::Misconfigured),
                "{wrong}"
            );
        }
    }

    #[cfg(all(feature = "breach-check", feature = "memory"))]
    #[tokio::test]
    async fn the_breach_check_is_on_by_default_and_bounded() -> Result<(), AuthError> {
        let kit = |pairs: &[(&str, &str)]| {
            let mut vars = env(&[(STORE_ENV, "memory"), (keys::VAULT_KEY_ENV, KEY)]);
            vars.extend(env(pairs));
            async move { AuthKitBuilder::from_env_source(&vars).await?.build().await }
        };
        let checks = |kit: &AuthKit| kit.recovery().breach_check_counts().is_some();
        assert!(checks(&kit(&[]).await?));
        assert!(checks(&kit(&[(BREACH_CHECK_ENV, "strict")]).await?));
        assert!(checks(
            &kit(&[
                (BREACH_CHECK_URL_ENV, "http://127.0.0.1:8080/range/"),
                (BREACH_CHECK_INSECURE_LOCALHOST_ENV, "1"),
                (BREACH_CHECK_TIMEOUT_MS_ENV, "500"),
                (BREACH_CHECK_MIN_COUNT_ENV, "1000"),
            ])
            .await?
        ));
        // The sign-in stage takes a policy and a recheck period.
        assert!(checks(
            &kit(&[
                (COMPROMISED_PASSWORD_ENV, "flag"),
                (BREACH_RECHECK_DAYS_ENV, "90"),
            ])
            .await?
        ));
        assert!(checks(
            &kit(&[
                (COMPROMISED_PASSWORD_ENV, "off"),
                (BREACH_RECHECK_DAYS_ENV, "1"),
            ])
            .await?
        ));
        // `off` makes no lookup and ignores the rest.
        assert!(!checks(
            &kit(&[
                (BREACH_CHECK_ENV, "off"),
                (BREACH_CHECK_TIMEOUT_MS_ENV, "1"),
            ])
            .await?
        ));

        let secret_url = "https://user:hunter2@mirror.internal.example/range/";
        for (name, value) in [
            (BREACH_CHECK_ENV, "on"),
            (BREACH_CHECK_TIMEOUT_MS_ENV, "499"),
            (BREACH_CHECK_TIMEOUT_MS_ENV, "5001"),
            (BREACH_CHECK_TIMEOUT_MS_ENV, "1.5s"),
            (BREACH_CHECK_MIN_COUNT_ENV, "0"),
            (BREACH_CHECK_MIN_COUNT_ENV, "1001"),
            (BREACH_CHECK_URL_ENV, secret_url),
            (
                BREACH_CHECK_URL_ENV,
                "http://mirror.internal.example/range/",
            ),
            (BREACH_CHECK_URL_ENV, "https://169.254.169.254/range/"),
            (COMPROMISED_PASSWORD_ENV, "on"),
            (COMPROMISED_PASSWORD_ENV, "Require_Change"),
            (BREACH_RECHECK_DAYS_ENV, "0"),
            (BREACH_RECHECK_DAYS_ENV, "91"),
            (BREACH_RECHECK_DAYS_ENV, "30d"),
            (BREACH_RECHECK_DAYS_ENV, "+30"),
        ] {
            let error = kit(&[(name, value)]).await.err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::Misconfigured),
                "{name}={value}"
            );
            let message = error.as_ref().map(AuthError::message).unwrap_or_default();
            assert!(message.contains(name), "{message}");
            assert!(
                !message.contains("hunter2") && !message.contains("internal"),
                "{message}"
            );
        }
        Ok(())
    }

    #[cfg(not(feature = "breach-check"))]
    #[test]
    fn the_breach_check_needs_its_feature() {
        let result = |pairs: &[(&str, &str)]| {
            with_breach_check(AuthKitBuilder::default(), &env(pairs)).map(|_| ())
        };
        assert!(result(&[]).is_ok());
        assert!(result(&[(BREACH_CHECK_ENV, "off")]).is_ok());
        for pairs in [
            &[(BREACH_CHECK_ENV, "api")][..],
            &[(BREACH_CHECK_ENV, "strict")][..],
            &[(
                BREACH_CHECK_URL_ENV,
                "https://mirror.internal.example/range/",
            )][..],
            &[(BREACH_CHECK_MIN_COUNT_ENV, "3")][..],
        ] {
            assert_eq!(
                result(pairs).err().map(|error| error.code()),
                Some(ErrorCode::Misconfigured),
                "{pairs:?}"
            );
        }
    }
}
