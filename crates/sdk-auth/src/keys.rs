//! Loading host-owned key material.
//!
//! The SDK never stores these keys. Load them from a secret manager or the
//! process environment at startup; never from the database the keys protect.
//!
//! | Variable | Content |
//! |---|---|
//! | `SDK_AUTH_VAULT_KEY_B64` | 32-byte vault key, standard or URL-safe base64 |
//! | `SDK_AUTH_VAULT_KEY_ID` | key identifier, default `auth-v1` |
//! | `SDK_AUTH_EMAIL_OTP_KEY_B64` | 32-byte email-OTP pepper (feature `email-otp`) |
//!
//! Or one root key, from which [`keyring_from_env`] derives a key per purpose:
//!
//! | Variable | Content |
//! |---|---|
//! | `SDK_AUTH_ROOT_KEY_B64` | 32-byte root key |
//! | `SDK_AUTH_ROOT_KEY_GENERATION` | its number, 1 to 32767 |
//! | `SDK_AUTH_ROOT_KEY_STATE` | `active` (default) or `standby` |
//! | `SDK_AUTH_KEYRING` | several generations as a JSON document, instead of the three above |
//!
//! Generate a key with `openssl rand -base64 32`.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use sdk_auth_crypto::VaultKey;
pub use sdk_auth_crypto::{Generation, KeyState, Purpose, RootKeyring};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::SecretBytes;
use zeroize::Zeroizing;

use crate::env::{EnvSource, digits, plain_var, secret_var};

/// Default identifier for the first vault key.
pub const DEFAULT_VAULT_KEY_ID: &str = "auth-v1";

/// Environment variable holding the base64 vault key.
pub const VAULT_KEY_ENV: &str = "SDK_AUTH_VAULT_KEY_B64";

/// Environment variable holding the vault key identifier.
pub const VAULT_KEY_ID_ENV: &str = "SDK_AUTH_VAULT_KEY_ID";

/// Environment variable holding the base64 email-OTP pepper.
pub const EMAIL_OTP_KEY_ENV: &str = "SDK_AUTH_EMAIL_OTP_KEY_B64";

/// Environment variable holding one base64 root key.
pub const ROOT_KEY_ENV: &str = "SDK_AUTH_ROOT_KEY_B64";

/// Environment variable holding the generation of that root key.
pub const ROOT_KEY_GENERATION_ENV: &str = "SDK_AUTH_ROOT_KEY_GENERATION";

/// Environment variable holding its state, `active` or `standby`.
pub const ROOT_KEY_STATE_ENV: &str = "SDK_AUTH_ROOT_KEY_STATE";

/// Environment variable holding a keyring document
/// ([`RootKeyring::from_json`]), usually through its `_FILE` form.
pub const KEYRING_ENV: &str = "SDK_AUTH_KEYRING";

const KEY_BYTES: usize = 32;

/// Decodes a 32-byte secret from standard or URL-safe base64.
pub fn secret_from_base64(encoded: &str) -> Result<SecretBytes, AuthError> {
    let trimmed = encoded.trim();
    // Rejected material is wiped when `decoded` drops.
    let mut decoded = Zeroizing::new(
        STANDARD
            .decode(trimmed)
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
            .map_err(|_| invalid_key())?,
    );
    if decoded.len() != KEY_BYTES {
        return Err(invalid_key());
    }
    Ok(SecretBytes::new(std::mem::take(&mut *decoded)))
}

/// Builds a vault key from an identifier and base64 material.
pub fn vault_key_from_base64(id: &str, encoded: &str) -> Result<VaultKey, AuthError> {
    VaultKey::new(id, secret_from_base64(encoded)?)
}

/// Reads the active vault key from `SDK_AUTH_VAULT_KEY_B64` and
/// `SDK_AUTH_VAULT_KEY_ID` (default `auth-v1`).
///
/// It never reads a root key. A deployment that has one uses
/// `AuthKitBuilder::from_env`, or passes [`keyring_from_env`] to
/// `AuthKitBuilder::keyring` next to this key.
pub fn vault_key_from_env() -> Result<VaultKey, AuthError> {
    let encoded = Zeroizing::new(required_env(VAULT_KEY_ENV)?);
    let id = std::env::var(VAULT_KEY_ID_ENV).unwrap_or_else(|_| DEFAULT_VAULT_KEY_ID.to_owned());
    vault_key_from_base64(&id, &encoded)
}

/// Reads the email-OTP pepper from `SDK_AUTH_EMAIL_OTP_KEY_B64`. Like
/// [`vault_key_from_env`], it never reads a root key.
pub fn email_otp_key_from_env() -> Result<SecretBytes, AuthError> {
    let encoded = Zeroizing::new(required_env(EMAIL_OTP_KEY_ENV)?);
    secret_from_base64(&encoded)
}

/// Reads the root keyring: one root key from `SDK_AUTH_ROOT_KEY_B64`, or the
/// document in `SDK_AUTH_KEYRING`. `None` when neither is set, and the
/// per-purpose variables hold every key.
///
/// Call it once when the process starts and share the result: a second read
/// during a rotation could return another generation. It logs the
/// generations with a check value of each, never a key; without a root it
/// logs that the per-purpose variables are deprecated.
pub fn keyring_from_env(env: &dyn EnvSource) -> Result<Option<Arc<RootKeyring>>, AuthError> {
    let root = secret_var(env, ROOT_KEY_ENV)?;
    let document = secret_var(env, KEYRING_ENV)?;
    let generation = plain_var(env, ROOT_KEY_GENERATION_ENV);
    let state = plain_var(env, ROOT_KEY_STATE_ENV);
    if root.is_none() && (generation.is_some() || state.is_some()) {
        return Err(misconfigured(
            "SDK_AUTH_ROOT_KEY_GENERATION and SDK_AUTH_ROOT_KEY_STATE need SDK_AUTH_ROOT_KEY_B64",
        ));
    }
    let (source, keyring) = match (root, document) {
        (Some(_), Some(_)) => {
            return Err(misconfigured(
                "SDK_AUTH_ROOT_KEY_B64 and SDK_AUTH_KEYRING are both set",
            ));
        }
        (None, None) => {
            tracing::warn!(
                "no root key configured; per-purpose key variables are deprecated (ADR 0021)"
            );
            return Ok(None);
        }
        (Some(root), None) => {
            let generation = generation.ok_or_else(|| {
                misconfigured("SDK_AUTH_ROOT_KEY_GENERATION is required with SDK_AUTH_ROOT_KEY_B64")
            })?;
            let generation = digits(&generation)
                .and_then(Generation::new)
                .ok_or_else(|| misconfigured("SDK_AUTH_ROOT_KEY_GENERATION must be 1 to 32767"))?;
            let state = match state.as_deref() {
                None | Some("active") => KeyState::Active,
                Some("standby") => KeyState::Standby,
                Some(_) => {
                    return Err(misconfigured(
                        "SDK_AUTH_ROOT_KEY_STATE must be active or standby",
                    ));
                }
            };
            let material = decode(ROOT_KEY_ENV, &root)?;
            let keyring = RootKeyring::from_root(material.expose_secret(), generation, state)
                .map_err(|error| naming(ROOT_KEY_ENV, &error))?;
            ("env", keyring)
        }
        (None, Some(document)) => (
            "file",
            RootKeyring::from_json(&document).map_err(|error| naming(KEYRING_ENV, &error))?,
        ),
    };
    let mut states = Vec::new();
    let mut checks = Vec::new();
    for (generation, state) in keyring.generations() {
        states.push(format!("{generation}:{}", state.as_str()));
        if let Some([a, b, c, d, ..]) = keyring.kcv(generation)? {
            checks.push(format!("{generation}:{a:02x}{b:02x}{c:02x}{d:02x}"));
        }
    }
    // Two instances that differ only here find different sessions and counters.
    let lookup = keyring
        .lookup()
        .map_or_else(|| "none".to_owned(), |generation| generation.to_string());
    tracing::info!(
        "keyring source={source} generations=[{}] lookup={lookup} kcv=[{}]",
        states.join(","),
        checks.join(",")
    );
    Ok(Some(Arc::new(keyring)))
}

/// The 32-byte key in the per-purpose variable `name`, if set. One that
/// equals a root key of `keyring` is refused: it would undo the separation
/// the root exists for.
pub fn purpose_key(
    env: &dyn EnvSource,
    name: &str,
    keyring: Option<&RootKeyring>,
) -> Result<Option<SecretBytes>, AuthError> {
    let Some(encoded) = secret_var(env, name)? else {
        return Ok(None);
    };
    let key = decode(name, &encoded)?;
    if keyring.is_some_and(|keyring| keyring.matches(key.expose_secret())) {
        return Err(refused(name, "must differ from every root key"));
    }
    Ok(Some(key))
}

/// [`purpose_key`], or without one the key derived from the active root.
pub fn purpose_key_or_derived(
    env: &dyn EnvSource,
    name: &str,
    keyring: Option<&RootKeyring>,
    purpose: Purpose,
) -> Result<Option<SecretBytes>, AuthError> {
    match (purpose_key(env, name, keyring)?, keyring) {
        (None, Some(keyring)) => keyring.active_subkey(purpose),
        (key, _) => Ok(key),
    }
}

/// The refusal for a missing key variable that no active root replaces.
///
/// On standby it never suggests activating the root: that would start with
/// new keys and leave behind what the lost one sealed.
#[must_use]
pub fn key_required(name: &str, keyring: Option<&RootKeyring>, why: &str) -> AuthError {
    refused(
        name,
        &if keyring.is_some() {
            "is required while the root key is on standby; restore the key in use".to_owned()
        } else {
            format!("is required unless a root key is active ({ROOT_KEY_ENV}){why}")
        },
    )
}

/// [`purpose_key`] with the identifier in `id_name`, or `default_id` when
/// that one is unset.
pub fn purpose_vault_key(
    env: &dyn EnvSource,
    name: &str,
    id_name: &str,
    default_id: Option<&str>,
    keyring: Option<&RootKeyring>,
) -> Result<Option<VaultKey>, AuthError> {
    let Some(key) = purpose_key(env, name, keyring)? else {
        return Ok(None);
    };
    let id = plain_var(env, id_name)
        .or_else(|| default_id.map(str::to_owned))
        .ok_or_else(|| refused(id_name, &format!("is required with {name}")))?;
    // The material is 32 bytes by now, so a refusal is about the identifier.
    VaultKey::new(id, key)
        .map(Some)
        .map_err(|error| naming(id_name, &error))
}

/// Logs which per-purpose variables still win over the active root key.
pub fn log_overrides(
    env: &dyn EnvSource,
    keyring: Option<&RootKeyring>,
    variables: &[(&str, Purpose)],
) {
    if keyring.is_none_or(|keyring| keyring.active().is_none()) {
        return;
    }
    let is_set = |name: &str| {
        env.var(name)
            .map(Zeroizing::new)
            .is_some_and(|value| !value.trim().is_empty())
    };
    let set: Vec<String> = variables
        .iter()
        .filter(|(name, _)| is_set(name) || is_set(&format!("{name}_FILE")))
        .map(|(name, purpose)| format!("{name} ({})", purpose.label()))
        .collect();
    if !set.is_empty() {
        tracing::info!("keyring legacy overrides: {}", set.join(", "));
    }
}

/// Generates 32 random bytes from the operating system CSPRNG.
///
/// Use it for tests and throwaway development databases only: data sealed with
/// a key that is not persisted elsewhere (MFA seeds, idempotency receipts)
/// becomes unreadable after a restart.
#[must_use]
pub fn random_secret() -> SecretBytes {
    let mut bytes = vec![0_u8; KEY_BYTES];
    OsRng.fill_bytes(&mut bytes);
    SecretBytes::new(bytes)
}

/// Generates a random vault key with [`DEFAULT_VAULT_KEY_ID`]. Development only.
pub fn ephemeral_vault_key() -> Result<VaultKey, AuthError> {
    VaultKey::new(DEFAULT_VAULT_KEY_ID, random_secret())
}

/// Reads `name`, or the file named by `name_FILE`.
fn required_env(name: &str) -> Result<String, AuthError> {
    secret_var(&crate::env::ProcessEnv, name)?
        .map(|value| value.as_str().to_owned())
        .ok_or_else(|| {
            AuthError::new(
                ErrorCode::Misconfigured,
                "required SDK-Auth key variable is missing",
                false,
            )
        })
}

fn misconfigured(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

/// `<name> <what>`: names the variable at fault, never its value.
fn refused(name: &str, what: &str) -> AuthError {
    AuthError::with_message(ErrorCode::Misconfigured, format!("{name} {what}"), false)
}

/// The fixed message of `error` after the variable it is about.
fn naming(name: &str, error: &AuthError) -> AuthError {
    AuthError::with_message(
        error.code(),
        format!("{name}: {}", error.message()),
        error.retryable(),
    )
}

fn decode(name: &str, encoded: &str) -> Result<SecretBytes, AuthError> {
    secret_from_base64(encoded).map_err(|_| refused(name, "must be base64 of 32 random bytes"))
}

fn invalid_key() -> AuthError {
    AuthError::new(
        ErrorCode::Misconfigured,
        "key material must be 32 bytes encoded as base64",
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_standard_and_url_safe_keys() -> Result<(), AuthError> {
        let raw = [7_u8; KEY_BYTES];
        let standard = STANDARD.encode(raw);
        let url = URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(secret_from_base64(&standard)?.expose_secret(), &raw);
        assert_eq!(secret_from_base64(&url)?.expose_secret(), &raw);
        assert_eq!(
            secret_from_base64(&format!("  {standard}\n"))?.expose_secret(),
            &raw
        );
        Ok(())
    }

    #[test]
    fn rejects_wrong_length_and_garbage() {
        assert!(secret_from_base64(&STANDARD.encode([1_u8; 16])).is_err());
        assert!(secret_from_base64("not base64 at all!").is_err());
        assert!(secret_from_base64("").is_err());
    }

    #[test]
    fn random_secrets_are_distinct_and_sized() {
        let first = random_secret();
        let second = random_secret();
        assert_eq!(first.len(), KEY_BYTES);
        assert_ne!(first.expose_secret(), second.expose_secret());
    }
}
