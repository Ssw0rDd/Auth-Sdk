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
//! Generate a key with `openssl rand -base64 32`.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use sdk_auth_crypto::VaultKey;
pub use sdk_auth_crypto::{Generation, KeyState, Purpose, RootKeyring};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::SecretBytes;
use zeroize::Zeroizing;

/// Default identifier for the first vault key.
pub const DEFAULT_VAULT_KEY_ID: &str = "auth-v1";

/// Environment variable holding the base64 vault key.
pub const VAULT_KEY_ENV: &str = "SDK_AUTH_VAULT_KEY_B64";

/// Environment variable holding the vault key identifier.
pub const VAULT_KEY_ID_ENV: &str = "SDK_AUTH_VAULT_KEY_ID";

/// Environment variable holding the base64 email-OTP pepper.
pub const EMAIL_OTP_KEY_ENV: &str = "SDK_AUTH_EMAIL_OTP_KEY_B64";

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
pub fn vault_key_from_env() -> Result<VaultKey, AuthError> {
    let encoded = Zeroizing::new(required_env(VAULT_KEY_ENV)?);
    let id = std::env::var(VAULT_KEY_ID_ENV).unwrap_or_else(|_| DEFAULT_VAULT_KEY_ID.to_owned());
    vault_key_from_base64(&id, &encoded)
}

/// Reads the email-OTP pepper from `SDK_AUTH_EMAIL_OTP_KEY_B64`.
pub fn email_otp_key_from_env() -> Result<SecretBytes, AuthError> {
    let encoded = Zeroizing::new(required_env(EMAIL_OTP_KEY_ENV)?);
    secret_from_base64(&encoded)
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
    crate::env::secret_var(&crate::env::ProcessEnv, name)?
        .map(|value| value.as_str().to_owned())
        .ok_or_else(|| {
            AuthError::new(
                ErrorCode::Misconfigured,
                "required SDK-Auth key variable is missing",
                false,
            )
        })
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
