//! Tokens that say "a sign-in to this account succeeded in this browser".

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac as _};
use rand_core::{OsRng, RngCore as _};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{RealmId, SecretBytes, SecretString};
use sha2::Sha256;
use zeroize::Zeroizing;

const NONCE_BYTES: usize = 16;
const REVISION_BYTES: usize = 8;
const MAC_BYTES: usize = 32;
const TOKEN_BYTES: usize = NONCE_BYTES + REVISION_BYTES + MAC_BYTES;

/// Issues and checks device tokens: a random identifier of the browser, the
/// revision of the account's password at that sign-in, and an HMAC-SHA256 that
/// binds both to one account. Nothing is stored.
///
/// A token is not a credential. It only keeps a browser its owner has used
/// apart from the ones that guess, so a limit on the account's failures does
/// not lock the owner out. The key comes from `Purpose::DeviceCookie` of the
/// root key and must be the same on every instance.
pub struct DeviceTokenKey {
    key: Zeroizing<Vec<u8>>,
}

impl DeviceTokenKey {
    /// Takes a dedicated 256-bit key.
    pub fn new(key: &SecretBytes) -> Result<Self, AuthError> {
        if key.expose_secret().len() != 32 {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "device token key must contain exactly 32 bytes",
                false,
            ));
        }
        Ok(Self {
            key: Zeroizing::new(key.expose_secret().to_vec()),
        })
    }

    /// A new token for a browser where this account just signed in.
    /// `password_revision` changes with every new password.
    pub fn issue(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        password_revision: u64,
    ) -> Result<SecretString, AuthError> {
        let mut token = [0_u8; TOKEN_BYTES];
        let (body, tag) = token.split_at_mut(NONCE_BYTES + REVISION_BYTES);
        let (nonce, revision) = body.split_at_mut(NONCE_BYTES);
        OsRng.fill_bytes(nonce);
        revision.copy_from_slice(&password_revision.to_be_bytes());
        let mac = self.mac(realm_id, body, normalized_email)?;
        tag.copy_from_slice(&mac.finalize().into_bytes());
        Ok(SecretString::new(URL_SAFE_NO_PAD.encode(token)))
    }

    /// The identifier of the browser, in hexadecimal, and the password
    /// revision, when `token` was issued for this account with this key. The
    /// caller refuses a revision that is not the account's current one.
    #[must_use]
    pub fn verify(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        token: &SecretString,
    ) -> Option<(String, u64)> {
        let mut bytes = [0_u8; TOKEN_BYTES];
        let length = URL_SAFE_NO_PAD
            .decode_slice(token.expose_secret(), &mut bytes)
            .ok()?;
        if length != bytes.len() {
            return None;
        }
        let (body, tag) = bytes.split_at(NONCE_BYTES + REVISION_BYTES);
        let mac = self.mac(realm_id, body, normalized_email).ok()?;
        // Compares in constant time.
        mac.verify_slice(tag).ok()?;
        let (nonce, revision) = body.split_at(NONCE_BYTES);
        let device = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        Some((device, u64::from_be_bytes(revision.try_into().ok()?)))
    }

    /// The fields of fixed length come first, so no two inputs collide.
    fn mac(&self, realm_id: RealmId, body: &[u8], email: &str) -> Result<Hmac<Sha256>, AuthError> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key)
            .map_err(|_| AuthError::crypto_failure())?;
        mac.update(realm_id.as_uuid().as_bytes());
        mac.update(body);
        mac.update(email.as_bytes());
        Ok(mac)
    }
}

impl fmt::Debug for DeviceTokenKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DeviceTokenKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMAIL: &str = "person@example.com";

    #[test]
    fn a_token_is_good_for_its_account_and_key_only() -> Result<(), AuthError> {
        let key = DeviceTokenKey::new(&SecretBytes::new(vec![7; 32]))?;
        let realm = RealmId::new();
        let token = key.issue(realm, EMAIL, 3)?;
        let device = key.verify(realm, EMAIL, &token);
        assert_eq!(
            device.as_ref().map(|(id, revision)| (id.len(), *revision)),
            Some((32, 3))
        );
        assert_eq!(device, key.verify(realm, EMAIL, &token));
        assert_ne!(
            device,
            key.verify(realm, EMAIL, &key.issue(realm, EMAIL, 3)?),
            "two browsers share an identifier"
        );
        assert_eq!(key.verify(realm, "other@example.com", &token), None);
        assert_eq!(key.verify(RealmId::new(), EMAIL, &token), None);
        let other = DeviceTokenKey::new(&SecretBytes::new(vec![8; 32]))?;
        assert_eq!(other.verify(realm, EMAIL, &token), None);
        Ok(())
    }

    #[test]
    fn a_changed_or_malformed_token_is_refused() -> Result<(), AuthError> {
        let key = DeviceTokenKey::new(&SecretBytes::new(vec![7; 32]))?;
        let realm = RealmId::new();
        let token = key.issue(realm, EMAIL, 3)?;
        let text = token.expose_secret();
        // One character of the nonce, of the revision and of the tag.
        for index in [0, 21, 31, 40, 73] {
            let mut changed = text.as_bytes().to_vec();
            changed[index] = if changed[index] == b'A' { b'B' } else { b'A' };
            let changed = SecretString::new(String::from_utf8_lossy(&changed));
            assert_eq!(key.verify(realm, EMAIL, &changed), None, "{index}");
        }
        for malformed in [
            "",
            "AAAA",
            &text[..63],
            &format!("{text}AAAA"),
            "not base64!",
        ] {
            let malformed = SecretString::new(malformed);
            assert_eq!(key.verify(realm, EMAIL, &malformed), None);
        }
        Ok(())
    }

    #[test]
    fn the_key_has_32_bytes_and_never_prints() {
        for length in [0, 31, 33] {
            assert!(DeviceTokenKey::new(&SecretBytes::new(vec![7; length])).is_err());
        }
        let printed =
            DeviceTokenKey::new(&SecretBytes::new(vec![7; 32])).map(|key| format!("{key:?}"));
        assert_eq!(printed.ok().as_deref(), Some("DeviceTokenKey([REDACTED])"));
    }
}
