//! Password hashes sealed to the account they belong to (ADR 0021).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{RealmId, SecretString, UserId};

use crate::{Purpose, RootKeyring, SealedSecret, SecretVault as _, XChaCha20Vault};

/// Every sealed password hash starts with this; a PHC string starts with `$`.
const PREFIX: &str = "sdk-seal/1:";

/// What a service does with the seal of a password hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PasswordSealMode {
    /// Opens sealed hashes and seals none.
    #[default]
    OpenOnly,
    /// Seals what it writes, and still accepts a hash without a seal.
    AcceptLegacy,
    /// Seals what it writes. A hash without a seal proves nothing.
    Require,
}

/// Seals each password hash with a subkey of the root key, bound to its realm
/// and account: a hash copied to another row, or written by someone who does
/// not have the root key, opens nothing.
pub struct PasswordSealer {
    vault: XChaCha20Vault,
    /// On standby the vault has to name a key, and never seals with it.
    active: bool,
    mode: PasswordSealMode,
}

impl PasswordSealer {
    /// Derives the subkeys of every generation. `None` for a keyring without
    /// generations. A mode that seals needs an active one.
    pub fn new(keyring: &RootKeyring, mode: PasswordSealMode) -> Result<Option<Self>, AuthError> {
        let (active, keys) = keyring.vault_keys(Purpose::PasswordSeal)?;
        if active.is_none() && mode != PasswordSealMode::OpenOnly {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "sealing passwords needs an active root key",
                false,
            ));
        }
        let is_active = active.is_some();
        let Some(key_id) = active.or_else(|| keys.first().map(|key| key.id().to_owned())) else {
            return Ok(None);
        };
        Ok(Some(Self {
            vault: XChaCha20Vault::new(key_id, keys)?,
            active: is_active,
            mode,
        }))
    }

    /// Whether this service seals the hashes it writes.
    #[must_use]
    pub const fn seals(&self) -> bool {
        !matches!(self.mode, PasswordSealMode::OpenOnly)
    }

    /// How a hash sealed with the active key starts. `None` on standby.
    #[must_use]
    pub fn active_prefix(&self) -> Option<String> {
        self.active
            .then(|| Self::prefix(self.vault.active_key_id()))
    }

    /// How a hash sealed under `key_id` (`root:N`) starts.
    #[must_use]
    pub fn prefix(key_id: &str) -> String {
        format!("{PREFIX}{key_id}:")
    }

    /// Whether a stored value is a sealed hash, whatever key it is under.
    #[must_use]
    pub fn is_sealed(stored: &str) -> bool {
        stored.starts_with(PREFIX)
    }

    /// The value to store for `phc`: sealed, or as it is under `OpenOnly`.
    pub fn seal(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        phc: String,
    ) -> Result<String, AuthError> {
        if !self.seals() {
            return Ok(phc);
        }
        let sealed = self.vault.seal(phc.as_bytes(), &aad(realm_id, user_id))?;
        Ok(format!(
            "{}{}:{}",
            Self::prefix(sealed.key_id()),
            URL_SAFE_NO_PAD.encode(sealed.nonce()),
            URL_SAFE_NO_PAD.encode(sealed.ciphertext()),
        ))
    }

    /// The PHC string behind a stored value. `None` when it does not belong
    /// to this account, no configured key opens it, it is empty, or it has no
    /// seal and the mode requires one.
    #[must_use]
    pub fn open(&self, realm_id: RealmId, user_id: UserId, stored: &str) -> Option<OpenedPassword> {
        let Some(envelope) = stored.strip_prefix(PREFIX) else {
            let accepted = self.mode != PasswordSealMode::Require && !stored.is_empty();
            return accepted.then(|| OpenedPassword {
                phc: SecretString::new(stored),
                outdated: self.seals(),
            });
        };
        // The key id has a `:` of its own.
        let mut parts = envelope.rsplitn(3, ':');
        let ciphertext = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
        let nonce = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
        let key_id = parts.next()?;
        let sealed = SealedSecret::from_parts(key_id.to_owned(), &nonce, ciphertext).ok()?;
        let phc = self.vault.open(&sealed, &aad(realm_id, user_id)).ok()?;
        Some(OpenedPassword {
            phc: SecretString::new(std::str::from_utf8(phc.expose_secret()).ok()?),
            outdated: self.seals() && key_id != self.vault.active_key_id(),
        })
    }
}

impl fmt::Debug for PasswordSealer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordSealer")
            .field("mode", &self.mode)
            .field("active_key_id", &self.vault.active_key_id())
            .finish_non_exhaustive()
    }
}

/// A password hash out of its seal.
#[derive(Debug)]
pub struct OpenedPassword {
    /// The PHC string.
    pub phc: SecretString,
    /// Whether the stored value should be sealed again: it has no seal, or
    /// one of an older generation.
    pub outdated: bool,
}

fn aad(realm_id: RealmId, user_id: UserId) -> Vec<u8> {
    let mut aad = b"sdk-auth/v1/password\0".to_vec();
    aad.extend_from_slice(realm_id.as_uuid().as_bytes());
    aad.extend_from_slice(user_id.as_uuid().as_bytes());
    aad.extend_from_slice(b"users.password_hash");
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Generation, KeyState};

    const PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA";

    fn sealer(
        byte: u8,
        state: KeyState,
        mode: PasswordSealMode,
    ) -> Result<PasswordSealer, AuthError> {
        let generation = Generation::new(1).ok_or_else(AuthError::invalid_input)?;
        let keyring = RootKeyring::from_root(&[byte; 32], generation, state)?;
        PasswordSealer::new(&keyring, mode)?.ok_or_else(AuthError::crypto_failure)
    }

    #[test]
    fn a_seal_opens_only_for_its_account_and_key() -> Result<(), AuthError> {
        let (realm, user) = (RealmId::new(), UserId::new());
        let ours = sealer(1, KeyState::Active, PasswordSealMode::Require)?;
        let sealed = ours.seal(realm, user, PHC.to_owned())?;
        assert!(PasswordSealer::is_sealed(&sealed));
        let prefix = ours.active_prefix();
        assert!(prefix.is_some_and(|prefix| sealed.starts_with(&prefix)));
        assert!(!sealed.contains("argon2"));
        let opened = ours.open(realm, user, &sealed);
        assert!(opened.is_some_and(|it| it.phc.expose_secret() == PHC && !it.outdated));

        assert!(ours.open(realm, UserId::new(), &sealed).is_none());
        assert!(ours.open(RealmId::new(), user, &sealed).is_none());
        let other = sealer(2, KeyState::Active, PasswordSealMode::Require)?;
        assert!(other.open(realm, user, &sealed).is_none());
        // Every malformed envelope is refused, never a panic.
        for end in 0..sealed.len() {
            assert!(ours.open(realm, user, &sealed[..end]).is_none(), "{end}");
        }
        assert!(ours.open(realm, user, &format!("{sealed}A")).is_none());
        Ok(())
    }

    #[test]
    fn only_a_mode_that_seals_needs_an_active_key() -> Result<(), AuthError> {
        let (realm, user) = (RealmId::new(), UserId::new());
        let sealed = sealer(1, KeyState::Active, PasswordSealMode::AcceptLegacy)?.seal(
            realm,
            user,
            PHC.to_owned(),
        )?;
        for mode in [PasswordSealMode::AcceptLegacy, PasswordSealMode::Require] {
            assert!(sealer(1, KeyState::Standby, mode).is_err());
        }
        let standby = sealer(1, KeyState::Standby, PasswordSealMode::OpenOnly)?;
        assert_eq!(standby.active_prefix(), None);
        assert_eq!(standby.seal(realm, user, PHC.to_owned())?, PHC);
        for stored in [PHC, &sealed] {
            let opened = standby.open(realm, user, stored);
            assert!(opened.is_some_and(|it| it.phc.expose_secret() == PHC && !it.outdated));
        }
        let legacy = sealer(1, KeyState::Active, PasswordSealMode::AcceptLegacy)?;
        assert!(legacy.open(realm, user, PHC).is_some_and(|it| it.outdated));
        assert!(legacy.open(realm, user, "").is_none());
        Ok(())
    }
}
