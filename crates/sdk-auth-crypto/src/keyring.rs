//! Root keyring: one 256-bit root key per generation, and one subkey per
//! purpose derived from it when the process starts.
//!
//! A root key never encrypts anything itself. The subkey of a purpose is
//! `HKDF-SHA256(salt = "sdk-auth/root/v1", IKM = root,
//! info = "sdk-auth/v1/" ‖ label, L = 32)`, and everything derived from
//! generation `n` carries the key id `root:n`.

use std::{
    fmt,
    num::NonZeroU16,
    sync::atomic::{AtomicU64, Ordering},
};

use hmac::{Hmac, KeyInit, Mac as _};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::SecretBytes;
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq as _};
use zeroize::Zeroizing;

use crate::VaultKey;

type HmacSha256 = Hmac<Sha256>;

const SALT: &[u8] = b"sdk-auth/root/v1";
const INFO_PREFIX: &[u8] = b"sdk-auth/v1/";
const ROOT_KEY_BYTES: usize = 32;
const MAX_ROOT_KEYS: usize = 32;
const KEY_ID_PREFIX: &str = "root:";

/// The published test roots, `00 01 … 1f` and `ff` × 32. Only
/// [`RootKeyring::published_test_keyring`] accepts them.
const PUBLISHED_TEST_ROOTS: [[u8; ROOT_KEY_BYTES]; 2] = [
    [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ],
    [0xff; ROOT_KEY_BYTES],
];

const KEY_COUNT: &str = "a keyring holds 1 to 32 root keys";
const LOOKUP_RULE: &str =
    "the lookup generation must be in the keyring, at or before the active one";
#[cfg(feature = "keyring-file")]
const MALFORMED: &str = "the keyring is not a valid format 1 document";
#[cfg(feature = "keyring-file")]
const GENERATION_RANGE: &str = "a root key generation is 1 to 32767";

/// What a subkey is for. Each label is frozen: a purpose whose meaning
/// changes gets a new label, never a new value for an old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Purpose {
    /// The core vault: TOTP seeds, flow receipts and flow proofs.
    Vault,
    /// Browser records of the Rust BFF (XChaCha20-Poly1305).
    BffRecordXChaCha,
    /// Browser records of the TypeScript BFF (AES-GCM).
    BffRecordAesGcm,
    /// Index of the BFF records, in Rust and in TypeScript.
    BffIndex,
    /// Keyed hash of the client network.
    NetworkHash,
    /// Names of the Redis keys: rate-limit counters and breach marks.
    RedisPrivacy,
    /// Pepper of the email one-time codes.
    EmailOtp,
    /// Reserved: sealed password hashes.
    PasswordSeal,
    /// Reserved: row tags.
    RowTag,
    /// Reserved: keyed recovery codes.
    RecoveryCode,
    /// Key check value: a short prefix that tells two roots apart in logs.
    KeyCheck,
    /// Reserved: the device cookie.
    DeviceCookie,
    /// Reserved: the blind index of email addresses.
    EmailIndex,
    /// Reserved: the rate-limit subject reference.
    RatelimitSubject,
    /// Index key of the password reset codes of the TypeScript BFF.
    BffResetCode,
}

impl Purpose {
    /// Every purpose, in registry order (the order of the published
    /// vectors).
    pub const ALL: [Self; 15] = [
        Self::Vault,
        Self::BffRecordXChaCha,
        Self::BffRecordAesGcm,
        Self::BffIndex,
        Self::NetworkHash,
        Self::RedisPrivacy,
        Self::EmailOtp,
        Self::PasswordSeal,
        Self::RowTag,
        Self::RecoveryCode,
        Self::KeyCheck,
        Self::DeviceCookie,
        Self::EmailIndex,
        Self::RatelimitSubject,
        Self::BffResetCode,
    ];

    /// The frozen label appended to the HKDF `info`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::BffRecordXChaCha => "bff-record/xchacha",
            Self::BffRecordAesGcm => "bff-record/aes-gcm",
            Self::BffIndex => "bff-index",
            Self::NetworkHash => "network-hash",
            Self::RedisPrivacy => "redis-privacy",
            Self::EmailOtp => "email-otp",
            Self::PasswordSeal => "password-seal",
            Self::RowTag => "row-tag",
            Self::RecoveryCode => "recovery-code",
            Self::KeyCheck => "key-check",
            Self::DeviceCookie => "device-cookie",
            Self::EmailIndex => "email-index",
            Self::RatelimitSubject => "ratelimit-subject",
            Self::BffResetCode => "bff-reset-code",
        }
    }

    /// Whether the subkey keys values that are looked up again later (an
    /// index, a hash, a counter name, a pepper). Those follow the lookup
    /// generation, so a rotation can move them separately; every other
    /// purpose follows the active generation.
    #[must_use]
    pub const fn follows_lookup(self) -> bool {
        matches!(
            self,
            Self::BffIndex
                | Self::NetworkHash
                | Self::RedisPrivacy
                | Self::EmailOtp
                | Self::DeviceCookie
                | Self::EmailIndex
                | Self::RatelimitSubject
                | Self::BffResetCode
        )
    }
}

/// Generation of a root key, from 1 to 32767. Generation 0 stands for the
/// per-purpose key variables and never enters a keyring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(NonZeroU16);

impl Generation {
    /// The highest generation.
    pub const MAX: u16 = 32_767;

    /// `None` outside 1 to 32767.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        if value > Self::MAX {
            return None;
        }
        match NonZeroU16::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// The generation number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }

    /// Key id of everything derived from this generation: `root:N`.
    #[must_use]
    pub fn key_id(self) -> String {
        format!("{KEY_ID_PREFIX}{}", self.get())
    }

    /// Reads a canonical `root:N` key id: decimal digits without sign or
    /// leading zero, from 1 to 32767.
    #[must_use]
    pub fn from_key_id(id: &str) -> Option<Self> {
        let digits = id.strip_prefix(KEY_ID_PREFIX)?;
        if digits.is_empty()
            || digits.len() > 5
            || digits.starts_with('0')
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        Self::new(digits.parse().ok()?)
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.get())
    }
}

/// What a root generation may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyState {
    /// Seals new data.
    Active,
    /// Opens and verifies, never seals: a generation after the active one,
    /// or every generation while the per-purpose keys stay active.
    Standby,
    /// Opens and verifies: a generation before the active one.
    Retired,
}

impl KeyState {
    /// `active`, `standby` or `retired`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Standby => "standby",
            Self::Retired => "retired",
        }
    }
}

struct Root {
    generation: Generation,
    state: KeyState,
    material: Zeroizing<[u8; ROOT_KEY_BYTES]>,
}

/// Root keys by generation, with the active and lookup pointers.
///
/// Built once at start-up and shared by `Arc`. It is not `Clone`, and its
/// `Debug` shows generations and states only. Subkeys are derived on
/// request: a process derives what it uses when it starts and keeps the
/// result, so no request derives anything.
pub struct RootKeyring {
    roots: Vec<Root>,
    active: Option<Generation>,
    lookup: Option<Generation>,
    published_test: bool,
    derivations: AtomicU64,
}

impl RootKeyring {
    /// One root key from configuration, active or on standby. On standby
    /// the per-purpose keys stay active and the root only opens and
    /// verifies.
    pub fn from_root(
        material: &[u8],
        generation: Generation,
        state: KeyState,
    ) -> Result<Self, AuthError> {
        let active = match state {
            KeyState::Active => Some(generation),
            KeyState::Standby => None,
            KeyState::Retired => {
                return Err(misconfigured("a single root key is active or on standby"));
            }
        };
        Self::build([(generation, material)], active, None, false)
    }

    /// Several generations, as a keyring file lists them.
    ///
    /// `active: None` keeps the per-purpose keys active and puts every root
    /// on standby. Otherwise later generations are on standby and earlier
    /// ones retired. `lookup: None` means the active generation; a lookup
    /// generation must be in the keyring, at or before the active one.
    pub fn from_roots<'a>(
        keys: impl IntoIterator<Item = (Generation, &'a [u8])>,
        active: Option<Generation>,
        lookup: Option<Generation>,
    ) -> Result<Self, AuthError> {
        Self::build(keys, active, lookup, false)
    }

    /// Reads a keyring document in format 1:
    ///
    /// ```json
    /// { "format": 1, "active": 2, "lookup": 1,
    ///   "keys": [ { "generation": 1, "material": "<base64>" },
    ///             { "generation": 2, "material": "<base64>" } ] }
    /// ```
    ///
    /// `lookup` is optional; `active: 0` keeps the per-purpose keys active.
    /// Each material is 32 bytes in standard base64, URL-safe base64, or
    /// URL-safe base64 without padding. Unknown fields, JSON escapes in a
    /// material and wrapped keys are refused. Every refusal carries a fixed
    /// message that quotes nothing from the document.
    #[cfg(feature = "keyring-file")]
    #[cfg_attr(docsrs, doc(cfg(feature = "keyring-file")))]
    pub fn from_json(document: &str) -> Result<Self, AuthError> {
        let document: file::Document<'_> =
            serde_json::from_str(document).map_err(|_| misconfigured(MALFORMED))?;
        if document.format != 1 {
            return Err(misconfigured("the keyring format must be 1"));
        }
        if document.kek
            || document.wrapped
            || document.keys.iter().any(|key| key.kek || key.wrapped)
        {
            return Err(misconfigured(
                "wrapped keys need a key-encryption provider (not in this version)",
            ));
        }
        if document.keys.is_empty() || document.keys.len() > MAX_ROOT_KEYS {
            return Err(misconfigured(KEY_COUNT));
        }
        let mut roots = Vec::with_capacity(document.keys.len());
        for key in &document.keys {
            let generation =
                file::generation(key.generation).ok_or_else(|| misconfigured(GENERATION_RANGE))?;
            let material = key.material.ok_or_else(|| misconfigured(MALFORMED))?;
            roots.push((generation, file::decode_root(material)?));
        }
        let active = match document.active {
            0 => None,
            active => Some(
                file::generation(active)
                    .ok_or_else(|| misconfigured("the active generation is not in the keyring"))?,
            ),
        };
        let lookup = document
            .lookup
            .map(|lookup| file::generation(lookup).ok_or_else(|| misconfigured(LOOKUP_RULE)))
            .transpose()?;
        Self::build(
            roots
                .iter()
                .map(|(generation, material)| (*generation, &material[..])),
            active,
            lookup,
            false,
        )
    }

    /// Test keyring with the two published test roots: generation 1 is
    /// `00 01 … 1f` and generation 2 is `ff` × 32. Every other constructor
    /// refuses them. Never for production: anyone can derive its keys.
    #[doc(hidden)]
    pub fn published_test_keyring(
        active: Option<Generation>,
        lookup: Option<Generation>,
    ) -> Result<Self, AuthError> {
        let (Some(first), Some(second)) = (Generation::new(1), Generation::new(2)) else {
            return Err(AuthError::crypto_failure());
        };
        let [first_root, second_root] = &PUBLISHED_TEST_ROOTS;
        Self::build(
            [(first, &first_root[..]), (second, &second_root[..])],
            active,
            lookup,
            true,
        )
    }

    fn build<'a>(
        keys: impl IntoIterator<Item = (Generation, &'a [u8])>,
        active: Option<Generation>,
        lookup: Option<Generation>,
        published_test: bool,
    ) -> Result<Self, AuthError> {
        // Room for the maximum: growing would leave copies of the roots in
        // freed memory.
        let mut roots: Vec<Root> = Vec::with_capacity(MAX_ROOT_KEYS);
        for (generation, material) in keys {
            if roots.len() == MAX_ROOT_KEYS {
                return Err(misconfigured(KEY_COUNT));
            }
            if material.len() != ROOT_KEY_BYTES {
                return Err(misconfigured("a root key must contain exactly 32 bytes"));
            }
            let mut root = Zeroizing::new([0_u8; ROOT_KEY_BYTES]);
            root.copy_from_slice(material);
            if !published_test {
                refuse_weak(&root)?;
            }
            if roots.iter().any(|known| known.generation == generation) {
                return Err(misconfigured("root key generations must be unique"));
            }
            if roots
                .iter()
                .any(|known| bool::from(known.material[..].ct_eq(&root[..])))
            {
                return Err(misconfigured("root keys must be distinct"));
            }
            roots.push(Root {
                generation,
                state: KeyState::Standby,
                material: root,
            });
        }
        if roots.is_empty() {
            return Err(misconfigured(KEY_COUNT));
        }
        roots.sort_by_key(|root| root.generation);
        let listed =
            |generation: Generation| roots.iter().any(|root| root.generation == generation);
        if active.is_some_and(|active| !listed(active)) {
            return Err(misconfigured("the active generation is not in the keyring"));
        }
        let lookup = match (active, lookup) {
            (active, None) => active,
            (Some(active), Some(lookup)) if lookup <= active && listed(lookup) => Some(lookup),
            (_, Some(_)) => return Err(misconfigured(LOOKUP_RULE)),
        };
        for root in &mut roots {
            root.state = match active {
                Some(active) if root.generation == active => KeyState::Active,
                Some(active) if root.generation < active => KeyState::Retired,
                _ => KeyState::Standby,
            };
        }
        Ok(Self {
            roots,
            active,
            lookup,
            published_test,
            derivations: AtomicU64::new(0),
        })
    }

    /// Generations in ascending order, with their states.
    pub fn generations(&self) -> impl ExactSizeIterator<Item = (Generation, KeyState)> {
        self.roots.iter().map(|root| (root.generation, root.state))
    }

    /// The generation that seals; `None` while the per-purpose keys stay
    /// active.
    #[must_use]
    pub const fn active(&self) -> Option<Generation> {
        self.active
    }

    /// The generation that keys lookups; `None` while the per-purpose keys
    /// stay active.
    #[must_use]
    pub const fn lookup(&self) -> Option<Generation> {
        self.lookup
    }

    /// Whether `key` equals one of the root keys, compared in constant
    /// time. A per-purpose key that equals a root is a configuration error.
    #[must_use]
    pub fn matches(&self, key: &[u8]) -> bool {
        self.roots
            .iter()
            .fold(Choice::from(0), |found, root| {
                found | root.material[..].ct_eq(key)
            })
            .into()
    }

    /// [`Self::matches`] for the material of a vault key.
    #[must_use]
    pub fn matches_vault_key(&self, key: &VaultKey) -> bool {
        self.matches(key.material.expose_secret())
    }

    /// Vault keys of `purpose` for every generation, with `root:N` ids, and
    /// the id that seals (`None` on standby). Only for the purposes that seal
    /// with XChaCha20-Poly1305, [`Purpose::Vault`],
    /// [`Purpose::BffRecordXChaCha`] and [`Purpose::PasswordSeal`]; every
    /// other purpose is refused.
    pub fn vault_keys(
        &self,
        purpose: Purpose,
    ) -> Result<(Option<String>, Vec<VaultKey>), AuthError> {
        if !matches!(
            purpose,
            Purpose::Vault | Purpose::BffRecordXChaCha | Purpose::PasswordSeal
        ) {
            return Err(misconfigured(
                "only the vault, bff-record/xchacha and password-seal purposes have vault keys",
            ));
        }
        let mut keys = Vec::with_capacity(self.roots.len());
        for root in &self.roots {
            let subkey = self.subkey(root, purpose)?;
            keys.push(VaultKey::derived(
                root.generation.key_id(),
                SecretBytes::new(subkey.to_vec()),
            ));
        }
        Ok((self.active.map(Generation::key_id), keys))
    }

    /// The one subkey this process uses for `purpose`: from the lookup
    /// generation when the purpose [follows lookups](Purpose::follows_lookup),
    /// from the active one otherwise. `None` while the per-purpose keys stay
    /// active.
    pub fn active_subkey(&self, purpose: Purpose) -> Result<Option<SecretBytes>, AuthError> {
        let generation = if purpose.follows_lookup() {
            self.lookup
        } else {
            self.active
        };
        let Some(root) = generation.and_then(|generation| self.root(generation)) else {
            return Ok(None);
        };
        Ok(Some(SecretBytes::new(self.subkey(root, purpose)?.to_vec())))
    }

    /// Key check value of a generation: the first 16 bytes of its
    /// [`Purpose::KeyCheck`] subkey. The store keeps it to recognize the key;
    /// start-up logs show its first 4 bytes, to compare instances. `None` for
    /// a generation outside the keyring.
    pub fn kcv(&self, generation: Generation) -> Result<Option<[u8; 16]>, AuthError> {
        let Some(root) = self.root(generation) else {
            return Ok(None);
        };
        let check = self.subkey(root, Purpose::KeyCheck)?;
        let mut kcv = [0_u8; 16];
        kcv.copy_from_slice(&check[..16]);
        Ok(Some(kcv))
    }

    /// The root key of `generation`, for the Node binding: its host derives
    /// the purposes only it uses. Everything else takes a subkey.
    #[doc(hidden)]
    #[must_use]
    pub fn expose_root(&self, generation: Generation) -> Option<&[u8]> {
        self.root(generation).map(|root| &root.material[..])
    }

    /// Whether this keyring holds the published test roots.
    #[doc(hidden)]
    #[must_use]
    pub const fn is_published_test(&self) -> bool {
        self.published_test
    }

    /// Derivations made through this keyring so far. Tests read it to show
    /// that serving requests derives nothing.
    #[doc(hidden)]
    #[must_use]
    pub fn derivations(&self) -> u64 {
        self.derivations.load(Ordering::Relaxed)
    }

    fn root(&self, generation: Generation) -> Option<&Root> {
        self.roots.iter().find(|root| root.generation == generation)
    }

    fn subkey(
        &self,
        root: &Root,
        purpose: Purpose,
    ) -> Result<Zeroizing<[u8; ROOT_KEY_BYTES]>, AuthError> {
        self.derivations.fetch_add(1, Ordering::Relaxed);
        derive_subkey(&root.material, purpose)
    }
}

impl fmt::Debug for RootKeyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let generations: Vec<(u16, &str)> = self
            .generations()
            .map(|(generation, state)| (generation.get(), state.as_str()))
            .collect();
        formatter
            .debug_struct("RootKeyring")
            .field("generations", &generations)
            .field("active", &self.active.map(Generation::get))
            .field("lookup", &self.lookup.map(Generation::get))
            .field("published_test", &self.published_test)
            .finish_non_exhaustive()
    }
}

fn misconfigured(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

fn refuse_weak(root: &[u8; ROOT_KEY_BYTES]) -> Result<(), AuthError> {
    if bool::from(root[..].ct_eq(&[0_u8; ROOT_KEY_BYTES][..])) {
        return Err(misconfigured("a root key must not be all zeros"));
    }
    if PUBLISHED_TEST_ROOTS
        .iter()
        .any(|published| bool::from(root[..].ct_eq(&published[..])))
    {
        return Err(misconfigured(
            "the published test root keys are refused outside tests",
        ));
    }
    Ok(())
}

/// HKDF-SHA256 with a single output block. `L = 32` is the hash length, so
/// `OKM = T(1) = HMAC(PRK, info ‖ 0x01)` with `PRK = HMAC(salt, root)`.
fn derive_subkey(
    root: &[u8; ROOT_KEY_BYTES],
    purpose: Purpose,
) -> Result<Zeroizing<[u8; ROOT_KEY_BYTES]>, AuthError> {
    let prk = extract(SALT, root)?;
    expand(&prk, &[INFO_PREFIX, purpose.label().as_bytes()])
}

fn extract(salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<[u8; ROOT_KEY_BYTES]>, AuthError> {
    hmac_sha256(salt, &[ikm])
}

/// `T(1)`: the first output block of HKDF-Expand.
fn expand(
    prk: &[u8; ROOT_KEY_BYTES],
    info: &[&[u8]],
) -> Result<Zeroizing<[u8; ROOT_KEY_BYTES]>, AuthError> {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(prk).map_err(|_| AuthError::crypto_failure())?;
    for part in info {
        mac.update(part);
    }
    mac.update(&[1]);
    Ok(finish(mac))
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; ROOT_KEY_BYTES]>, AuthError> {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(key).map_err(|_| AuthError::crypto_failure())?;
    for part in parts {
        mac.update(part);
    }
    Ok(finish(mac))
}

fn finish(mac: HmacSha256) -> Zeroizing<[u8; ROOT_KEY_BYTES]> {
    let mut output = Zeroizing::new([0_u8; ROOT_KEY_BYTES]);
    // The `CtOutput` temporary, the hash states and the block buffer are
    // wiped when they drop (the `zeroize` feature of `sha2`). Stack copies
    // remain, among them the key ⊕ pad block and the inner digest in hmac
    // 0.13, the whole output in digest 0.11 (`CtOutWrapper`), and whatever
    // moves leave behind.
    output.copy_from_slice(mac.finalize().as_bytes());
    output
}

#[cfg(feature = "keyring-file")]
mod file {
    use serde::{Deserialize, Deserializer, de::IgnoredAny};
    use zeroize::Zeroizing;

    use super::{AuthError, Generation, ROOT_KEY_BYTES, misconfigured};

    /// Format 1 of the keyring document. Every field is named, so an
    /// unknown one fails the parse instead of being skipped.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Document<'a> {
        pub(super) format: u32,
        pub(super) active: u32,
        #[serde(default, deserialize_with = "number")]
        pub(super) lookup: Option<u32>,
        #[serde(borrow)]
        pub(super) keys: Vec<Entry<'a>>,
        #[serde(default, deserialize_with = "present")]
        pub(super) kek: bool,
        #[serde(default, deserialize_with = "present")]
        pub(super) wrapped: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Entry<'a> {
        pub(super) generation: u32,
        /// Borrowed from the document: a JSON escape cannot be borrowed, so
        /// it fails the parse instead of reaching a copy.
        #[serde(default, borrow, deserialize_with = "text")]
        pub(super) material: Option<&'a str>,
        #[serde(default, deserialize_with = "present")]
        pub(super) kek: bool,
        #[serde(default, deserialize_with = "present")]
        pub(super) wrapped: bool,
    }

    /// Reserved fields count as present even when `null`.
    fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| true)
    }

    /// An optional number is absent, never `null`.
    fn number<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u32>, D::Error> {
        u32::deserialize(deserializer).map(Some)
    }

    fn text<'de: 'a, 'a, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<&'a str>, D::Error> {
        <&'a str>::deserialize(deserializer).map(Some)
    }

    pub(super) fn generation(value: u32) -> Option<Generation> {
        u16::try_from(value).ok().and_then(Generation::new)
    }

    /// The three base64 forms of the per-purpose key variables, canonical.
    pub(super) fn decode_root(encoded: &str) -> Result<Zeroizing<[u8; ROOT_KEY_BYTES]>, AuthError> {
        use base64::{
            Engine as _,
            engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
        };
        let invalid = || misconfigured("a root key must be 32 bytes of base64");
        // Room for any text that might decode to 32 bytes; longer text fails
        // as too large.
        let mut buffer = Zeroizing::new([0_u8; 48]);
        let length = STANDARD
            .decode_slice(encoded, &mut buffer[..])
            .or_else(|_| URL_SAFE.decode_slice(encoded, &mut buffer[..]))
            .or_else(|_| URL_SAFE_NO_PAD.decode_slice(encoded, &mut buffer[..]))
            .map_err(|_| invalid())?;
        if length != ROOT_KEY_BYTES {
            return Err(invalid());
        }
        let mut root = Zeroizing::new([0_u8; ROOT_KEY_BYTES]);
        root.copy_from_slice(&buffer[..ROOT_KEY_BYTES]);
        Ok(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../../../security/vectors/hkdf-v1.json");

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn unhex(text: &str) -> Result<Vec<u8>, String> {
        (0..text.len())
            .step_by(2)
            .map(|at| {
                text.get(at..at + 2)
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                    .ok_or_else(|| format!("bad hex at {at}"))
            })
            .collect()
    }

    fn vectors() -> Result<serde_json::Value, String> {
        serde_json::from_str(VECTORS).map_err(|error| error.to_string())
    }

    fn field<'a>(value: &'a serde_json::Value, name: &str) -> Result<&'a str, String> {
        value[name]
            .as_str()
            .ok_or_else(|| format!("missing {name}"))
    }

    /// RFC 5869 A.1 to A.3: the PRK, and `T(1)`, the first 32 bytes of the
    /// OKM. A single block is all a subkey uses.
    #[test]
    fn hkdf_matches_rfc_5869() -> Result<(), String> {
        let vectors = vectors()?;
        let cases = vectors["rfc5869"].as_array().ok_or("no RFC cases")?;
        assert_eq!(cases.len(), 3);
        for case in cases {
            let name = field(case, "case")?;
            let salt = unhex(field(case, "salt")?)?;
            let ikm = unhex(field(case, "ikm")?)?;
            let info = unhex(field(case, "info")?)?;
            let prk = extract(&salt, &ikm).map_err(|error| error.to_string())?;
            assert_eq!(hex(&prk[..]), field(case, "prk")?, "{name} PRK");
            let first_block = expand(&prk, &[&info]).map_err(|error| error.to_string())?;
            assert_eq!(
                hex(&first_block[..]),
                field(case, "okm")?[..64],
                "{name} T(1)"
            );
        }
        Ok(())
    }

    #[test]
    fn the_prk_of_the_test_roots_matches_the_vectors() -> Result<(), String> {
        let vectors = vectors()?;
        for (index, name) in ["r1", "r2"].into_iter().enumerate() {
            let root = PUBLISHED_TEST_ROOTS.get(index).ok_or("no root")?;
            assert_eq!(hex(root), field(&vectors["roots"], name)?);
            let prk = extract(SALT, root).map_err(|error| error.to_string())?;
            assert_eq!(hex(&prk[..]), field(&vectors["prk"], name)?);
        }
        Ok(())
    }

    /// Against the `hkdf` crate, with random roots and every label.
    #[test]
    fn subkeys_match_an_independent_hkdf() -> Result<(), String> {
        use rand_core::{OsRng, RngCore as _};
        for _ in 0..8 {
            let mut root = Zeroizing::new([0_u8; ROOT_KEY_BYTES]);
            OsRng.fill_bytes(&mut root[..]);
            let reference = hkdf::Hkdf::<Sha256>::new(Some(SALT), &root[..]);
            for purpose in Purpose::ALL {
                let mut expected = [0_u8; ROOT_KEY_BYTES];
                let info = [INFO_PREFIX, purpose.label().as_bytes()].concat();
                reference
                    .expand(&info, &mut expected)
                    .map_err(|error| error.to_string())?;
                let derived = derive_subkey(&root, purpose).map_err(|error| error.to_string())?;
                assert_eq!(derived[..], expected[..], "{}", purpose.label());
            }
        }
        Ok(())
    }

    /// Stops compiling without the `zeroize` feature of `sha2`.
    #[test]
    fn hash_states_are_wiped_on_drop() {
        const fn wiped<T: zeroize::ZeroizeOnDrop>() {}
        wiped::<Sha256>();
    }

    #[test]
    fn labels_are_distinct_and_in_the_registry_alphabet() {
        let labels: std::collections::HashSet<_> =
            Purpose::ALL.iter().map(|purpose| purpose.label()).collect();
        assert_eq!(labels.len(), Purpose::ALL.len());
        assert!(labels.iter().all(|label| {
            label.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"/-".contains(&byte)
            })
        }));
    }
}
