//! Cryptographic primitives with opinionated safe defaults.
#![cfg_attr(docsrs, feature(doc_cfg))]

mod device;
mod executor;
mod keyring;
#[cfg(feature = "tokio")]
mod offload;
mod password_seal;
pub use device::DeviceTokenKey;
pub use executor::{BlockingExecutor, BlockingFuture, BlockingJob};
pub use keyring::{Generation, KeyState, Purpose, RootKeyring};
#[cfg(feature = "tokio")]
#[allow(deprecated)]
pub use offload::OffloadedPasswordEngine;
#[cfg(feature = "tokio")]
pub use offload::{
    CONCURRENT_HASHES, DEFAULT_HASH_QUEUE_TIMEOUT, HASH_QUEUE_TIMEOUT_MS, TokioBlockingExecutor,
};
pub use password_seal::{OpenedPassword, PasswordSealMode, PasswordSealer};

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString},
};
use std::{collections::HashMap, fmt, sync::Arc};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead as _, Payload},
};
use rand_core::{OsRng, RngCore};
use sdk_auth_error::AuthError;
use sdk_auth_types::{ApiKeyId, OpaqueToken, RealmId, SecretBytes, SecretString};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Persistable digest of a high-entropy opaque token.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenDigest([u8; 32]);

impl TokenDigest {
    /// Reconstructs a digest read from trusted storage.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, AuthError> {
        let value: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AuthError::storage_unavailable())?;
        Ok(Self(value))
    }

    /// Returns the fixed-width digest for persistence.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Compares digests without early exit.
    #[must_use]
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl std::fmt::Debug for TokenDigest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TokenDigest([REDACTED])")
    }
}

/// Password hashing and verification boundary used by the core.
pub trait PasswordEngine: Send + Sync {
    /// Hashes a validated plaintext password into a PHC string.
    fn hash(&self, password: &SecretString) -> Result<String, AuthError>;

    /// Verifies a plaintext password against a stored PHC string.
    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError>;

    /// Performs equivalent work when no account exists.
    fn fake_verify(&self, password: &SecretString) -> Result<(), AuthError>;

    /// Indicates whether a stored PHC string should be upgraded.
    fn needs_rehash(&self, encoded: &str) -> bool;
}

/// Cryptographically secure opaque-token generator.
pub trait TokenGenerator: Send + Sync {
    /// Generates a 256-bit bearer token.
    fn generate(&self) -> Result<OpaqueToken, AuthError>;
}

/// Generation and keyed-digest boundary for low-entropy email OTP codes.
pub trait EmailOtpCodeEngine: Send + Sync {
    /// Generates an unbiased eight-digit decimal code.
    fn generate(&self) -> Result<SecretString, AuthError>;

    /// Digests a code with realm and normalized-email domain separation.
    fn digest(&self, realm_id: RealmId, normalized_email: &str, code: &SecretString)
    -> TokenDigest;
}

/// BLAKE3-keyed email OTP engine backed by operating-system randomness.
pub struct Blake3EmailOtpEngine {
    key: zeroize::Zeroizing<[u8; 32]>,
}

impl Blake3EmailOtpEngine {
    /// Creates an engine from a dedicated 256-bit pepper.
    pub fn new(key: SecretBytes) -> Result<Self, AuthError> {
        let key: [u8; 32] = key.expose_secret().try_into().map_err(|_| {
            AuthError::new(
                sdk_auth_error::ErrorCode::Misconfigured,
                "email OTP key must contain exactly 32 bytes",
                false,
            )
        })?;
        Ok(Self {
            key: zeroize::Zeroizing::new(key),
        })
    }
}

impl fmt::Debug for Blake3EmailOtpEngine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Blake3EmailOtpEngine([REDACTED])")
    }
}

impl EmailOtpCodeEngine for Blake3EmailOtpEngine {
    fn generate(&self) -> Result<SecretString, AuthError> {
        const CODE_SPACE: u64 = 100_000_000;
        const RANDOM_SPACE: u64 = u32::MAX as u64 + 1;
        const ACCEPT_BELOW: u64 = RANDOM_SPACE - (RANDOM_SPACE % CODE_SPACE);
        loop {
            let mut bytes = [0_u8; 4];
            OsRng.fill_bytes(&mut bytes);
            let sample = u32::from_be_bytes(bytes) as u64;
            bytes.zeroize();
            if sample < ACCEPT_BELOW {
                return Ok(SecretString::new(format!("{:08}", sample % CODE_SPACE)));
            }
        }
    }

    fn digest(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        code: &SecretString,
    ) -> TokenDigest {
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(b"sdk-auth/email-otp/v1\0");
        hasher.update(realm_id.as_uuid().as_bytes());
        hasher.update(&(normalized_email.len() as u64).to_be_bytes());
        hasher.update(normalized_email.as_bytes());
        hasher.update(code.expose_secret().as_bytes());
        TokenDigest(*hasher.finalize().as_bytes())
    }
}

/// Authenticated-encryption algorithm recorded with every sealed secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AeadAlgorithm {
    /// XChaCha20-Poly1305 with a 192-bit nonce.
    XChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Stable persistence representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "xchacha20_poly1305",
        }
    }

    /// Parses an algorithm identifier read from trusted storage.
    pub fn parse(value: &str) -> Result<Self, AuthError> {
        match value {
            "xchacha20_poly1305" => Ok(Self::XChaCha20Poly1305),
            _ => Err(AuthError::storage_unavailable()),
        }
    }
}

/// Immutable metadata describing one composed cryptographic provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoProviderMetadata {
    /// Stable provider identifier for diagnostics and policy checks.
    pub provider_id: &'static str,
    /// Highest sealed-secret format emitted by this provider.
    pub sealed_secret_format: u16,
    /// Whether this exact provider and environment have a validated FIPS claim.
    pub fips_validated: bool,
}

/// Versioned composition boundary for cryptographic capabilities used by the core.
pub trait CryptoProvider: Send + Sync {
    /// Returns immutable provider metadata.
    fn metadata(&self) -> CryptoProviderMetadata;

    /// Returns the password-hashing capability.
    fn password_engine(&self) -> Arc<dyn PasswordEngine>;

    /// Returns the CSPRNG-backed token capability.
    fn token_generator(&self) -> Arc<dyn TokenGenerator>;

    /// Returns the authenticated secret-vault capability.
    fn secret_vault(&self) -> Arc<dyn SecretVault>;
}

/// Software provider that composes independently testable capabilities.
pub struct SoftwareCryptoProvider {
    password_engine: Arc<dyn PasswordEngine>,
    token_generator: Arc<dyn TokenGenerator>,
    secret_vault: Arc<dyn SecretVault>,
}

impl SoftwareCryptoProvider {
    /// Creates the default non-FIPS software provider.
    #[must_use]
    pub fn new(
        password_engine: Arc<dyn PasswordEngine>,
        token_generator: Arc<dyn TokenGenerator>,
        secret_vault: Arc<dyn SecretVault>,
    ) -> Self {
        Self {
            password_engine,
            token_generator,
            secret_vault,
        }
    }
}

impl CryptoProvider for SoftwareCryptoProvider {
    fn metadata(&self) -> CryptoProviderMetadata {
        CryptoProviderMetadata {
            provider_id: "sdk-auth-software-v1",
            sealed_secret_format: 1,
            fips_validated: false,
        }
    }

    fn password_engine(&self) -> Arc<dyn PasswordEngine> {
        Arc::clone(&self.password_engine)
    }

    fn token_generator(&self) -> Arc<dyn TokenGenerator> {
        Arc::clone(&self.token_generator)
    }

    fn secret_vault(&self) -> Arc<dyn SecretVault> {
        Arc::clone(&self.secret_vault)
    }
}

/// Versioned authenticated ciphertext suitable for persistence.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret {
    format_version: u16,
    algorithm: AeadAlgorithm,
    key_id: String,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

impl SealedSecret {
    /// Reconstructs a sealed value read from trusted storage.
    pub fn from_parts(
        key_id: String,
        nonce: &[u8],
        ciphertext: Vec<u8>,
    ) -> Result<Self, AuthError> {
        Self::from_versioned_parts(
            1,
            AeadAlgorithm::XChaCha20Poly1305,
            key_id,
            nonce,
            ciphertext,
        )
    }

    /// Reconstructs a versioned sealed value read from trusted storage.
    pub fn from_versioned_parts(
        format_version: u16,
        algorithm: AeadAlgorithm,
        key_id: String,
        nonce: &[u8],
        ciphertext: Vec<u8>,
    ) -> Result<Self, AuthError> {
        if format_version != 1 {
            return Err(AuthError::storage_unavailable());
        }
        validate_key_id(&key_id)?;
        let nonce = nonce
            .try_into()
            .map_err(|_| AuthError::storage_unavailable())?;
        if ciphertext.len() < 16 {
            return Err(AuthError::storage_unavailable());
        }
        Ok(Self {
            format_version,
            algorithm,
            key_id,
            nonce,
            ciphertext,
        })
    }

    /// Returns the stable sealed-secret format version.
    #[must_use]
    pub const fn format_version(&self) -> u16 {
        self.format_version
    }

    /// Returns the authenticated-encryption algorithm identifier.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Returns the key identifier required to open the value.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the extended nonce for persistence.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 24] {
        &self.nonce
    }

    /// Returns the authenticated ciphertext for persistence.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedSecret")
            .field("format_version", &self.format_version)
            .field("algorithm", &self.algorithm)
            .field("key_id", &self.key_id)
            .field("nonce", &"[REDACTED]")
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

/// Versioned, keyed fingerprint of a proof used only for replay comparison.
///
/// Unlike an ordinary token digest, this is safe to persist for low-entropy
/// inputs such as a six-digit TOTP code: a stolen database does not contain
/// enough information to test guesses without the corresponding vault key.
#[derive(Clone)]
pub struct KeyedFingerprint {
    format_version: u16,
    key_id: String,
    digest: TokenDigest,
}

impl KeyedFingerprint {
    /// Reconstructs a fingerprint read from trusted storage.
    pub fn from_parts(
        format_version: u16,
        key_id: String,
        digest: &[u8],
    ) -> Result<Self, AuthError> {
        if format_version != 1 {
            return Err(AuthError::storage_unavailable());
        }
        validate_key_id(&key_id)?;
        Ok(Self {
            format_version,
            key_id,
            digest: TokenDigest::from_slice(digest)?,
        })
    }

    /// Algorithm/encoding version required to validate a stored value.
    #[must_use]
    pub const fn format_version(&self) -> u16 {
        self.format_version
    }

    /// Key required to recompute this fingerprint after a rotation.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Fixed-width value suitable for persistence.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.digest.as_bytes()
    }

    /// Compares the key version and digest without short-circuiting the digest.
    #[must_use]
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        let digest_equal = self.digest.constant_time_eq(&other.digest);
        self.format_version == other.format_version && self.key_id == other.key_id && digest_equal
    }
}

impl fmt::Debug for KeyedFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyedFingerprint")
            .field("format_version", &self.format_version)
            .field("key_id", &self.key_id)
            .field("digest", &"[REDACTED]")
            .finish()
    }
}

/// One host-provided versioned vault key.
pub struct VaultKey {
    id: String,
    material: SecretBytes,
}

impl VaultKey {
    /// Validates a configured key identifier (letters, digits, `.`, `_`
    /// and `-`) and a 256-bit key. The `root:N` identifiers belong to the
    /// keys a [`RootKeyring`] derives, which come from
    /// [`RootKeyring::vault_keys`].
    pub fn new(id: impl Into<String>, material: SecretBytes) -> Result<Self, AuthError> {
        let id = id.into();
        validate_legacy_key_id(&id)?;
        if material.len() != 32 {
            return Err(AuthError::new(
                sdk_auth_error::ErrorCode::Misconfigured,
                "vault keys must contain exactly 32 bytes",
                false,
            ));
        }
        Ok(Self { id, material })
    }

    /// A subkey of a root keyring, under its `root:N` identifier.
    pub(crate) const fn derived(id: String, material: SecretBytes) -> Self {
        Self { id, material }
    }

    /// Returns the non-secret key identifier persisted with each ciphertext.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultKey")
            .field("id", &self.id)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// Authenticated secret-protection boundary injected into the core.
pub trait SecretVault: Send + Sync {
    /// Encrypts bytes with the active key and supplied associated data.
    fn seal(&self, plaintext: &[u8], associated_data: &[u8]) -> Result<SealedSecret, AuthError>;

    /// Authenticates and decrypts a persisted secret.
    fn open(&self, sealed: &SealedSecret, associated_data: &[u8])
    -> Result<SecretBytes, AuthError>;

    /// Computes a domain-separated, keyed fingerprint without persisting a
    /// low-entropy proof. `None` selects the active key; a stored key id
    /// permits comparison during key rotation. Unknown keys fail closed.
    fn fingerprint(
        &self,
        _key_id: Option<&str>,
        _value: &[u8],
        _associated_data: &[u8],
    ) -> Result<KeyedFingerprint, AuthError> {
        // Existing vault adapters still compile but cannot opt into replay
        // until they provide the same keyed, rotation-aware guarantee.
        Err(AuthError::crypto_failure())
    }

    /// Returns the identifier used for new ciphertexts.
    fn active_key_id(&self) -> &str;
}

/// XChaCha20-Poly1305 keyring with one active encryption key.
pub struct XChaCha20Vault {
    active_key_id: String,
    keys: HashMap<String, SecretBytes>,
}

impl XChaCha20Vault {
    /// Builds a vault, rejecting duplicates and missing active keys.
    pub fn new(active_key_id: impl Into<String>, keys: Vec<VaultKey>) -> Result<Self, AuthError> {
        let active_key_id = active_key_id.into();
        validate_key_id(&active_key_id)?;
        let mut keyring = HashMap::with_capacity(keys.len());
        for key in keys {
            if keyring.insert(key.id, key.material).is_some() {
                return Err(AuthError::new(
                    sdk_auth_error::ErrorCode::Misconfigured,
                    "vault key identifiers must be unique",
                    false,
                ));
            }
        }
        if !keyring.contains_key(&active_key_id) {
            return Err(AuthError::new(
                sdk_auth_error::ErrorCode::Misconfigured,
                "the active vault key is missing",
                false,
            ));
        }
        Ok(Self {
            active_key_id,
            keys: keyring,
        })
    }
}

impl SecretVault for XChaCha20Vault {
    fn seal(&self, plaintext: &[u8], associated_data: &[u8]) -> Result<SealedSecret, AuthError> {
        if plaintext.is_empty() {
            return Err(AuthError::crypto_failure());
        }
        let material = self
            .keys
            .get(&self.active_key_id)
            .ok_or_else(AuthError::crypto_failure)?;
        let cipher = XChaCha20Poly1305::new_from_slice(material.expose_secret())
            .map_err(|_| AuthError::crypto_failure())?;
        let mut nonce = [0_u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let nonce_value =
            XNonce::try_from(nonce.as_slice()).map_err(|_| AuthError::crypto_failure())?;
        let ciphertext = cipher
            .encrypt(
                &nonce_value,
                Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| AuthError::crypto_failure())?;
        Ok(SealedSecret {
            format_version: 1,
            algorithm: AeadAlgorithm::XChaCha20Poly1305,
            key_id: self.active_key_id.clone(),
            nonce,
            ciphertext,
        })
    }

    fn open(
        &self,
        sealed: &SealedSecret,
        associated_data: &[u8],
    ) -> Result<SecretBytes, AuthError> {
        if sealed.format_version != 1 || sealed.algorithm != AeadAlgorithm::XChaCha20Poly1305 {
            return Err(AuthError::crypto_failure());
        }
        let material = self
            .keys
            .get(sealed.key_id())
            .ok_or_else(AuthError::crypto_failure)?;
        let cipher = XChaCha20Poly1305::new_from_slice(material.expose_secret())
            .map_err(|_| AuthError::crypto_failure())?;
        let nonce =
            XNonce::try_from(sealed.nonce().as_slice()).map_err(|_| AuthError::crypto_failure())?;
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: sealed.ciphertext(),
                    aad: associated_data,
                },
            )
            .map(SecretBytes::new)
            .map_err(|_| AuthError::crypto_failure())
    }

    fn fingerprint(
        &self,
        key_id: Option<&str>,
        value: &[u8],
        associated_data: &[u8],
    ) -> Result<KeyedFingerprint, AuthError> {
        if associated_data.is_empty() {
            return Err(AuthError::crypto_failure());
        }
        let key_id = key_id.unwrap_or(&self.active_key_id);
        let material = self
            .keys
            .get(key_id)
            .ok_or_else(AuthError::crypto_failure)?;
        let derived = Zeroizing::new(blake3::derive_key(
            "sdk-auth-v1-vault-proof-fingerprint",
            material.expose_secret(),
        ));
        let mut hasher = blake3::Hasher::new_keyed(&derived);
        hasher.update(
            &u64::try_from(associated_data.len())
                .map_err(|_| AuthError::crypto_failure())?
                .to_be_bytes(),
        );
        hasher.update(associated_data);
        hasher.update(value);
        Ok(KeyedFingerprint {
            format_version: 1,
            key_id: key_id.to_owned(),
            digest: TokenDigest(*hasher.finalize().as_bytes()),
        })
    }

    fn active_key_id(&self) -> &str {
        &self.active_key_id
    }
}

/// A key id read back from storage or chosen to seal: a configured id or a
/// canonical `root:N`.
fn validate_key_id(value: &str) -> Result<(), AuthError> {
    if is_legacy_key_id(value) || Generation::from_key_id(value).is_some() {
        return Ok(());
    }
    Err(invalid_key_id())
}

/// A key id from configuration: `root:N` is never one.
fn validate_legacy_key_id(value: &str) -> Result<(), AuthError> {
    if Generation::from_key_id(value).is_some() {
        return Err(AuthError::new(
            sdk_auth_error::ErrorCode::Misconfigured,
            "root:N key identifiers belong to keys derived from a root key",
            false,
        ));
    }
    if is_legacy_key_id(value) {
        Ok(())
    } else {
        Err(invalid_key_id())
    }
}

fn is_legacy_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn invalid_key_id() -> AuthError {
    AuthError::new(
        sdk_auth_error::ErrorCode::Misconfigured,
        "vault key identifier is invalid",
        false,
    )
}

/// Argon2id parameters controlled by configuration and recorded in PHC output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Settings {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of iterations.
    pub iterations: u32,
    /// Degree of parallelism.
    pub parallelism: u32,
}

impl Default for Argon2Settings {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// The Argon2id configurations the OWASP Password Storage Cheat Sheet lists as
/// equivalent: minimum memory in KiB and minimum iterations, from the cheapest
/// in CPU to the cheapest in memory. The first three are the ones the OWASP
/// ASVS 5.0 appendix C approves; the last two are not in that appendix.
const ARGON2_EQUIVALENCE: [(u32, u32); 5] = [
    (47_104, 1),
    (19_456, 2),
    (12_288, 3),
    (9_216, 4),
    (7_168, 5),
];
/// Ceilings against a typing mistake (a byte count for KiB) and self-inflicted
/// denial of service: 1 GiB, ten passes, eight lanes.
const ARGON2_MAX_MEMORY_KIB: u32 = 1_048_576;
const ARGON2_MAX_ITERATIONS: u32 = 10;
const ARGON2_MAX_PARALLELISM: u32 = 8;

/// Ceilings on the cost a *stored* hash may declare, read before it is verified.
/// Far above what [`Argon2Settings::validate`] accepts, because deployments from
/// before the table could hold t above 10; they only stop a tampered hash from
/// allocating terabytes or looping for hours at login.
const STORED_MAX_MEMORY_KIB: u32 = 4 * 1_048_576;
const STORED_MAX_ITERATIONS: u32 = 64;
const STORED_MAX_PARALLELISM: u32 = 64;

impl Argon2Settings {
    /// Checks the parameters against the OWASP equivalence table.
    ///
    /// Accepted when some row has `memory_kib` and `iterations` at least as large
    /// as its pair, `parallelism` is between 1 and 8, memory is at most 1 GiB and
    /// iterations at most 10. The degree of parallelism does not count toward the
    /// floor. There is no clamp and no fallback to the default.
    ///
    /// # Errors
    ///
    /// `Misconfigured` when the parameters are below the table or above a ceiling.
    pub fn validate(&self) -> Result<(), AuthError> {
        let on_table = ARGON2_EQUIVALENCE
            .iter()
            .any(|&(memory, passes)| self.memory_kib >= memory && self.iterations >= passes);
        if !on_table
            || self.memory_kib > ARGON2_MAX_MEMORY_KIB
            || self.iterations > ARGON2_MAX_ITERATIONS
            || self.parallelism == 0
            || self.parallelism > ARGON2_MAX_PARALLELISM
        {
            return Err(AuthError::new(
                sdk_auth_error::ErrorCode::Misconfigured,
                "argon2id parameters are outside the OWASP equivalence table",
                false,
            ));
        }
        Ok(())
    }

    /// Whether the parameters also meet one of the three configurations of the
    /// OWASP ASVS 5.0 appendix C (requirement 11.4.2). The two cheapest-in-memory
    /// rows of the equivalence table do not, and a host that runs them should say so.
    #[must_use]
    pub fn meets_asvs_appendix_c(&self) -> bool {
        ARGON2_EQUIVALENCE
            .iter()
            .take(3)
            .any(|&(memory, passes)| self.memory_kib >= memory && self.iterations >= passes)
    }
}

/// Argon2id password engine with a precomputed dummy credential.
pub struct Argon2PasswordEngine {
    settings: Argon2Settings,
    dummy_hash: String,
}

impl Argon2PasswordEngine {
    /// Creates the recommended engine and prepares an enumeration-resistant hash.
    pub fn recommended() -> Result<Self, AuthError> {
        Self::new(Argon2Settings::default())
    }

    /// Creates an engine after checking the parameters with
    /// [`Argon2Settings::validate`].
    pub fn new(settings: Argon2Settings) -> Result<Self, AuthError> {
        settings.validate()?;
        let mut engine = Self {
            settings,
            dummy_hash: String::new(),
        };
        let dummy = SecretString::new("sdk-auth-dummy-password-material");
        engine.dummy_hash = engine.hash_internal(&dummy)?;
        Ok(engine)
    }

    fn argon2(&self) -> Result<Argon2<'static>, AuthError> {
        let params = Params::new(
            self.settings.memory_kib,
            self.settings.iterations,
            self.settings.parallelism,
            None,
        )
        .map_err(|_| AuthError::crypto_failure())?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    fn hash_internal(&self, password: &SecretString) -> Result<String, AuthError> {
        let salt = SaltString::generate(&mut OsRng);
        self.argon2()?
            .hash_password(password.expose_secret().as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|_| AuthError::crypto_failure())
    }
}

impl PasswordEngine for Argon2PasswordEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        self.hash_internal(password)
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        let parsed = PasswordHash::new(encoded).map_err(|_| AuthError::crypto_failure())?;
        let beyond = |name: &str, ceiling: u32| {
            parsed
                .params
                .get_decimal(name)
                .is_some_and(|stored| stored > ceiling)
        };
        if beyond("m", STORED_MAX_MEMORY_KIB)
            || beyond("t", STORED_MAX_ITERATIONS)
            || beyond("p", STORED_MAX_PARALLELISM)
            || Params::try_from(&parsed).is_err()
        {
            // A tampered or corrupt record (a cost beyond the ceiling, or one Argon2
            // itself refuses: t or p of zero, m below 8p, a number past u32): answer
            // as for a wrong password, on the same time path as an unknown account
            // (a verify against the dummy).
            tracing::warn!(
                "a stored password hash declares an Argon2 cost Argon2 will not run; treated as a wrong password"
            );
            if !std::ptr::eq(encoded, self.dummy_hash.as_str()) {
                let _verified = self.verify(password, &self.dummy_hash)?;
            }
            return Ok(false);
        }
        Ok(self
            .argon2()?
            .verify_password(password.expose_secret().as_bytes(), &parsed)
            .is_ok())
    }

    fn fake_verify(&self, password: &SecretString) -> Result<(), AuthError> {
        let _verified = self.verify(password, &self.dummy_hash)?;
        Ok(())
    }

    /// Reports whether a stored hash should be replaced on the next successful
    /// verification.
    ///
    /// The comparison is deliberately **upgrade-only**: a hash is rehashed when
    /// any stored cost is *below* the configured cost, never when it is above.
    ///
    /// An equality comparison would treat a stronger stored hash as stale and
    /// rewrite it with the weaker current settings, silently downgrading the
    /// credential on the user's next login. That is the opposite of what a
    /// rehash policy exists for, and it happens exactly when an operator rolls
    /// parameters back — a moment when password strength matters most.
    ///
    /// An unparsable hash is always replaced: it cannot be verified anyway.
    fn needs_rehash(&self, encoded: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(encoded) else {
            return true;
        };

        // A missing parameter means the stored hash does not declare that cost,
        // so it cannot be proven to meet the floor. Treat it as below.
        let below = |stored: Option<u32>, configured: u32| stored.is_none_or(|v| v < configured);

        below(parsed.params.get_decimal("m"), self.settings.memory_kib)
            || below(parsed.params.get_decimal("t"), self.settings.iterations)
            || below(parsed.params.get_decimal("p"), self.settings.parallelism)
    }
}

/// Operating-system-backed token generator.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsTokenGenerator;

impl TokenGenerator for OsTokenGenerator {
    fn generate(&self) -> Result<OpaqueToken, AuthError> {
        let mut bytes = [0_u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let encoded = URL_SAFE_NO_PAD.encode(bytes);
        bytes.zeroize();
        Ok(OpaqueToken::new(encoded))
    }
}

/// Computes a fixed-width BLAKE3 digest of an opaque token.
#[must_use]
pub fn digest_token(token: &OpaqueToken) -> TokenDigest {
    TokenDigest(*blake3::hash(token.expose_secret().as_bytes()).as_bytes())
}

/// Computes a digest directly from trusted token text crossing an FFI boundary.
#[must_use]
pub fn digest_token_text(token: &SecretString) -> TokenDigest {
    TokenDigest(*blake3::hash(token.expose_secret().as_bytes()).as_bytes())
}

/// Newly generated API-key credential and its public identifier.
pub struct GeneratedApiKey {
    /// Public identifier embedded in the credential for indexed lookup.
    pub id: ApiKeyId,
    /// Bearer credential returned exactly once.
    pub credential: OpaqueToken,
    /// Persistable digest of the complete credential.
    pub digest: TokenDigest,
}

impl fmt::Debug for GeneratedApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GeneratedApiKey")
            .field("id", &self.id)
            .field("credential", &"[REDACTED]")
            .field("digest", &self.digest)
            .finish()
    }
}

/// Validated API-key lookup material parsed from an untrusted credential.
#[derive(Debug, Clone, Copy)]
pub struct ParsedApiKey {
    /// Public key identifier.
    pub id: ApiKeyId,
    /// Digest compared with the stored digest in constant time.
    pub digest: TokenDigest,
}

/// Generates a secret-scanning-friendly, versioned 256-bit API key.
pub fn generate_api_key(generator: &dyn TokenGenerator) -> Result<GeneratedApiKey, AuthError> {
    let id = ApiKeyId::new();
    let entropy = generator.generate()?;
    let body = format!("ska_v1_{id}_{}", entropy.expose_secret());
    let checksum = checksum(&body);
    let credential = OpaqueToken::new(format!("{body}_{checksum}"));
    let digest = digest_token(&credential);
    Ok(GeneratedApiKey {
        id,
        credential,
        digest,
    })
}

/// Parses an API key without exposing whether its public identifier exists.
pub fn parse_api_key(credential: &SecretString) -> Result<ParsedApiKey, AuthError> {
    let raw = credential.expose_secret();
    let remainder = raw
        .strip_prefix("ska_v1_")
        .ok_or_else(AuthError::invalid_credentials)?;
    let (id, secret_and_checksum) = remainder
        .split_once('_')
        .ok_or_else(AuthError::invalid_credentials)?;
    let (secret, supplied_checksum) = secret_and_checksum
        .rsplit_once('_')
        .ok_or_else(AuthError::invalid_credentials)?;
    if secret.len() != 43
        || !secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || supplied_checksum.len() != 8
    {
        return Err(AuthError::invalid_credentials());
    }
    let body = format!("ska_v1_{id}_{secret}");
    if !bool::from(
        checksum(&body)
            .as_bytes()
            .ct_eq(supplied_checksum.as_bytes()),
    ) {
        return Err(AuthError::invalid_credentials());
    }
    Ok(ParsedApiKey {
        id: ApiKeyId::parse(id).map_err(|_| AuthError::invalid_credentials())?,
        digest: digest_token_text(credential),
    })
}

fn checksum(value: &str) -> String {
    let digest = blake3::hash(value.as_bytes());
    let mut encoded = String::with_capacity(8);
    for byte in &digest.as_bytes()[..4] {
        use std::fmt::Write as _;
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_round_trip_and_rehash_policy() -> Result<(), AuthError> {
        let engine = Argon2PasswordEngine::recommended()?;
        let password = SecretString::new("a sufficiently long password");
        let encoded = engine.hash(&password)?;
        assert!(engine.verify(&password, &encoded)?);
        assert!(!engine.verify(&SecretString::new("a different long password"), &encoded)?);
        assert!(!engine.needs_rehash(&encoded));
        Ok(())
    }

    #[test]
    fn generated_tokens_are_unique_and_redacted() -> Result<(), AuthError> {
        let first = OsTokenGenerator.generate()?;
        let second = OsTokenGenerator.generate()?;
        assert_ne!(first.expose_secret(), second.expose_secret());
        assert_eq!(
            format!("{first:?}"),
            "OpaqueToken(SecretString([REDACTED]))"
        );
        assert!(!digest_token(&first).constant_time_eq(&digest_token(&second)));
        Ok(())
    }

    #[test]
    fn email_otp_codes_are_eight_digits_and_use_keyed_context_digests() -> Result<(), AuthError> {
        let first = Blake3EmailOtpEngine::new(SecretBytes::new(vec![0x11; 32]))?;
        let second = Blake3EmailOtpEngine::new(SecretBytes::new(vec![0x22; 32]))?;
        let realm = RealmId::new();
        let code = first.generate()?;
        assert_eq!(code.expose_secret().len(), 8);
        assert!(
            code.expose_secret()
                .bytes()
                .all(|byte| byte.is_ascii_digit())
        );

        let digest = first.digest(realm, "person@example.com", &code);
        assert!(digest.constant_time_eq(&first.digest(realm, "person@example.com", &code)));
        assert!(!digest.constant_time_eq(&first.digest(realm, "other@example.com", &code)));
        assert!(!digest.constant_time_eq(&second.digest(realm, "person@example.com", &code)));
        assert!(!format!("{first:?}").contains(code.expose_secret()));
        Ok(())
    }

    #[test]
    fn api_key_format_round_trips_and_rejects_tampering() -> Result<(), AuthError> {
        let generated = generate_api_key(&OsTokenGenerator)?;
        let supplied = SecretString::new(generated.credential.expose_secret());
        let parsed = parse_api_key(&supplied)?;
        assert_eq!(parsed.id, generated.id);
        assert!(parsed.digest.constant_time_eq(&generated.digest));
        let mut tampered = generated.credential.expose_secret().to_owned();
        tampered.push('0');
        assert!(parse_api_key(&SecretString::new(tampered)).is_err());
        assert!(!format!("{generated:?}").contains(generated.credential.expose_secret()));
        Ok(())
    }

    #[test]
    fn rejects_weak_parameters_and_invalid_persisted_data() {
        let weak = Argon2PasswordEngine::new(Argon2Settings {
            memory_kib: 1_024,
            iterations: 1,
            parallelism: 0,
        });
        assert!(weak.is_err());
        assert!(TokenDigest::from_slice(&[0_u8; 31]).is_err());
        let digest = TokenDigest::from_slice(&[7_u8; 32]);
        assert!(digest.is_ok());
        assert!(
            digest
                .as_ref()
                .is_ok_and(|value| value.constant_time_eq(value))
        );
        assert_eq!(
            digest.as_ref().map(|value| format!("{value:?}")).ok(),
            Some("TokenDigest([REDACTED])".to_owned())
        );
    }

    #[test]
    fn fake_verification_and_rehash_detection_are_safe() -> Result<(), AuthError> {
        let engine = Argon2PasswordEngine::recommended()?;
        let password = SecretString::new("a sufficiently long password");
        engine.fake_verify(&password)?;
        assert!(engine.needs_rehash("not-a-phc-string"));
        assert!(engine.verify(&password, "broken").is_err());
        assert_eq!(
            digest_token_text(&password).as_bytes(),
            blake3::hash(password.expose_secret().as_bytes()).as_bytes()
        );
        Ok(())
    }

    /// A hash stored with *stronger* costs must be left alone.
    ///
    /// Rehashing it would rewrite the credential with the weaker current
    /// settings on the user's next login — a silent downgrade. This is the
    /// behaviour an equality comparison used to produce.
    #[test]
    fn stronger_stored_hash_is_never_downgraded() -> Result<(), AuthError> {
        let current = Argon2PasswordEngine::recommended()?;
        let password = SecretString::new("a sufficiently long password");

        for stronger in [
            Argon2Settings {
                memory_kib: 19_456,
                iterations: 3,
                parallelism: 1,
            },
            Argon2Settings {
                memory_kib: 65_536,
                iterations: 2,
                parallelism: 1,
            },
            Argon2Settings {
                memory_kib: 19_456,
                iterations: 2,
                parallelism: 4,
            },
        ] {
            let engine = Argon2PasswordEngine::new(stronger)?;
            let encoded = engine.hash(&password)?;
            assert!(
                !current.needs_rehash(&encoded),
                "stronger hash flagged for rehash: {stronger:?}"
            );
            // The stronger hash must still verify against the current engine:
            // the cost parameters travel inside the PHC string.
            assert!(current.verify(&password, &encoded)?);
        }

        Ok(())
    }

    /// A hash stored below any configured cost must be upgraded.
    #[test]
    fn weaker_stored_hash_is_upgraded() -> Result<(), AuthError> {
        let password = SecretString::new("a sufficiently long password");

        // The engine floor forbids building a weaker engine, so the weaker PHC
        // string is produced with the raw Argon2 primitive.
        let weak_params =
            Params::new(19_456, 2, 1, None).map_err(|_| AuthError::crypto_failure())?;
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, weak_params);
        let salt = SaltString::generate(&mut OsRng);
        let encoded = weak
            .hash_password(password.expose_secret().as_bytes(), &salt)
            .map_err(|_| AuthError::crypto_failure())?
            .to_string();

        let stronger = Argon2PasswordEngine::new(Argon2Settings {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 2,
        })?;
        assert!(stronger.needs_rehash(&encoded));

        Ok(())
    }

    /// A stored hash may declare any cost up to a ceiling far above the table, but
    /// not beyond it: a tampered record must not hang or exhaust the login.
    #[test]
    fn a_stored_hash_beyond_the_ceiling_is_a_wrong_password() -> Result<(), AuthError> {
        let engine = Argon2PasswordEngine::recommended()?;
        let password = SecretString::new("a sufficiently long password");
        let encoded = engine.hash(&password)?;
        assert!(engine.verify(&password, &encoded)?);
        for (from, to) in [
            ("t=2", "t=4294967295"),
            ("t=2", "t=65"),
            ("m=19456", "m=4294967295"),
            ("m=19456", "m=4194305"),
            ("p=1", "p=65"),
            ("p=1", "p=536870912"),
            // What Argon2 itself will not run: zero passes or lanes, memory
            // below 8 per lane, a number past u32.
            ("t=2", "t=0"),
            ("p=1", "p=0"),
            ("m=19456", "m=7"),
            ("m=19456", "m=99999999999"),
        ] {
            let tampered = encoded.replacen(from, to, 1);
            assert_ne!(tampered, encoded, "{to}");
            assert!(!engine.verify(&password, &tampered)?, "{to}");
        }
        // The ceilings themselves still verify (`>` and not `>=`): t=64 and p=64
        // are cheap enough to run at the table's smallest memory. Memory at the
        // ceiling (4 GiB) is not, so its edge is not run here.
        for (memory_kib, iterations, parallelism) in [(7_168, 64, 1), (7_168, 5, 64)] {
            let params = Params::new(memory_kib, iterations, parallelism, None)
                .map_err(|_| AuthError::crypto_failure())?;
            let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password(
                    password.expose_secret().as_bytes(),
                    &SaltString::generate(&mut OsRng),
                )
                .map_err(|_| AuthError::crypto_failure())?
                .to_string();
            assert!(
                engine.verify(&password, &hash)?,
                "m={memory_kib} t={iterations} p={parallelism}"
            );
        }
        Ok(())
    }

    /// A hash matching the configured cost exactly needs no work.
    #[test]
    fn matching_stored_hash_is_left_alone() -> Result<(), AuthError> {
        let engine = Argon2PasswordEngine::recommended()?;
        let password = SecretString::new("a sufficiently long password");
        let encoded = engine.hash(&password)?;
        assert!(!engine.needs_rehash(&encoded));
        Ok(())
    }

    #[test]
    fn vault_authenticates_aad_ciphertext_and_key_version() -> Result<(), AuthError> {
        let old = VaultKey::new("old-v1", SecretBytes::new(vec![0x11; 32]))?;
        let old_vault = XChaCha20Vault::new("old-v1", vec![old])?;
        let sealed = old_vault.seal(b"totp seed material", b"realm|user|factor")?;
        assert_eq!(sealed.format_version(), 1);
        assert_eq!(sealed.algorithm(), AeadAlgorithm::XChaCha20Poly1305);
        assert_eq!(sealed.key_id(), "old-v1");
        assert_eq!(
            old_vault
                .open(&sealed, b"realm|user|factor")?
                .expose_secret(),
            b"totp seed material"
        );
        assert!(old_vault.open(&sealed, b"other realm").is_err());

        let mut ciphertext = sealed.ciphertext().to_vec();
        ciphertext[0] ^= 1;
        let tampered =
            SealedSecret::from_parts(sealed.key_id().to_owned(), sealed.nonce(), ciphertext)?;
        assert!(old_vault.open(&tampered, b"realm|user|factor").is_err());

        let rotated = XChaCha20Vault::new(
            "new-v2",
            vec![
                VaultKey::new("old-v1", SecretBytes::new(vec![0x11; 32]))?,
                VaultKey::new("new-v2", SecretBytes::new(vec![0x22; 32]))?,
            ],
        )?;
        assert_eq!(
            rotated.open(&sealed, b"realm|user|factor")?.expose_secret(),
            b"totp seed material"
        );
        assert_eq!(
            rotated.seal(b"next", b"realm|user|factor")?.key_id(),
            "new-v2"
        );
        let new_only = XChaCha20Vault::new(
            "new-v2",
            vec![VaultKey::new("new-v2", SecretBytes::new(vec![0x22; 32]))?],
        )?;
        assert!(new_only.open(&sealed, b"realm|user|factor").is_err());
        Ok(())
    }

    #[test]
    fn vault_fingerprint_hides_low_entropy_proof_and_survives_key_rotation() -> Result<(), AuthError>
    {
        let old_vault = XChaCha20Vault::new(
            "old-v1",
            vec![VaultKey::new("old-v1", SecretBytes::new(vec![0x11; 32]))?],
        )?;
        let proof = b"123456";
        let context = b"flow-mfa|realm-a|flow-a";
        let original = old_vault.fingerprint(None, proof, context)?;
        assert_eq!(original.format_version(), 1);
        assert_eq!(original.key_id(), "old-v1");
        assert!(original.constant_time_eq(&KeyedFingerprint::from_parts(
            1,
            original.key_id().to_owned(),
            original.as_bytes(),
        )?));
        assert!(KeyedFingerprint::from_parts(2, "old-v1".to_owned(), original.as_bytes()).is_err());
        assert!(!format!("{original:?}").contains("123456"));
        assert!(original.constant_time_eq(&old_vault.fingerprint(None, proof, context)?));
        assert!(!original.constant_time_eq(&old_vault.fingerprint(None, b"123457", context)?));
        assert!(!original.constant_time_eq(&old_vault.fingerprint(
            None,
            proof,
            b"flow-mfa|realm-b|flow-a",
        )?));

        let rotated = XChaCha20Vault::new(
            "new-v2",
            vec![
                VaultKey::new("old-v1", SecretBytes::new(vec![0x11; 32]))?,
                VaultKey::new("new-v2", SecretBytes::new(vec![0x22; 32]))?,
            ],
        )?;
        assert!(original.constant_time_eq(&rotated.fingerprint(
            Some(original.key_id()),
            proof,
            context,
        )?));
        assert!(!original.constant_time_eq(&rotated.fingerprint(None, proof, context)?));
        let new_only = XChaCha20Vault::new(
            "new-v2",
            vec![VaultKey::new("new-v2", SecretBytes::new(vec![0x22; 32]))?],
        )?;
        assert!(
            new_only
                .fingerprint(Some(original.key_id()), proof, context)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn software_provider_is_explicitly_non_fips_and_versioned() -> Result<(), AuthError> {
        let provider = SoftwareCryptoProvider::new(
            Arc::new(Argon2PasswordEngine::recommended()?),
            Arc::new(OsTokenGenerator),
            Arc::new(XChaCha20Vault::new(
                "active-v1",
                vec![VaultKey::new(
                    "active-v1",
                    SecretBytes::new(vec![0x42; 32]),
                )?],
            )?),
        );
        let metadata = provider.metadata();
        assert_eq!(metadata.provider_id, "sdk-auth-software-v1");
        assert_eq!(metadata.sealed_secret_format, 1);
        assert!(!metadata.fips_validated);
        assert_eq!(provider.secret_vault().active_key_id(), "active-v1");
        assert_eq!(
            AeadAlgorithm::XChaCha20Poly1305.as_str(),
            "xchacha20_poly1305"
        );
        assert_eq!(
            AeadAlgorithm::parse("xchacha20_poly1305")?,
            AeadAlgorithm::XChaCha20Poly1305
        );
        assert!(AeadAlgorithm::parse("unknown").is_err());
        assert!(
            SealedSecret::from_versioned_parts(
                2,
                AeadAlgorithm::XChaCha20Poly1305,
                "active-v1".to_owned(),
                &[0; 24],
                vec![0; 16],
            )
            .is_err()
        );
        assert!(provider.password_engine().needs_rehash("invalid"));
        assert!(
            !provider
                .token_generator()
                .generate()?
                .expose_secret()
                .is_empty()
        );
        Ok(())
    }
}
