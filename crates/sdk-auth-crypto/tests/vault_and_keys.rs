//! Public contract of the cryptographic primitives: misconfiguration and
//! tampered persisted data fail closed, and no key material, nonce,
//! ciphertext or credential appears in `Debug` output.

use sdk_auth_crypto::{
    AeadAlgorithm, Argon2PasswordEngine, Argon2Settings, Blake3EmailOtpEngine,
    EmailOtpCodeEngine as _, KeyedFingerprint, OsTokenGenerator, PasswordEngine as _, SealedSecret,
    SecretVault, TokenDigest, VaultKey, XChaCha20Vault, generate_api_key, parse_api_key,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{RealmId, SecretBytes, SecretString};

fn code_of<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

fn key(id: &str, byte: u8) -> Result<VaultKey, AuthError> {
    VaultKey::new(id, SecretBytes::new(vec![byte; 32]))
}

#[test]
fn vault_keys_must_be_256_bits_with_a_safe_identifier() -> Result<(), AuthError> {
    for length in [0, 16, 31, 33, 64] {
        assert_eq!(
            code_of(VaultKey::new("auth-v1", SecretBytes::new(vec![1; length]))),
            Some(ErrorCode::Misconfigured),
            "{length}-byte key must be refused"
        );
    }
    let too_long = "k".repeat(65);
    for id in ["", too_long.as_str(), "auth/v1", "auth v1", "ключ"] {
        assert_eq!(
            code_of(key(id, 1)),
            Some(ErrorCode::Misconfigured),
            "{id:?} must be refused"
        );
    }
    let accepted = key("auth_2026.12-v1", 1)?;
    assert_eq!(accepted.id(), "auth_2026.12-v1");
    Ok(())
}

#[test]
fn vault_key_debug_output_hides_the_material() -> Result<(), AuthError> {
    let rendered = format!("{:?}", key("auth-v1", 0xAB)?);
    assert!(rendered.contains("auth-v1"));
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("171"), "{rendered}");
    Ok(())
}

#[test]
fn a_keyring_needs_unique_ids_and_its_active_key() -> Result<(), AuthError> {
    assert_eq!(
        code_of(XChaCha20Vault::new(
            "auth-v1",
            vec![key("auth-v1", 1)?, key("auth-v1", 2)?],
        )),
        Some(ErrorCode::Misconfigured),
        "two keys under one id would make decryption ambiguous"
    );
    assert_eq!(
        code_of(XChaCha20Vault::new("auth-v2", vec![key("auth-v1", 1)?])),
        Some(ErrorCode::Misconfigured)
    );
    assert_eq!(
        code_of(XChaCha20Vault::new("bad id", vec![key("auth-v1", 1)?])),
        Some(ErrorCode::Misconfigured)
    );
    assert_eq!(
        code_of(XChaCha20Vault::new("auth-v1", Vec::new())),
        Some(ErrorCode::Misconfigured)
    );
    Ok(())
}

#[test]
fn the_vault_refuses_empty_plaintext_and_unbound_fingerprints() -> Result<(), AuthError> {
    let vault = XChaCha20Vault::new("auth-v1", vec![key("auth-v1", 1)?])?;
    assert_eq!(vault.active_key_id(), "auth-v1");
    assert_eq!(
        code_of(vault.seal(b"", b"realm|user")),
        Some(ErrorCode::CryptoFailure)
    );
    assert_eq!(
        code_of(vault.fingerprint(None, b"123456", b"")),
        Some(ErrorCode::CryptoFailure),
        "a fingerprint without context could be replayed across purposes"
    );
    assert_eq!(
        code_of(vault.fingerprint(Some("unknown-v9"), b"123456", b"context")),
        Some(ErrorCode::CryptoFailure)
    );
    Ok(())
}

#[test]
fn sealed_values_round_trip_through_their_persisted_parts() -> Result<(), AuthError> {
    let vault = XChaCha20Vault::new("auth-v1", vec![key("auth-v1", 1)?])?;
    let sealed = vault.seal(b"totp seed", b"realm|user|factor")?;
    let restored = SealedSecret::from_versioned_parts(
        sealed.format_version(),
        sealed.algorithm(),
        sealed.key_id().to_owned(),
        sealed.nonce(),
        sealed.ciphertext().to_vec(),
    )?;
    assert_eq!(restored, sealed);
    assert_eq!(
        vault.open(&restored, b"realm|user|factor")?.expose_secret(),
        b"totp seed"
    );
    // Two seals of the same plaintext never share a nonce or ciphertext.
    let again = vault.seal(b"totp seed", b"realm|user|factor")?;
    assert_ne!(again.nonce(), sealed.nonce());
    assert_ne!(again.ciphertext(), sealed.ciphertext());
    Ok(())
}

#[test]
fn malformed_persisted_ciphertexts_are_refused() {
    let nonce = [0_u8; 24];
    assert_eq!(
        code_of(SealedSecret::from_parts(
            "auth-v1".to_owned(),
            &nonce[..23],
            vec![0; 32],
        )),
        Some(ErrorCode::StorageUnavailable),
        "a truncated nonce must not be padded"
    );
    assert_eq!(
        code_of(SealedSecret::from_parts(
            "auth-v1".to_owned(),
            &nonce,
            vec![0; 15],
        )),
        Some(ErrorCode::StorageUnavailable),
        "a ciphertext shorter than its tag cannot be authentic"
    );
    assert_eq!(
        code_of(SealedSecret::from_parts(
            "auth/v1".to_owned(),
            &nonce,
            vec![0; 32],
        )),
        Some(ErrorCode::Misconfigured)
    );
    assert_eq!(
        code_of(SealedSecret::from_versioned_parts(
            0,
            AeadAlgorithm::XChaCha20Poly1305,
            "auth-v1".to_owned(),
            &nonce,
            vec![0; 32],
        )),
        Some(ErrorCode::StorageUnavailable)
    );
}

#[test]
fn sealed_secret_debug_output_hides_nonce_and_ciphertext() -> Result<(), AuthError> {
    let sealed = SealedSecret::from_parts("auth-v1".to_owned(), &[0x5A; 24], vec![0x6B; 40])?;
    let rendered = format!("{sealed:?}");
    assert!(rendered.contains("auth-v1"));
    assert!(rendered.contains("XChaCha20Poly1305"));
    assert!(!rendered.contains("90"), "nonce bytes leaked: {rendered}");
    assert!(
        !rendered.contains("107"),
        "ciphertext bytes leaked: {rendered}"
    );
    Ok(())
}

#[test]
fn keyed_fingerprints_from_storage_are_validated() -> Result<(), AuthError> {
    assert_eq!(
        code_of(KeyedFingerprint::from_parts(
            1,
            "auth-v1".to_owned(),
            &[0; 31]
        )),
        Some(ErrorCode::StorageUnavailable)
    );
    assert_eq!(
        code_of(KeyedFingerprint::from_parts(1, String::new(), &[0; 32])),
        Some(ErrorCode::Misconfigured)
    );
    let stored = KeyedFingerprint::from_parts(1, "auth-v1".to_owned(), &[3; 32])?;
    let other_key = KeyedFingerprint::from_parts(1, "auth-v2".to_owned(), &[3; 32])?;
    assert!(
        !stored.constant_time_eq(&other_key),
        "equal digests under different keys are different proofs"
    );
    Ok(())
}

/// A third-party vault that predates keyed fingerprints.
struct LegacyVault;

impl SecretVault for LegacyVault {
    fn seal(&self, _plaintext: &[u8], _associated_data: &[u8]) -> Result<SealedSecret, AuthError> {
        Err(AuthError::crypto_failure())
    }

    fn open(
        &self,
        _sealed: &SealedSecret,
        _associated_data: &[u8],
    ) -> Result<SecretBytes, AuthError> {
        Err(AuthError::crypto_failure())
    }

    fn active_key_id(&self) -> &str {
        "legacy-v1"
    }
}

#[test]
fn vaults_without_keyed_fingerprints_fail_closed() {
    assert_eq!(
        code_of(LegacyVault.fingerprint(None, b"123456", b"flow-mfa|realm|flow")),
        Some(ErrorCode::CryptoFailure)
    );
}

#[test]
fn email_otp_peppers_must_be_exactly_32_bytes() -> Result<(), AuthError> {
    for length in [0, 31, 33] {
        assert_eq!(
            code_of(Blake3EmailOtpEngine::new(SecretBytes::new(vec![1; length]))),
            Some(ErrorCode::Misconfigured)
        );
    }
    let engine = Blake3EmailOtpEngine::new(SecretBytes::new(vec![0x33; 32]))?;
    assert_eq!(format!("{engine:?}"), "Blake3EmailOtpEngine([REDACTED])");
    let code = SecretString::new("12345678");
    let first = RealmId::new();
    let second = RealmId::new();
    assert!(
        !engine
            .digest(first, "person@example.com", &code)
            .constant_time_eq(&engine.digest(second, "person@example.com", &code)),
        "the same code in another realm must not match"
    );
    Ok(())
}

#[test]
fn argon2_parameters_below_any_floor_are_refused() {
    for settings in [
        Argon2Settings {
            memory_kib: 19_455,
            ..Argon2Settings::default()
        },
        Argon2Settings {
            iterations: 1,
            ..Argon2Settings::default()
        },
        Argon2Settings {
            parallelism: 0,
            ..Argon2Settings::default()
        },
    ] {
        assert_eq!(
            code_of(Argon2PasswordEngine::new(settings)),
            Some(ErrorCode::Misconfigured),
            "{settings:?} must be refused"
        );
    }
}

#[test]
fn lanes_above_the_ceiling_fail_closed() {
    // Argon2 needs 8 KiB per lane, so 4096 lanes would fail inside the primitive;
    // the ceiling of eight lanes refuses them first.
    let settings = Argon2Settings {
        memory_kib: 19_456,
        iterations: 2,
        parallelism: 4_096,
    };
    assert_eq!(
        code_of(Argon2PasswordEngine::new(settings)),
        Some(ErrorCode::Misconfigured)
    );
}

#[test]
fn a_stored_hash_that_omits_a_cost_is_rehashed() -> Result<(), AuthError> {
    let engine = Argon2PasswordEngine::recommended()?;
    let password = SecretString::new("a sufficiently long password");
    let encoded = engine.hash(&password)?;
    assert!(!engine.needs_rehash(&encoded));
    let without_parallelism = encoded.replace(",p=1", "");
    assert_ne!(without_parallelism, encoded);
    assert!(
        engine.needs_rehash(&without_parallelism),
        "a hash that does not declare its cost cannot be proven to meet the floor"
    );
    Ok(())
}

#[test]
fn token_digests_round_trip_their_persisted_bytes() -> Result<(), AuthError> {
    let digest = TokenDigest::from_slice(&[9; 32])?;
    assert_eq!(digest.as_bytes(), &[9; 32]);
    assert_eq!(TokenDigest::from_slice(digest.as_bytes())?, digest);
    assert_eq!(
        code_of(TokenDigest::from_slice(&[9; 33])),
        Some(ErrorCode::StorageUnavailable)
    );
    Ok(())
}

fn checksum(body: &str) -> String {
    blake3::hash(body.as_bytes()).as_bytes()[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn malformed_api_keys_are_indistinguishable_invalid_credentials() -> Result<(), AuthError> {
    let generated = generate_api_key(&OsTokenGenerator)?;
    let valid = generated.credential.expose_secret().to_owned();
    let secret = "s".repeat(43);
    let bad_id_body = format!("ska_v1_not-an-id_{secret}");
    let bad_id = format!("{bad_id_body}_{}", checksum(&bad_id_body));
    let short_body = format!("ska_v1_{}_{}", generated.id, "s".repeat(42));
    let short = format!("{short_body}_{}", checksum(&short_body));
    let bad_char_body = format!("ska_v1_{}_{}", generated.id, "s".repeat(42) + "!");
    let bad_char = format!("{bad_char_body}_{}", checksum(&bad_char_body));
    // Right shape, wrong checksum: one hex digit of the checksum changed.
    let flipped = {
        let (body, last) = valid.split_at(valid.len() - 1);
        format!("{body}{}", if last == "0" { "1" } else { "0" })
    };
    for candidate in [
        String::new(),
        valid.replacen("ska_v1_", "ska_v2_", 1),
        "ska_v1_nounderscores".to_owned(),
        format!("ska_v1_{}", generated.id),
        format!("{valid}0"),
        bad_id,
        short,
        bad_char,
        flipped,
    ] {
        assert_eq!(
            code_of(parse_api_key(&SecretString::new(candidate.clone()))),
            Some(ErrorCode::InvalidCredentials),
            "{candidate:?} must be refused"
        );
    }
    Ok(())
}
