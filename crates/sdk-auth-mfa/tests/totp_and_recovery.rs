//! Public TOTP and recovery-code contract: RFC 6238 interoperability, a
//! bounded ±1-step window, replay refusal and strict input validation.

use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_mfa::{
    generate_recovery_codes, generate_totp_enrollment, matching_totp_counter,
    normalize_recovery_code,
};

/// RFC 6238 appendix B SHA-1 seed.
const RFC_SEED: &[u8] = b"12345678901234567890";

fn code_of<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[test]
fn rfc_6238_vectors_match_as_six_digit_codes() -> Result<(), AuthError> {
    // Appendix B lists eight digits; authenticators show the last six.
    for (seconds, code) in [
        (59_u64, "287082"),
        (1_111_111_109, "081804"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
    ] {
        assert_eq!(
            matching_totp_counter(RFC_SEED, code, seconds, None)?,
            Some(seconds / 30),
            "{code} at {seconds}"
        );
    }
    Ok(())
}

#[test]
fn codes_are_accepted_one_step_late_but_not_two() -> Result<(), AuthError> {
    // "287082" belongs to counter 1 (seconds 30..59).
    assert_eq!(
        matching_totp_counter(RFC_SEED, "287082", 89, None)?,
        Some(1),
        "one step of clock skew is tolerated"
    );
    assert_eq!(
        matching_totp_counter(RFC_SEED, "287082", 119, None)?,
        None,
        "two steps late is outside the window"
    );
    assert_eq!(
        matching_totp_counter(RFC_SEED, "287082", 0, None)?,
        Some(1),
        "one step early is tolerated"
    );
    Ok(())
}

#[test]
fn a_counter_at_or_before_the_last_accepted_one_is_a_replay() -> Result<(), AuthError> {
    assert_eq!(
        matching_totp_counter(RFC_SEED, "287082", 59, Some(1))?,
        None
    );
    assert_eq!(
        matching_totp_counter(RFC_SEED, "287082", 59, Some(2))?,
        None
    );
    assert_eq!(
        matching_totp_counter(RFC_SEED, "287082", 59, Some(0))?,
        Some(1)
    );
    Ok(())
}

#[test]
fn short_seeds_and_malformed_codes_never_match() -> Result<(), AuthError> {
    assert_eq!(
        matching_totp_counter(&RFC_SEED[..19], "287082", 59, None)?,
        None,
        "seeds below 160 bits are refused"
    );
    for code in ["", "28708", "2870820", "28708a", " 87082", "２８７０８２"] {
        assert_eq!(
            matching_totp_counter(RFC_SEED, code, 59, None)?,
            None,
            "{code:?} must not match"
        );
    }
    Ok(())
}

#[test]
fn enrollment_labels_are_bounded_and_free_of_control_characters() {
    let long_issuer = "i".repeat(81);
    let long_account = "a".repeat(255);
    for (issuer, account) in [
        ("", "person@example.com"),
        (long_issuer.as_str(), "person@example.com"),
        ("Example\nInc", "person@example.com"),
        ("Example", ""),
        ("Example", long_account.as_str()),
        ("Example", "person@example.com\u{0}"),
    ] {
        assert_eq!(
            code_of(generate_totp_enrollment(issuer, account)),
            Some(ErrorCode::InvalidInput),
            "{issuer:?} / {account:?} must be refused"
        );
    }
}

#[test]
fn the_provisioning_uri_carries_the_secret_and_the_fixed_profile() -> Result<(), AuthError> {
    let enrollment = generate_totp_enrollment("Example Inc", "person@example.com")?;
    let uri = url::Url::parse(enrollment.provisioning_uri.expose_secret())
        .map_err(|_| AuthError::invalid_input())?;
    assert_eq!(uri.scheme(), "otpauth");
    let query: std::collections::HashMap<String, String> = uri
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    assert_eq!(
        query.get("secret").map(String::as_str),
        Some(enrollment.base32_secret.expose_secret())
    );
    assert_eq!(query.get("issuer").map(String::as_str), Some("Example Inc"));
    assert_eq!(query.get("algorithm").map(String::as_str), Some("SHA1"));
    assert_eq!(query.get("digits").map(String::as_str), Some("6"));
    assert_eq!(query.get("period").map(String::as_str), Some("30"));
    // 160-bit seed, unpadded base32.
    assert_eq!(enrollment.base32_secret.expose_secret().len(), 32);
    assert!(
        enrollment
            .base32_secret
            .expose_secret()
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
    );
    Ok(())
}

#[test]
fn recovery_code_batches_are_between_one_and_twenty() -> Result<(), AuthError> {
    for count in [0, 21, 1_000] {
        assert_eq!(
            code_of(generate_recovery_codes(count)),
            Some(ErrorCode::InvalidInput)
        );
    }
    let codes = generate_recovery_codes(20)?;
    let distinct: std::collections::HashSet<&str> =
        codes.iter().map(|code| code.expose_secret()).collect();
    assert_eq!(distinct.len(), 20);
    for code in &codes {
        let groups: Vec<&str> = code.expose_secret().split('-').collect();
        assert_eq!(groups.len(), 4);
        assert!(groups.iter().all(|group| group.len() == 4));
    }
    Ok(())
}

#[test]
fn recovery_codes_normalize_case_and_hyphens_only() -> Result<(), AuthError> {
    assert_eq!(
        normalize_recovery_code("abcd-efgh-jkmn-pqrs")?.expose_secret(),
        "ABCDEFGHJKMNPQRS"
    );
    assert_eq!(
        normalize_recovery_code("0123456789ABCDEF")?.expose_secret(),
        "0123456789ABCDEF"
    );
    for value in [
        "",
        "ABCD-EFGH-JKMN-PQR",
        "ABCD-EFGH-JKMN-PQRST",
        // I, L, O and U are not in the Crockford alphabet.
        "ABCD-EFGH-JKMN-PQRI",
        "ABCD-EFGH-JKMN-PQRL",
        "ABCD-EFGH-JKMN-PQRO",
        "ABCD-EFGH-JKMN-PQRU",
        "ABCD EFGH JKMN PQRS",
        "ABCD-EFGH-JKMN-PQRÉ",
    ] {
        assert_eq!(
            code_of(normalize_recovery_code(value)),
            Some(ErrorCode::InvalidInput),
            "{value:?} must be refused"
        );
    }
    Ok(())
}
