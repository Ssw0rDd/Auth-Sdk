//! Composable validation for untrusted boundary inputs.
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::{
    collections::{BTreeSet, HashSet},
    fmt::Display,
    net::IpAddr,
    str::FromStr,
};

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use url::Url;
use uuid::Uuid;

/// One machine-readable validation issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    /// Stable issue code.
    pub code: String,
    /// Field or logical input that failed.
    pub field: String,
    /// Safe message intended for developers or end users.
    pub message: String,
}

impl ValidationIssue {
    /// Creates a validation issue.
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Collection returned when validation fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationErrors(Vec<ValidationIssue>);

impl ValidationErrors {
    /// Creates a non-empty error collection.
    #[must_use]
    pub fn one(issue: ValidationIssue) -> Self {
        Self(vec![issue])
    }

    /// Returns all issues without exposing mutable internal state.
    #[must_use]
    pub fn issues(&self) -> &[ValidationIssue] {
        &self.0
    }

    /// Combines another collection into this one.
    pub fn extend(&mut self, other: Self) {
        self.0.extend(other.0);
    }
}

impl Display for ValidationErrors {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} validation issue(s)", self.0.len())
    }
}

impl std::error::Error for ValidationErrors {}

/// Synchronous validation strategy.
pub trait Validator<T: ?Sized>: Send + Sync {
    /// Validates a value without modifying it.
    fn validate(&self, field: &str, value: &T) -> Result<(), ValidationErrors>;
}

/// Asynchronous validation strategy for repository or network-backed checks.
#[async_trait]
pub trait AsyncValidator<T: ?Sized>: Send + Sync {
    /// Validates a value asynchronously without modifying it.
    async fn validate(&self, field: &str, value: &T) -> Result<(), ValidationErrors>;
}

/// Applies multiple validators and returns every issue.
pub fn validate_all<T: ?Sized>(
    field: &str,
    value: &T,
    validators: &[&dyn Validator<T>],
) -> Result<(), ValidationErrors> {
    let mut combined: Option<ValidationErrors> = None;
    for validator in validators {
        if let Err(errors) = validator.validate(field, value) {
            if let Some(existing) = combined.as_mut() {
                existing.extend(errors);
            } else {
                combined = Some(errors);
            }
        }
    }
    combined.map_or(Ok(()), Err)
}

/// Validates inclusive UTF-8 character length.
#[derive(Debug, Clone, Copy)]
pub struct StringLength {
    min: usize,
    max: usize,
}

impl StringLength {
    /// Creates a length validator.
    #[must_use]
    pub const fn new(min: usize, max: usize) -> Self {
        Self { min, max }
    }
}

impl Validator<str> for StringLength {
    fn validate(&self, field: &str, value: &str) -> Result<(), ValidationErrors> {
        let length = value.chars().count();
        if length < self.min || length > self.max {
            return Err(ValidationErrors::one(ValidationIssue::new(
                "length_out_of_range",
                field,
                format!(
                    "must contain between {} and {} characters",
                    self.min, self.max
                ),
            )));
        }
        Ok(())
    }
}

/// Password policy aligned with modern length and blocklist guidance.
#[derive(Debug, Clone)]
pub struct PasswordPolicy {
    min_chars: usize,
    max_chars: usize,
    blocked: HashSet<String>,
}

impl PasswordPolicy {
    /// Creates a password policy and normalized local blocklist.
    #[must_use]
    pub fn new<I, S>(min_chars: usize, max_chars: usize, blocked: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            min_chars,
            max_chars,
            blocked: blocked
                .into_iter()
                .map(Into::into)
                .map(|value: String| value.to_lowercase())
                .collect(),
        }
    }

    /// Recommended single-factor password policy for the SDK.
    ///
    /// The 8-character floor is the deployment policy for this project.
    /// Structural checks still reject predictable strings; [`Validator::validate`]
    /// additionally rejects the structural classes a length rule cannot see.
    #[must_use]
    pub fn recommended() -> Self {
        Self::new(
            8,
            128,
            [
                "password",
                "password123",
                "123456789012345",
                "qwertyuiopasdfg",
                "letmeinletmein",
                // Long strings that clear the length floor while carrying
                // almost no entropy.
                "passwordpassword",
                "password1234567",
                "administrator123",
                "qwertyuiop123456",
                "iloveyouiloveyou",
                "trustno1trustno1",
                "welcometothejungle",
                "letmeinletmeinlet",
                "changemechangeme",
                "correcthorsebatterystaple",
            ],
        )
    }
}

/// Minimum number of distinct characters.
///
/// Catches the class a length floor invites: `aaaaaaaaaaaaaaaa` and
/// `abababababababab` are sixteen characters of almost no entropy.
const MIN_DISTINCT_CHARS: usize = 5;

/// Keyboard rows used to detect straight walks, in both directions.
const KEYBOARD_ROWS: [&str; 4] = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

/// Reports whether the value is one uninterrupted run of adjacent code points,
/// ascending or descending — `123456789012345`, `abcdefghijklmno`.
fn is_sequential_run(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() < 4 {
        return false;
    }

    let mut ascending = true;
    let mut descending = true;

    for pair in chars.windows(2) {
        let (Some(a), Some(b)) = (pair.first(), pair.get(1)) else {
            return false;
        };
        let delta = i64::from(u32::from(*b)) - i64::from(u32::from(*a));
        if delta != 1 {
            ascending = false;
        }
        if delta != -1 {
            descending = false;
        }
    }

    ascending || descending
}

/// Reports whether the value is a straight walk across one keyboard row.
fn is_keyboard_walk(value: &str) -> bool {
    let lowered = value.to_lowercase();
    if lowered.chars().count() < 6 {
        return false;
    }

    for row in KEYBOARD_ROWS {
        let reversed: String = row.chars().rev().collect();
        // A walk may wrap around the row, so the row is doubled before the
        // containment check.
        let doubled = format!("{row}{row}");
        let doubled_reverse = format!("{reversed}{reversed}");
        if doubled.contains(&lowered) || doubled_reverse.contains(&lowered) {
            return true;
        }
    }
    false
}

/// Reports whether the value is one short unit repeated to reach length —
/// `abcabcabcabcabcabc`.
fn is_repeated_unit(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let length = chars.len();
    if length < 8 {
        return false;
    }

    // A unit longer than a third of the password is not a meaningful pattern.
    for unit in 1..=length / 3 {
        if !length.is_multiple_of(unit) {
            continue;
        }
        let Some(head) = chars.get(..unit) else {
            continue;
        };
        if chars.chunks(unit).all(|chunk| chunk == head) {
            return true;
        }
    }
    false
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self::recommended()
    }
}

impl Validator<str> for PasswordPolicy {
    fn validate(&self, field: &str, value: &str) -> Result<(), ValidationErrors> {
        let mut issues = Vec::new();
        let length = value.chars().count();
        if length < self.min_chars {
            issues.push(ValidationIssue::new(
                "password_too_short",
                field,
                format!("must contain at least {} characters", self.min_chars),
            ));
        }
        if length > self.max_chars {
            issues.push(ValidationIssue::new(
                "password_too_long",
                field,
                format!("must contain at most {} characters", self.max_chars),
            ));
        }
        if self.blocked.contains(&value.to_lowercase()) {
            issues.push(ValidationIssue::new(
                "password_blocked",
                field,
                "password is present in the local compromised-password blocklist",
            ));
        }

        // Structural weakness. An exact blocklist cannot enumerate these: they
        // are shapes, not strings, and a length floor makes them *more*
        // attractive rather than less.
        //
        // Reported under one code so the failure reason is not a hint about
        // which pattern was matched.
        let distinct = value.chars().collect::<BTreeSet<char>>().len();
        let structurally_weak = distinct < MIN_DISTINCT_CHARS
            || is_sequential_run(value)
            || is_keyboard_walk(value)
            || is_repeated_unit(value);

        if structurally_weak && length >= self.min_chars {
            issues.push(ValidationIssue::new(
                "password_predictable",
                field,
                "password is long but follows a predictable pattern",
            ));
        }

        if issues.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(issues))
        }
    }
}

/// Returns whether a string is a syntactically valid UUID.
#[must_use]
pub fn is_uuid(value: &str) -> bool {
    Uuid::parse_str(value).is_ok()
}

/// Returns whether a string is a syntactically valid ULID.
#[must_use]
pub fn is_ulid(value: &str) -> bool {
    Ulid::from_string(value).is_ok()
}

/// Returns whether a URL is absolute HTTP or HTTPS without embedded credentials.
#[must_use]
pub fn is_safe_http_url(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    })
}

/// Returns whether a string is an IPv4 or IPv6 address.
#[must_use]
pub fn is_ip(value: &str) -> bool {
    IpAddr::from_str(value).is_ok()
}

/// Returns whether a string is a canonical colon- or hyphen-separated MAC.
#[must_use]
pub fn is_mac(value: &str) -> bool {
    let normalized = value.replace('-', ":");
    let parts: Vec<&str> = normalized.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && u8::from_str_radix(part, 16).is_ok())
}

/// Returns whether a phone number follows a conservative E.164 representation.
#[must_use]
pub fn is_e164_phone(value: &str) -> bool {
    let bytes = value.as_bytes();
    (8..=16).contains(&bytes.len())
        && bytes.first() == Some(&b'+')
        && bytes
            .get(1)
            .is_some_and(|digit| (b'1'..=b'9').contains(digit))
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

/// Returns whether a Brazilian CPF has valid check digits.
#[must_use]
pub fn is_cpf(value: &str) -> bool {
    let digits = only_digits(value);
    if digits.len() != 11 || all_equal(&digits) {
        return false;
    }
    check_digit(&digits[..9], 10) == digits[9] && check_digit(&digits[..10], 11) == digits[10]
}

/// Returns whether a Brazilian CNPJ has valid check digits.
#[must_use]
pub fn is_cnpj(value: &str) -> bool {
    let digits = only_digits(value);
    if digits.len() != 14 || all_equal(&digits) {
        return false;
    }
    let first_weights = [5_u8, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    let second_weights = [6_u8, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    weighted_digit(&digits[..12], &first_weights) == digits[12]
        && weighted_digit(&digits[..13], &second_weights) == digits[13]
}

/// Returns whether a string is valid JSON.
#[must_use]
pub fn is_json(value: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(value).is_ok()
}

/// Evaluates a bounded regular expression supplied by a trusted host.
pub fn matches_regex(value: &str, pattern: &str) -> Result<bool, ValidationErrors> {
    if pattern.len() > 4_096 || value.len() > 1_048_576 {
        return Err(ValidationErrors::one(ValidationIssue::new(
            "regex_input_too_large",
            "pattern",
            "regex pattern or input exceeds the configured bound",
        )));
    }
    Regex::new(pattern)
        .map(|regex| regex.is_match(value))
        .map_err(|_| {
            ValidationErrors::one(ValidationIssue::new(
                "invalid_regex",
                "pattern",
                "regular expression is invalid",
            ))
        })
}

fn only_digits(value: &str) -> Vec<u8> {
    value
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|digit| digit - b'0')
        .collect()
}

fn all_equal(digits: &[u8]) -> bool {
    digits
        .first()
        .is_none_or(|first| digits.iter().all(|digit| digit == first))
}

fn check_digit(digits: &[u8], initial_weight: u8) -> u8 {
    let sum: u16 = digits
        .iter()
        .enumerate()
        .map(|(index, digit)| u16::from(*digit) * u16::from(initial_weight - index as u8))
        .sum();
    let remainder = sum % 11;
    if remainder < 2 {
        0
    } else {
        (11 - remainder) as u8
    }
}

fn weighted_digit(digits: &[u8], weights: &[u8]) -> u8 {
    let sum: u16 = digits
        .iter()
        .zip(weights)
        .map(|(digit, weight)| u16::from(*digit) * u16::from(*weight))
        .sum();
    let remainder = sum % 11;
    if remainder < 2 {
        0
    } else {
        (11 - remainder) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    struct AlwaysInvalid;

    impl Validator<str> for AlwaysInvalid {
        fn validate(&self, field: &str, _value: &str) -> Result<(), ValidationErrors> {
            Err(ValidationErrors::one(ValidationIssue::new(
                "always_invalid",
                field,
                "value was rejected",
            )))
        }
    }

    #[test]
    fn validates_brazilian_documents() {
        assert!(is_cpf("529.982.247-25"));
        assert!(!is_cpf("111.111.111-11"));
        assert!(is_cnpj("04.252.011/0001-10"));
        assert!(!is_cnpj("11.111.111/1111-11"));
    }

    #[test]
    fn rejects_credentialed_or_non_http_urls() {
        assert!(is_safe_http_url("https://example.com/path"));
        assert!(!is_safe_http_url("file:///etc/passwd"));
        assert!(!is_safe_http_url("https://user:secret@example.com"));
    }

    #[test]
    fn password_policy_collects_issues() {
        let policy = PasswordPolicy::recommended();
        // Blocklisted and a keyboard walk: both issues are reported, not just the first.
        let result = policy.validate("password", "123456789012345");
        assert!(result.is_err());
        assert_eq!(result.err().map(|errors| errors.issues().len()), Some(2));
    }

    /// Codes reported for a value, for precise assertions.
    fn codes(policy: &PasswordPolicy, value: &str) -> Vec<String> {
        policy
            .validate("password", value)
            .err()
            .map_or_else(Vec::new, |errors| {
                errors
                    .issues()
                    .iter()
                    .map(|issue| issue.code.clone())
                    .collect()
            })
    }

    /// A length floor makes long-but-predictable passwords *more* attractive,
    /// not less. These are the shapes an exact blocklist cannot enumerate.
    #[test]
    fn long_but_predictable_passwords_are_rejected() {
        let policy = PasswordPolicy::recommended();

        for weak in [
            "aaaaaaaaaaaaaaaaaaaa",  // one repeated character
            "abababababababababab",  // two characters alternating
            "abcabcabcabcabcabcabc", // short unit repeated
            "abcdefghijklmnopqrst",  // ascending run
            "tsrqponmlkjihgfedcba",  // descending run
            "12345678901234567890",  // ascending digits
            "qwertyuiopqwertyuiop",  // keyboard walk, wrapped
            "poiuytrewqpoiuytrewq",  // keyboard walk, reversed
        ] {
            assert!(
                codes(&policy, weak).contains(&"password_predictable".to_owned()),
                "should have been rejected as predictable: {weak}"
            );
        }
    }

    /// The counterpart that matters more: legitimate passphrases must pass.
    ///
    /// A structural check that rejects real passwords pushes users toward
    /// weaker choices they can get accepted, which is worse than not having
    /// the check at all.
    #[test]
    fn legitimate_passphrases_are_accepted() {
        let policy = PasswordPolicy::recommended();

        for strong in [
            "cavalo bateria grampo azul",
            "Th1s-Is-A-Real-Passphrase!",
            "minha senha longa de verdade",
            "xK9#mQ2$vL7@nR4&pT8",
            "roxo-elefante-canta-jazz-93",
            "aaaabbbbccccddddeeee", // repetitive but five distinct chars
        ] {
            assert!(
                policy.validate("password", strong).is_ok(),
                "should have been accepted: {strong} (issues: {:?})",
                codes(&policy, strong)
            );
        }
    }

    /// The predictability check must not fire on a value that is already too
    /// short: reporting both would leak which rule matched.
    #[test]
    fn short_passwords_report_only_length() {
        let policy = PasswordPolicy::recommended();
        let reported = codes(&policy, "aaaa");
        assert!(reported.contains(&"password_too_short".to_owned()));
        assert!(!reported.contains(&"password_predictable".to_owned()));
    }

    #[test]
    fn expanded_blocklist_catches_long_known_strings() {
        let policy = PasswordPolicy::recommended();
        for blocked in [
            "passwordpassword",
            "PasswordPassword",
            "correcthorsebatterystaple",
        ] {
            assert!(
                !codes(&policy, blocked).is_empty(),
                "should have been rejected: {blocked}"
            );
        }
    }

    #[test]
    fn structural_helpers_behave() {
        assert!(is_sequential_run("abcdef"));
        assert!(is_sequential_run("fedcba"));
        assert!(!is_sequential_run("abcdff"));
        assert!(!is_sequential_run("abc"));

        assert!(is_keyboard_walk("qwertyui"));
        assert!(is_keyboard_walk("ASDFGHJK"));
        assert!(!is_keyboard_walk("qwerty1x"));
        assert!(!is_keyboard_walk("qwert"));

        assert!(is_repeated_unit("abcabcabc"));
        assert!(is_repeated_unit("aaaaaaaa"));
        assert!(!is_repeated_unit("abcabcabd"));
        assert!(!is_repeated_unit("abcabc"));
    }

    #[test]
    fn composite_and_length_validators_cover_boundaries() {
        let length = StringLength::new(2, 4);
        assert!(length.validate("name", "ab").is_ok());
        assert!(length.validate("name", "abcd").is_ok());
        assert!(length.validate("name", "a").is_err());
        assert!(length.validate("name", "abcde").is_err());

        let result = validate_all(
            "name",
            "a",
            &[&length as &dyn Validator<str>, &AlwaysInvalid],
        );
        let errors = result.err().map(|value| value.issues().len());
        assert_eq!(errors, Some(2));
        assert_eq!(
            ValidationErrors::one(ValidationIssue::new("x", "field", "bad")).to_string(),
            "1 validation issue(s)"
        );
    }

    #[test]
    fn validates_all_supported_boundary_formats() {
        assert!(is_uuid("018f4f5a-8f4c-7c6f-9da8-e6e6088bce25"));
        assert!(!is_uuid("not-a-uuid"));
        assert!(is_ulid("01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert!(!is_ulid("not-a-ulid"));
        assert!(is_ip("127.0.0.1"));
        assert!(is_ip("2001:db8::1"));
        assert!(!is_ip("999.1.1.1"));
        assert!(is_mac("00:1A:2B:3C:4D:5E"));
        assert!(is_mac("00-1a-2b-3c-4d-5e"));
        assert!(!is_mac("00:11:22"));
        assert!(is_e164_phone("+5511999999999"));
        assert!(!is_e164_phone("5511999999999"));
        assert!(!is_e164_phone("+01234567"));
        assert!(is_json("{\"ok\":true}"));
        assert!(!is_json("{broken"));
    }

    #[test]
    fn regex_validation_is_bounded_and_reports_invalid_patterns() {
        assert_eq!(matches_regex("abc-123", "^[a-z0-9-]+$").ok(), Some(true));
        assert_eq!(matches_regex("ABC", "^[a-z]+$").ok(), Some(false));
        assert!(matches_regex("input", "[").is_err());
        assert!(matches_regex("input", &"a".repeat(4_097)).is_err());
        assert!(matches_regex(&"a".repeat(1_048_577), "a+").is_err());
    }

    #[test]
    fn rejects_document_edge_cases() {
        assert!(!is_cpf("123"));
        assert!(!is_cpf("00000000000"));
        assert!(!is_cnpj("123"));
        assert!(!is_cnpj("00000000000000"));
    }

    proptest! {
        #[test]
        fn boundary_validators_never_panic(input in ".{0,2048}") {
            let _uuid = is_uuid(&input);
            let _ulid = is_ulid(&input);
            let _url = is_safe_http_url(&input);
            let _ip = is_ip(&input);
            let _mac = is_mac(&input);
            let _phone = is_e164_phone(&input);
            let _cpf = is_cpf(&input);
            let _cnpj = is_cnpj(&input);
            let _json = is_json(&input);
        }
    }
}
