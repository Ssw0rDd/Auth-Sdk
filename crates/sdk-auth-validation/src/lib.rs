//! Composable validation for untrusted boundary inputs.
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::{
    collections::{BTreeSet, HashSet},
    fmt::{self, Display},
    net::IpAddr,
    ops::RangeInclusive,
    str::FromStr,
};

use async_trait::async_trait;
use regex::Regex;
pub use sdk_auth_error::PasswordRejectedReason;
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

    /// The reason this issue stands for when a password rule raised it, or
    /// `None` for any other code.
    #[must_use]
    pub fn password_rejected_reason(&self) -> Option<PasswordRejectedReason> {
        PasswordRule::ALL
            .into_iter()
            .find(|rule| rule.code() == self.code)
            .map(PasswordRule::reason)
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

    /// The reason to report for a refused password: the first in precedence
    /// among the password issues, or `None` when there is none.
    #[must_use]
    pub fn password_rejected_reason(&self) -> Option<PasswordRejectedReason> {
        self.0
            .iter()
            .filter_map(ValidationIssue::password_rejected_reason)
            .min()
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

/// The local password rules, each with its issue code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasswordRule {
    TooShort,
    TooLong,
    Predictable,
    Blocked,
    Context,
}

impl PasswordRule {
    const ALL: [Self; 5] = [
        Self::TooShort,
        Self::TooLong,
        Self::Predictable,
        Self::Blocked,
        Self::Context,
    ];

    const fn code(self) -> &'static str {
        match self {
            Self::TooShort => "password_too_short",
            Self::TooLong => "password_too_long",
            Self::Predictable => "password_predictable",
            Self::Blocked => "password_blocked",
            Self::Context => "password_context",
        }
    }

    /// Exhaustive, with no catch-all: a new rule does not compile until it
    /// has a reason.
    const fn reason(self) -> PasswordRejectedReason {
        match self {
            Self::TooShort => PasswordRejectedReason::TooShort,
            Self::TooLong => PasswordRejectedReason::TooLong,
            Self::Predictable => PasswordRejectedReason::Pattern,
            Self::Blocked => PasswordRejectedReason::TooCommon,
            Self::Context => PasswordRejectedReason::Context,
        }
    }
}

/// Most context words a host may configure.
pub const MAX_CONTEXT_WORDS: usize = 100;

/// How many characters a host context word must have.
pub const CONTEXT_WORD_CHARS: RangeInclusive<usize> = 3..=64;

/// The minimum lengths a deployment may set, in characters: never below 8.
pub const CONFIGURABLE_MIN_CHARS: RangeInclusive<usize> = 8..=64;

/// Context tokens shorter than this are dropped: too many passwords would
/// equal them by chance.
const MIN_TOKEN_CHARS: usize = 3;

/// Removed from a password and from a token before they are compared.
const SEPARATORS: [char; 5] = ['.', '_', '-', '+', ' '];

/// At most this many ASCII digits, and as many ASCII symbols, come off each
/// end of a password before it is compared with the context words.
const EDGE_STRIP: usize = 4;

/// Password policy aligned with modern length and blocklist guidance.
#[derive(Clone)]
pub struct PasswordPolicy {
    min_chars: usize,
    max_chars: usize,
    blocked: HashSet<String>,
    /// Canonical words of the service and the host.
    context: BTreeSet<String>,
}

impl PasswordPolicy {
    /// Creates a password policy and normalized local blocklist.
    ///
    /// Entries are compared the way a password is: whole, with only `A`-`Z`
    /// lowered. An entry with a character outside printable ASCII never
    /// matches, since such a password skips the list.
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
                .map(|value: String| value.to_ascii_lowercase())
                .collect(),
            context: BTreeSet::new(),
        }
    }

    /// Recommended single-factor password policy for the SDK.
    ///
    /// At least 12 and at most 128 characters, counted as Unicode scalar
    /// values; NIST SP 800-63B-4 asks that at least 64 be allowed. Structural
    /// checks still reject predictable strings; [`Validator::validate`]
    /// additionally rejects the structural classes a length rule cannot see.
    #[must_use]
    pub fn recommended() -> Self {
        Self::new(
            12,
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

    /// Sets the minimum length, counted as Unicode scalar values, in place of
    /// the recommended 12.
    ///
    /// # Errors
    ///
    /// A `password_min_length_invalid` issue for a minimum outside
    /// [`CONFIGURABLE_MIN_CHARS`].
    pub fn with_min_chars(mut self, min_chars: usize) -> Result<Self, ValidationErrors> {
        if !CONFIGURABLE_MIN_CHARS.contains(&min_chars) {
            return Err(ValidationErrors::one(ValidationIssue::new(
                "password_min_length_invalid",
                "password_min_length",
                "must be 8 to 64 characters",
            )));
        }
        self.min_chars = min_chars;
        Ok(self)
    }

    /// Adds the host's own context words, such as product or company names.
    ///
    /// # Errors
    ///
    /// A `password_context_words_invalid` issue for more than
    /// [`MAX_CONTEXT_WORDS`] words or a word whose length is outside
    /// [`CONTEXT_WORD_CHARS`]. The message never names a word.
    pub fn with_context_words<I, S>(mut self, words: I) -> Result<Self, ValidationErrors>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let words: Vec<S> = words.into_iter().collect();
        if words.len() > MAX_CONTEXT_WORDS
            || words
                .iter()
                .any(|word| !CONTEXT_WORD_CHARS.contains(&word.as_ref().chars().count()))
        {
            return Err(ValidationErrors::one(ValidationIssue::new(
                "password_context_words_invalid",
                "password_context_words",
                "at most 100 words, each of 3 to 64 characters",
            )));
        }
        self.context.extend(
            words
                .iter()
                .filter_map(|word| canonical_token(word.as_ref())),
        );
        Ok(self)
    }

    /// Adds the name users see for the service as a context word:
    /// `SDK_AUTH_APP_NAME`, else the TOTP issuer.
    #[must_use]
    pub fn with_app_name(mut self, name: &str) -> Self {
        self.context.extend(canonical_token(name));
        self
    }

    /// [`Validator::validate`] with the account's email address: the password
    /// must not be one of its words either. Without an email only the words of
    /// the service and the host apply, as in [`Validator::validate`].
    ///
    /// The comparison is equality: the password, with `A`-`Z` lowered, the
    /// separators `. _ - +` and spaces removed and up to four ASCII digits and
    /// four ASCII symbols taken off each end, against each word. Nothing is
    /// searched inside the password.
    ///
    /// # Errors
    ///
    /// Every issue found; [`ValidationErrors::password_rejected_reason`] picks the one to
    /// report.
    pub fn validate_with_context(
        &self,
        field: &str,
        value: &str,
        email: Option<&str>,
    ) -> Result<(), ValidationErrors> {
        let mut issues = Vec::new();
        let length = value.chars().count();
        if length < self.min_chars {
            issues.push(ValidationIssue::new(
                PasswordRule::TooShort.code(),
                field,
                format!("must contain at least {} characters", self.min_chars),
            ));
        }
        if length > self.max_chars {
            issues.push(ValidationIssue::new(
                PasswordRule::TooLong.code(),
                field,
                format!("must contain at most {} characters", self.max_chars),
            ));
        }
        // A password with a character outside printable ASCII skips the list.
        if is_printable_ascii(value) && self.blocked.contains(&value.to_ascii_lowercase()) {
            issues.push(ValidationIssue::new(
                PasswordRule::Blocked.code(),
                field,
                "is a commonly used password",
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
                PasswordRule::Predictable.code(),
                field,
                "password is long but follows a predictable pattern",
            ));
        }

        let canonical = canonical_password(value);
        if self.context.contains(&canonical)
            || email.is_some_and(|email| email_tokens(email).contains(&canonical))
        {
            issues.push(ValidationIssue::new(
                PasswordRule::Context.code(),
                field,
                "password matches a word tied to this account or this service",
            ));
        }

        if issues.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(issues))
        }
    }
}

/// Counts only: the words are configuration the server never repeats.
impl fmt::Debug for PasswordPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordPolicy")
            .field("min_chars", &self.min_chars)
            .field("max_chars", &self.max_chars)
            .field("blocked_entries", &self.blocked.len())
            .field("context_words", &self.context.len())
            .finish()
    }
}

/// Whether every byte is printable ASCII other than the space (0x21-0x7E).
fn is_printable_ascii(value: &str) -> bool {
    value.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
}

/// A word as it is compared: `A`-`Z` lowered and the separators removed.
/// `None` when fewer than [`MIN_TOKEN_CHARS`] characters are left.
fn canonical_token(word: &str) -> Option<String> {
    let token: String = word
        .chars()
        .filter(|character| !SEPARATORS.contains(character))
        .map(|character| character.to_ascii_lowercase())
        .collect();
    (token.chars().count() >= MIN_TOKEN_CHARS).then_some(token)
}

/// A password as it is compared with the context words: `A`-`Z` lowered, the
/// separators removed and up to [`EDGE_STRIP`] ASCII digits and as many ASCII
/// symbols taken off each end.
fn canonical_password(password: &str) -> String {
    let joined: String = password
        .chars()
        .filter(|character| !SEPARATORS.contains(character))
        .map(|character| character.to_ascii_lowercase())
        .collect();
    let start = edge_bytes(joined.chars());
    let rest = joined.get(start..).unwrap_or_default();
    let end = edge_bytes(rest.chars().rev());
    rest.get(..rest.len().saturating_sub(end))
        .unwrap_or_default()
        .to_owned()
}

/// The length in bytes of the digits and symbols `characters` starts with,
/// counting at most [`EDGE_STRIP`] of each. Both are ASCII, one byte each.
fn edge_bytes(characters: impl Iterator<Item = char>) -> usize {
    let (mut digits, mut symbols) = (0, 0);
    for character in characters {
        if character.is_ascii_digit() && digits < EDGE_STRIP {
            digits += 1;
        } else if character.is_ascii_punctuation() && symbols < EDGE_STRIP {
            symbols += 1;
        } else {
            break;
        }
    }
    digits + symbols
}

/// The words of an email address a password must not be: the whole local
/// part without separators, its pieces cut at `. _ - +` and where digits meet
/// other characters, and the domain labels before the public suffix. The
/// suffix is approximated without a list: the last label, and the one before
/// it too when that has at most three characters and the last is a two-letter
/// country code (`com.br`, `co.uk`).
fn email_tokens(email: &str) -> BTreeSet<String> {
    let Some((local, domain)) = email.rsplit_once('@') else {
        return BTreeSet::new();
    };
    let mut tokens = BTreeSet::new();
    tokens.extend(canonical_token(local));
    for piece in local.split(['.', '_', '-', '+']) {
        tokens.extend(digit_runs(piece).into_iter().filter_map(canonical_token));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let mut kept = labels.len().saturating_sub(1);
    let country_code = labels
        .last()
        .is_some_and(|last| last.len() == 2 && last.bytes().all(|byte| byte.is_ascii_alphabetic()));
    if country_code
        && kept
            .checked_sub(1)
            .and_then(|index| labels.get(index))
            .is_some_and(|label| label.chars().count() <= 3)
    {
        kept -= 1;
    }
    tokens.extend(
        labels
            .iter()
            .take(kept)
            .filter_map(|label| canonical_token(label)),
    );
    tokens
}

/// Cuts `piece` where ASCII digits meet other characters: `lima2024` gives
/// `lima` and `2024`.
fn digit_runs(piece: &str) -> Vec<&str> {
    let mut runs = Vec::new();
    let mut start = 0;
    let mut previous: Option<bool> = None;
    for (index, character) in piece.char_indices() {
        let digit = character.is_ascii_digit();
        if previous.is_some_and(|was_digit| was_digit != digit) {
            runs.extend(piece.get(start..index));
            start = index;
        }
        previous = Some(digit);
    }
    runs.extend(piece.get(start..));
    runs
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
    /// The rules that need no account: length, pattern, the common list and
    /// the words of the service and the host.
    fn validate(&self, field: &str, value: &str) -> Result<(), ValidationErrors> {
        self.validate_with_context(field, value, None)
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
    fn passwords_are_canonicalized_before_the_context_comparison() {
        for (password, canonical) in [
            ("maria.silva2026", "mariasilva"),
            ("Maria_Silva-2024!", "mariasilva"),
            ("Acme2024!", "acme"),
            ("Silva_123", "silva"),
            ("7391Acme5826", "acme"),
            ("@@acme2024!!", "acme"),
            ("Correct-Horse-Battery-9", "correcthorsebattery"),
            // At most four digits and four symbols come off each end.
            ("12345acme", "5acme"),
            ("acme!!!!!", "acme!"),
            ("acme 12 34", "acme"),
            // Only `A`-`Z` are lowered, and letters stop the strip.
            ("\u{c1}CME", "\u{c1}cme"),
            ("Maria_Silva-X9q", "mariasilvax9q"),
            ("2024!", ""),
        ] {
            assert_eq!(canonical_password(password), canonical, "{password}");
        }
    }

    #[test]
    fn an_email_gives_its_local_part_its_pieces_and_its_domain_labels() {
        let tokens = |email: &str| email_tokens(email).into_iter().collect::<Vec<_>>();
        assert_eq!(
            tokens("maria.silva@acme.com.br"),
            ["acme", "maria", "mariasilva", "silva"]
        );
        assert!(tokens("jo@x.io").is_empty());
        assert_eq!(
            tokens("jo.lima2024@mail.acme.co.uk"),
            ["2024", "acme", "jolima2024", "lima", "mail"]
        );
        assert_eq!(
            tokens("Ana+News@Exemplo.com"),
            ["ana", "ananews", "exemplo", "news"]
        );
        // Under a two-letter country code, a short second label is suffix too.
        assert_eq!(tokens("joao@gov.br"), ["joao"]);
        assert_eq!(tokens("joao@acme.io"), ["acme", "joao"]);
        assert!(tokens("not-an-email").is_empty());
    }

    #[test]
    fn digits_are_cut_from_what_surrounds_them() {
        assert_eq!(digit_runs("lima2024"), ["lima", "2024"]);
        assert_eq!(digit_runs("a1b22c"), ["a", "1", "b", "22", "c"]);
        assert_eq!(digit_runs("2024"), ["2024"]);
        assert_eq!(digit_runs(""), [""]);
    }

    #[test]
    fn every_rule_has_its_own_code_and_a_reason() {
        let codes: BTreeSet<&str> = PasswordRule::ALL
            .into_iter()
            .map(PasswordRule::code)
            .collect();
        assert_eq!(codes.len(), PasswordRule::ALL.len());
        for rule in PasswordRule::ALL {
            assert_eq!(
                ValidationIssue::new(rule.code(), "password", "").password_rejected_reason(),
                Some(rule.reason())
            );
        }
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
