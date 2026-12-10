//! Edge cases of the public validators that the unit tests do not reach:
//! upper length bounds, check digits of zero and asynchronous strategies.

use async_trait::async_trait;
use sdk_auth_validation::{
    AsyncValidator, PasswordPolicy, StringLength, ValidationErrors, ValidationIssue, Validator,
    is_cnpj, is_cpf, is_e164_phone, is_mac, is_safe_http_url, validate_all,
};

fn codes(result: Result<(), ValidationErrors>) -> Vec<String> {
    result.err().map_or_else(Vec::new, |errors| {
        errors
            .issues()
            .iter()
            .map(|issue| issue.code.clone())
            .collect()
    })
}

#[test]
fn passwords_over_the_maximum_are_refused_with_their_own_code() {
    let policy = PasswordPolicy::recommended();
    // Varied words, so only the length rule can fire.
    let long = "amber violet cobalt maroon crimson teal olive coral ivory jade indigo azure \
                scarlet umber sienna ochre khaki plum mauve 4815 tangerine"
        .to_owned();
    assert!(long.chars().count() > 128);
    assert_eq!(
        codes(policy.validate("password", &long)),
        ["password_too_long"]
    );
    let exactly_max: String = long.chars().take(128).collect();
    assert!(policy.validate("password", &exactly_max).is_ok());
}

#[test]
fn the_default_policy_is_the_recommended_one() {
    let policy = PasswordPolicy::default();
    assert_eq!(
        codes(policy.validate("password", "short")),
        ["password_too_short"]
    );
    assert_eq!(
        codes(policy.validate("password", "PASSWORD1234567")),
        ["password_blocked"],
        "the blocklist is case-insensitive"
    );
    assert!(
        policy
            .validate("password", "roxo-elefante-canta-jazz-93")
            .is_ok()
    );
}

#[test]
fn custom_policies_normalize_their_blocklist() {
    let policy = PasswordPolicy::new(4, 12, ["Acme-2026"]);
    assert_eq!(
        codes(policy.validate("password", "acme-2026")),
        ["password_blocked"]
    );
    assert_eq!(
        codes(policy.validate("password", "abcdefghijklm")),
        ["password_too_long", "password_predictable"]
    );
}

#[test]
fn issues_report_the_field_that_failed() {
    let result = StringLength::new(1, 3).validate("display_name", "four");
    let issues = result.err().map(|errors| errors.issues().to_vec());
    assert_eq!(
        issues,
        Some(vec![ValidationIssue::new(
            "length_out_of_range",
            "display_name",
            "must contain between 1 and 3 characters",
        )])
    );
}

#[test]
fn composite_validation_passes_when_every_validator_passes() {
    let short = StringLength::new(1, 10);
    let policy = PasswordPolicy::new(1, 10, Vec::<String>::new());
    assert!(
        validate_all(
            "name",
            "kx9#mq2v",
            &[&short as &dyn Validator<str>, &policy]
        )
        .is_ok()
    );
    let mut combined = ValidationErrors::one(ValidationIssue::new("a", "field", "first"));
    combined.extend(ValidationErrors::one(ValidationIssue::new(
        "b", "field", "second",
    )));
    assert_eq!(combined.issues().len(), 2);
    assert_eq!(combined.to_string(), "2 validation issue(s)");
}

#[test]
fn brazilian_documents_with_zero_check_digits_are_valid() {
    // Synthetic numbers whose remainders select the zero check digit.
    assert!(is_cpf("100.000.037-00"));
    assert!(!is_cpf("100.000.037-01"));
    assert!(!is_cpf("100.000.037-10"));
    assert!(is_cnpj("11.222.333/0019-00"));
    assert!(!is_cnpj("11.222.333/0019-01"));
    assert!(!is_cnpj("11.222.333/0019-10"));
}

#[test]
fn phone_and_mac_formats_have_strict_bounds() {
    assert!(is_e164_phone("+1234567"));
    assert!(!is_e164_phone("+123456"), "too short");
    assert!(is_e164_phone("+123456789012345"));
    assert!(!is_e164_phone("+1234567890123456"), "too long");
    assert!(!is_e164_phone("+12345a78"));
    assert!(!is_mac("00:1A:2B:3C:4D:ZZ"));
    assert!(!is_mac("00:1A:2B:3C:4D:5E:6F"));
    assert!(!is_mac("001:A:2B:3C:4D:5E"));
    assert!(!is_safe_http_url("https://"));
    assert!(!is_safe_http_url("mailto:person@example.com"));
}

struct ReservedNames;

#[async_trait]
impl AsyncValidator<str> for ReservedNames {
    async fn validate(&self, field: &str, value: &str) -> Result<(), ValidationErrors> {
        if value.eq_ignore_ascii_case("admin") {
            return Err(ValidationErrors::one(ValidationIssue::new(
                "reserved",
                field,
                "reserved name",
            )));
        }
        Ok(())
    }
}

#[tokio::test]
async fn asynchronous_validators_are_object_safe() {
    let validator: &dyn AsyncValidator<str> = &ReservedNames;
    assert!(validator.validate("username", "ada").await.is_ok());
    assert_eq!(
        codes(validator.validate("username", "Admin").await),
        ["reserved"]
    );
}
