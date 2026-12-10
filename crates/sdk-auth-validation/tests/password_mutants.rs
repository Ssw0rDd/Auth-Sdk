//! Cases found by mutation testing (`cargo mutants`) that the other password
//! tests leave open: the edges of the keyboard-walk detector, a walk read from
//! the end of a row to its start, and the floor that lets a short walk count.

use sdk_auth_validation::{PasswordPolicy, ValidationErrors, Validator};

const PREDICTABLE: &str = "password_predictable";

fn codes(result: Result<(), ValidationErrors>) -> Vec<String> {
    result.err().map_or_else(Vec::new, |errors| {
        errors
            .issues()
            .iter()
            .map(|issue| issue.code.clone())
            .collect()
    })
}

fn policy(min_chars: usize) -> PasswordPolicy {
    PasswordPolicy::new(min_chars, 128, Vec::<String>::new())
}

#[test]
fn a_keyboard_walk_of_exactly_six_characters_is_predictable() {
    let found = codes(policy(6).validate("password", "qwerty"));
    assert_eq!(found, [PREDICTABLE]);
}

#[test]
fn a_keyboard_walk_of_five_characters_is_not_judged_a_walk() {
    // Five characters is below the detector's own floor, whatever the policy's.
    let found = codes(policy(5).validate("password", "qwert"));
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_keyboard_walk_read_from_the_end_of_its_row_is_predictable() {
    let found = codes(policy(8).validate("password", "poiuytre"));
    assert_eq!(found, [PREDICTABLE]);
}

#[test]
fn a_keyboard_walk_read_forward_in_the_same_row_is_predictable() {
    let found = codes(policy(8).validate("password", "qwertyui"));
    assert_eq!(found, [PREDICTABLE]);
}

#[test]
fn a_string_that_is_not_in_a_row_in_either_direction_is_not_a_walk() {
    // `qwerty` forward and `poiuyt` backward both start inside the top row;
    // this mixes them, so it is neither.
    let found = codes(policy(8).validate("password", "qwertyuipoiuytre"));
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_short_domain_label_before_a_generic_suffix_is_a_context_word() {
    // `app` has three characters, but `com` is not a country code, so `app` is
    // the site's name and not part of a two-label suffix like `co.uk`.
    let found = codes(policy(3).validate_with_context("password", "app", Some("ana@app.com")));
    assert!(found.contains(&"password_context".to_owned()), "{found:?}");
}

#[test]
fn a_short_domain_label_inside_a_country_suffix_is_not_a_context_word() {
    let found = codes(policy(3).validate_with_context("password", "com", Some("ana@shop.com.br")));
    assert!(!found.contains(&"password_context".to_owned()), "{found:?}");
}
