//! The password policy as the wire sees it: one reason from a closed set per
//! refusal, the 12 and 128 character edges, the context words, and nothing of
//! the password or the words in any text.

use sdk_auth_validation::{
    CONFIGURABLE_MIN_CHARS, CONTEXT_WORD_CHARS, MAX_CONTEXT_WORDS, PasswordPolicy,
    PasswordRejectedReason, ValidationErrors, ValidationIssue, Validator,
};

fn reason(result: Result<(), ValidationErrors>) -> Option<PasswordRejectedReason> {
    result
        .err()
        .as_ref()
        .and_then(ValidationErrors::password_rejected_reason)
}

fn reason_of_code(code: &str) -> Option<PasswordRejectedReason> {
    ValidationIssue::new(code, "password", "fixed text").password_rejected_reason()
}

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
fn reasons_have_closed_wire_names_in_precedence_order() -> Result<(), serde_json::Error> {
    let names: Vec<&str> = PasswordRejectedReason::ALL
        .iter()
        .map(|reason| reason.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "too_short",
            "too_long",
            "pattern",
            "too_common",
            "context",
            "compromised"
        ]
    );
    let mut sorted = PasswordRejectedReason::ALL;
    sorted.sort();
    assert_eq!(sorted, PasswordRejectedReason::ALL);
    for reason in PasswordRejectedReason::ALL {
        let wire = format!("\"{reason}\"");
        assert_eq!(serde_json::to_string(&reason)?, wire);
        assert_eq!(
            serde_json::from_str::<PasswordRejectedReason>(&wire)?,
            reason
        );
    }
    assert!(serde_json::from_str::<PasswordRejectedReason>("\"breached\"").is_err());
    Ok(())
}

#[test]
fn every_password_code_maps_to_one_reason() {
    for (code, reason) in [
        ("password_too_short", PasswordRejectedReason::TooShort),
        ("password_too_long", PasswordRejectedReason::TooLong),
        ("password_predictable", PasswordRejectedReason::Pattern),
        ("password_blocked", PasswordRejectedReason::TooCommon),
        ("password_context", PasswordRejectedReason::Context),
    ] {
        assert_eq!(reason_of_code(code), Some(reason), "{code}");
    }
    for code in ["length_out_of_range", "breached", "PASSWORD_TOO_SHORT", ""] {
        assert_eq!(reason_of_code(code), None, "{code}");
    }
}

#[test]
fn one_reason_is_reported_by_precedence() -> Result<(), ValidationErrors> {
    // Short and common: too_short.
    let common = PasswordPolicy::new(12, 128, ["secret"]);
    assert_eq!(
        codes(common.validate("password", "secret")),
        ["password_too_short", "password_blocked"]
    );
    assert_eq!(
        reason(common.validate("password", "secret")),
        Some(PasswordRejectedReason::TooShort)
    );

    // Common and context: too_common.
    let policy = PasswordPolicy::recommended().with_context_words(["password123"])?;
    assert_eq!(
        codes(policy.validate("password", "password1234567")),
        ["password_blocked", "password_context"]
    );
    assert_eq!(
        reason(policy.validate("password", "password1234567")),
        Some(PasswordRejectedReason::TooCommon)
    );

    // A pattern and common: pattern.
    assert_eq!(
        reason(policy.validate("password", "123456789012345")),
        Some(PasswordRejectedReason::Pattern)
    );
    Ok(())
}

#[test]
fn length_is_counted_in_unicode_scalars_at_12_and_128() {
    let policy = PasswordPolicy::recommended();
    let twelve = "\u{e7}\u{e3}o-\u{e9}\u{ed}\u{fa}-\u{e2}\u{ea}\u{f4}9";
    assert_eq!(twelve.chars().count(), 12);
    assert!(twelve.len() > 12, "more bytes than characters");
    assert!(policy.validate("password", twelve).is_ok());
    let eleven: String = twelve.chars().skip(1).collect();
    assert_eq!(
        reason(policy.validate("password", &eleven)),
        Some(PasswordRejectedReason::TooShort)
    );

    let text = "\u{c0}s vezes a manh\u{e3} come\u{e7}a com caf\u{e9} forte, p\u{e3}o de queijo e \
                conversas sobre \u{f4}nibus atrasados; \u{e0} tarde, a chuva fina molha as \
                \u{e1}rvores da pra\u{e7}a e as crian\u{e7}as correm at\u{e9} o port\u{e3}o.";
    assert!(text.chars().count() > 129);
    let at_most: String = text.chars().take(128).collect();
    assert!(policy.validate("password", &at_most).is_ok());
    let over: String = text.chars().take(129).collect();
    assert_eq!(
        reason(policy.validate("password", &over)),
        Some(PasswordRejectedReason::TooLong)
    );
}

#[test]
fn the_minimum_is_12_by_default_and_never_below_8() -> Result<(), ValidationErrors> {
    let (eight, eleven) = ("Vq3-mZt9", "Vq3-mZt9-Hw");
    let recommended = PasswordPolicy::recommended();
    for password in [eight, eleven] {
        assert_eq!(
            reason(recommended.validate("password", password)),
            Some(PasswordRejectedReason::TooShort),
            "{password}"
        );
    }
    let floor = PasswordPolicy::recommended().with_min_chars(*CONFIGURABLE_MIN_CHARS.start())?;
    assert!(floor.validate("password", eight).is_ok());
    assert_eq!(
        reason(floor.validate("password", "Vq3-mZt")),
        Some(PasswordRejectedReason::TooShort)
    );
    let fifteen = PasswordPolicy::recommended().with_min_chars(15)?;
    assert_eq!(
        reason(fifteen.validate("password", "Vq3-mZt9-Hw2-L")),
        Some(PasswordRejectedReason::TooShort)
    );
    assert!(fifteen.validate("password", "Vq3-mZt9-Hw2-Lp").is_ok());
    let ceiling = PasswordPolicy::recommended().with_min_chars(*CONFIGURABLE_MIN_CHARS.end())?;
    let phrase = "Tq9-mZw3-Hv2-Lp8-Yc5-Nb4-Rd6-Xs1-Ge0-Ua7-Fj3-Ok9-Iw2-Pz5-Bn8-Mt4-Qa1-Wd2";
    let sixty_four: String = phrase.chars().take(64).collect();
    let sixty_three: String = phrase.chars().take(63).collect();
    assert!(ceiling.validate("password", &sixty_four).is_ok());
    assert_eq!(
        reason(ceiling.validate("password", &sixty_three)),
        Some(PasswordRejectedReason::TooShort)
    );
    for refused in [0, 7, CONFIGURABLE_MIN_CHARS.end() + 1, 128] {
        assert_eq!(
            codes(
                PasswordPolicy::recommended()
                    .with_min_chars(refused)
                    .map(|_| ())
            ),
            ["password_min_length_invalid"],
            "{refused}"
        );
    }
    Ok(())
}

#[test]
fn the_examples_of_the_specification_hold() {
    let policy = PasswordPolicy::recommended();
    let maria = Some("maria.silva@exemplo.com");
    assert_eq!(
        reason(policy.validate_with_context("password", "maria.silva2026", maria)),
        Some(PasswordRejectedReason::Context)
    );
    for phrase in [
        "Correct-Horse-Battery-9",
        "monkey-garden-violin",
        // Equality, never a search inside the password.
        "monkey-garden-violin-silva",
        // Letters left at an end keep it from matching.
        "Maria_Silva-X9q",
    ] {
        assert!(
            policy
                .validate_with_context("password", phrase, maria)
                .is_ok(),
            "{phrase}"
        );
    }

    // Below 12 characters, so seen with a lower floor.
    let loose = PasswordPolicy::new(1, 128, Vec::<String>::new());
    for password in ["Acme2024!", "Silva_123"] {
        assert_eq!(
            reason(loose.validate_with_context(
                "password",
                password,
                Some("maria.silva@acme.com.br")
            )),
            Some(PasswordRejectedReason::Context),
            "{password}"
        );
    }
    // `jo@x.io` gives no token at all.
    assert!(
        !codes(loose.validate_with_context("password", "jo", Some("jo@x.io")))
            .contains(&"password_context".to_owned())
    );
}

#[test]
fn the_words_of_the_service_and_the_host_need_no_email() -> Result<(), ValidationErrors> {
    let policy = PasswordPolicy::recommended()
        .with_context_words(["Orbit"])?
        .with_app_name("Acme Cloud");
    for password in ["7391Orbit5826", "Acme-Cloud-2024!"] {
        assert_eq!(
            reason(policy.validate("password", password)),
            Some(PasswordRejectedReason::Context),
            "{password}"
        );
    }
    assert!(policy.validate("password", "orbit-cloud-acme-77x").is_ok());
    // A name shorter than three characters adds nothing.
    let short_name = PasswordPolicy::new(1, 128, Vec::<String>::new()).with_app_name("Ax");
    assert!(
        !codes(short_name.validate("password", "ax!!")).contains(&"password_context".to_owned())
    );
    Ok(())
}

#[test]
fn host_context_words_are_bounded_and_never_named() {
    let words = |count: usize, chars: usize| vec!["\u{e9}".repeat(chars); count];
    let configure = |words: Vec<String>| PasswordPolicy::recommended().with_context_words(words);
    assert!(configure(words(MAX_CONTEXT_WORDS, *CONTEXT_WORD_CHARS.start())).is_ok());
    assert!(configure(words(1, *CONTEXT_WORD_CHARS.end())).is_ok());
    for refused in [
        words(MAX_CONTEXT_WORDS + 1, 3),
        words(1, CONTEXT_WORD_CHARS.start() - 1),
        words(1, CONTEXT_WORD_CHARS.end() + 1),
        vec![format!("S3CR3T-CANARY-{}", "x".repeat(60))],
    ] {
        let error = configure(refused).err();
        assert_eq!(
            codes(error.clone().map_or(Ok(()), Err)),
            ["password_context_words_invalid"]
        );
        assert!(error.is_some_and(|error| !format!("{error:?}").contains("S3CR3T")));
    }
}

#[test]
fn nothing_about_the_password_or_the_words_leaves_in_text() -> Result<(), ValidationErrors> {
    let policy = PasswordPolicy::recommended()
        .with_context_words(["Hostcanary"])?
        .with_app_name("Appcanary");
    for (password, email) in [
        ("Hostcanary2024!", None),
        ("Appcanary-2024!", None),
        ("Mailcanary-2024!", Some("mailcanary@example.com")),
    ] {
        let errors = policy
            .validate_with_context("password", password, email)
            .err();
        assert_eq!(
            errors
                .as_ref()
                .and_then(ValidationErrors::password_rejected_reason),
            Some(PasswordRejectedReason::Context),
            "{password}"
        );
        let shown = errors
            .map(|errors| format!("{errors} {errors:?} {policy:?}"))
            .unwrap_or_default()
            .to_lowercase();
        for secret in ["hostcanary", "appcanary", "mailcanary", "2024"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
    Ok(())
}

#[test]
fn the_common_list_compares_the_whole_password_in_ascii() {
    let policy = PasswordPolicy::new(1, 128, ["Hunter2Hunter3", "s\u{e9}nha-forte-1"]);
    assert_eq!(
        reason(policy.validate("password", "HUNTER2hunter3")),
        Some(PasswordRejectedReason::TooCommon)
    );
    // Not a search: a longer password is not on the list.
    assert!(policy.validate("password", "xHunter2Hunter3").is_ok());
    // A character outside printable ASCII skips the list, the space included.
    assert!(policy.validate("password", "s\u{e9}nha-forte-1").is_ok());
    let spaced = PasswordPolicy::new(1, 128, ["hunter2 hunter3"]);
    assert!(spaced.validate("password", "hunter2 hunter3").is_ok());
}
