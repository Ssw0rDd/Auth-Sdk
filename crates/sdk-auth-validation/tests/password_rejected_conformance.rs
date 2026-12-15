//! The shared vectors of `security/conformance/password-rejected.json`, run
//! against the local policy. The TypeScript suite runs the same file through
//! the BFF on both targets. A breach source decides `compromised` only after
//! every local rule passes, so here those vectors must pass the local rules.

use std::collections::BTreeSet;

use sdk_auth_validation::{PasswordPolicy, PasswordRejectedReason, ValidationErrors};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    name: String,
    password: String,
    email: String,
    context_words: Vec<String>,
    expected_reason: Option<PasswordRejectedReason>,
}

#[test]
fn the_shared_password_vectors_hold_for_the_local_policy() -> Result<(), Box<dyn std::error::Error>>
{
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../security/conformance/password-rejected.json"
    );
    let vectors: Vec<Vector> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    assert!(!vectors.is_empty());
    // As on the TypeScript targets: one policy for the run, holding every
    // vector's host words.
    let words: BTreeSet<&str> = vectors
        .iter()
        .flat_map(|vector| vector.context_words.iter().map(String::as_str))
        .collect();
    let policy = PasswordPolicy::recommended().with_context_words(words)?;
    for vector in &vectors {
        let local = vector
            .expected_reason
            .filter(|reason| *reason != PasswordRejectedReason::Compromised);
        let found = policy
            .validate_with_context("password", &vector.password, Some(&vector.email))
            .err()
            .as_ref()
            .and_then(ValidationErrors::password_rejected_reason);
        assert_eq!(found, local, "{}", vector.name);
    }
    Ok(())
}
