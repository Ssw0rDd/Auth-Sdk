//! `keygen`, with and without `--legacy`, writes exactly the keys the catalog
//! says to generate, plus the delivery webhook secret, so a new random-32
//! variable cannot be forgotten.

use std::collections::BTreeSet;

use sdk_auth_server::keygen::{GENERATED, GENERATED_LEGACY, KeyKind};
use serde_json::Value;

const SCHEMA: &str = include_str!("../../../docs/config/env.schema.json");

#[test]
fn keygen_covers_every_generated_variable() -> Result<(), String> {
    let schema: Value = serde_json::from_str(SCHEMA).map_err(|error| error.to_string())?;
    let variables = schema["variables"]
        .as_array()
        .ok_or("variables must be an array")?;
    let mut expected: BTreeSet<&str> = variables
        .iter()
        .filter(|variable| variable["generate"] == "random-32")
        .filter_map(|variable| variable["name"].as_str())
        .collect();
    let webhook_secrets: Vec<&str> = variables
        .iter()
        .filter(|variable| variable["format"] == "webhook-secret")
        .filter_map(|variable| variable["name"].as_str())
        .collect();
    expected.extend(webhook_secrets.iter().copied());
    let tables = || GENERATED.iter().chain(GENERATED_LEGACY);
    let written: BTreeSet<&str> = tables().map(|(name, _, _)| *name).collect();
    assert_eq!(written, expected);
    for (name, kind, _) in tables() {
        let is_webhook = webhook_secrets.contains(name);
        assert_eq!(*kind == KeyKind::WebhookSecret, is_webhook, "{name}");
    }
    Ok(())
}
