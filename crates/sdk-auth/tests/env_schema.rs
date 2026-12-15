//! `docs/config/env.schema.json` is the single list of SDK-Auth environment
//! variables. These checks fail when the code, `.env.example` or the catalog
//! itself drift apart, so tools that will read the catalog (planned: an MCP
//! server, create-sdk-auth, a doctor command) never miss or invent a variable.

use std::collections::BTreeSet;

use serde_json::Value;

const SCHEMA: &str = include_str!("../../../docs/config/env.schema.json");
const ENV_EXAMPLE: &str = include_str!("../../../.env.example");
const RUST_SOURCES: [&str; 2] = [
    include_str!("../src/env.rs"),
    include_str!("../src/keys.rs"),
];
const SERVER_SOURCES: [&str; 1] = [include_str!("../../sdk-auth-server/src/config.rs")];
const TEST_SOURCES: [&str; 3] = [
    include_str!("../../sdk-auth-testing/src/lib.rs"),
    include_str!("../../sdk-auth-redis/tests/distributed_contract.rs"),
    include_str!("../examples/load.rs"),
];

fn names_in(source: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = source;
    while let Some(start) = rest.find("SDK_AUTH_") {
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .unwrap_or(tail.len());
        let name = tail[..end].trim_end_matches('_');
        // `NAME_FILE` is the documented file form of a secret, not a variable.
        if !name.ends_with("_FILE") && name.len() > "SDK_AUTH_".len() {
            names.insert(name.to_owned());
        }
        rest = &tail[end..];
    }
    names
}

fn catalog() -> Result<Vec<Value>, String> {
    let schema: Value = serde_json::from_str(SCHEMA).map_err(|error| error.to_string())?;
    schema["variables"]
        .as_array()
        .cloned()
        .ok_or_else(|| "variables must be an array".to_owned())
}

fn catalog_names(consumer: &str) -> Result<BTreeSet<String>, String> {
    Ok(catalog()?
        .iter()
        .filter(|variable| variable["consumer"] == consumer)
        .filter_map(|variable| variable["name"].as_str().map(str::to_owned))
        .collect())
}

#[test]
fn every_variable_the_rust_code_reads_is_in_the_catalog_and_back() -> Result<(), String> {
    let read: BTreeSet<String> = RUST_SOURCES
        .iter()
        .flat_map(|source| names_in(source))
        .collect();
    assert_eq!(read, catalog_names("rust")?);
    Ok(())
}

#[test]
fn the_server_reads_its_variables_and_only_catalog_ones() -> Result<(), String> {
    let read: BTreeSet<String> = SERVER_SOURCES
        .iter()
        .flat_map(|source| names_in(source))
        .collect();
    let server = catalog_names("server")?;
    assert_eq!(
        read, server,
        "sdk-auth-server reads exactly the server variables"
    );
    Ok(())
}

#[test]
fn test_variables_are_read_by_tests() -> Result<(), String> {
    let read: BTreeSet<String> = TEST_SOURCES
        .iter()
        .flat_map(|source| names_in(source))
        .collect();
    for name in catalog_names("test")? {
        assert!(
            read.contains(&name),
            "{name} is not read by any test source"
        );
    }
    Ok(())
}

#[test]
fn env_example_documents_every_variable() -> Result<(), String> {
    let documented = names_in(ENV_EXAMPLE);
    for variable in catalog()? {
        let name = variable["name"].as_str().unwrap_or_default();
        assert!(
            documented.contains(name),
            "{name} is missing from .env.example"
        );
    }
    let known: BTreeSet<String> = catalog()?
        .iter()
        .filter_map(|variable| variable["name"].as_str().map(str::to_owned))
        .collect();
    for name in documented {
        assert!(
            known.contains(&name),
            ".env.example has {name}, which the catalog lacks"
        );
    }
    Ok(())
}

#[test]
fn catalog_entries_are_well_formed() -> Result<(), String> {
    let schema: Value = serde_json::from_str(SCHEMA).map_err(|error| error.to_string())?;
    let mut seen = BTreeSet::new();
    for variable in catalog()? {
        let name = variable["name"].as_str().unwrap_or_default().to_owned();
        assert!(name.starts_with("SDK_AUTH_"), "{name}");
        assert!(seen.insert(name.clone()), "{name} is listed twice");
        let format = variable["format"].as_str().unwrap_or_default();
        assert!(
            schema["formats"].get(format).is_some(),
            "{name}: unknown format {format}"
        );
        let consumer = variable["consumer"].as_str().unwrap_or_default();
        assert!(
            schema["consumers"].get(consumer).is_some(),
            "{name}: unknown consumer"
        );
        let secret = variable["secret"].as_bool();
        let file = variable["file"].as_bool();
        assert!(
            secret.is_some() && file.is_some(),
            "{name}: secret and file are required"
        );
        assert!(
            !(file == Some(true) && secret == Some(false)),
            "{name}: only secrets have a _FILE form"
        );
        if variable.get("generate").is_some() {
            assert_eq!(variable["generate"], "random-32", "{name}");
            assert_eq!(format, "base64-32", "{name}: only keys are generated");
            assert_eq!(secret, Some(true), "{name}: generated keys are secrets");
        }
        if format == "base64-32" {
            assert_eq!(secret, Some(true), "{name}: keys are secrets");
        }
        if format == "enum" {
            assert!(
                variable["values"]
                    .as_array()
                    .is_some_and(|values| !values.is_empty())
            );
        }
        for field in ["required", "description"] {
            assert!(
                variable[field]
                    .as_str()
                    .is_some_and(|text| !text.is_empty()),
                "{name}: {field}"
            );
        }
    }
    Ok(())
}
