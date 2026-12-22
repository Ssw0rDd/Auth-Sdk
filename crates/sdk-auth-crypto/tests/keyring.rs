//! Public contract of the root keyring: the published subkey vectors, the
//! states and pointers of each generation, the `root:N` key ids, and
//! refusals with fixed messages that never quote a key.

use sdk_auth_crypto::{
    Generation, KeyState, Purpose, RootKeyring, SealedSecret, SecretVault as _, VaultKey,
    XChaCha20Vault,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::SecretBytes;
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const VECTORS: &str = include_str!("../../../security/vectors/hkdf-v1.json");

fn generation(value: u16) -> Result<Generation, String> {
    Generation::new(value).ok_or_else(|| format!("generation {value} is out of range"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, String> {
    value[name]
        .as_str()
        .ok_or_else(|| format!("{name} is missing"))
}

fn refusal<T>(result: Result<T, AuthError>) -> Option<(ErrorCode, String)> {
    result
        .err()
        .map(|error| (error.code(), error.message().to_owned()))
}

fn misconfigured(message: &str) -> Option<(ErrorCode, String)> {
    Some((ErrorCode::Misconfigured, message.to_owned()))
}

/// A distinct, valid root per generation.
fn material(generation: u16) -> [u8; 32] {
    [0x40_u8.wrapping_add(generation.to_le_bytes()[0]); 32]
}

fn subkey(keyring: &RootKeyring, purpose: Purpose) -> Result<Option<String>, AuthError> {
    Ok(keyring
        .active_subkey(purpose)?
        .map(|key| hex(key.expose_secret())))
}

fn states(keyring: &RootKeyring) -> Vec<(u16, KeyState)> {
    keyring
        .generations()
        .map(|(generation, state)| (generation.get(), state))
        .collect()
}

#[test]
fn the_vectors_list_every_purpose_in_registry_order() -> TestResult {
    let vectors: Value = serde_json::from_str(VECTORS)?;
    let purposes = vectors["purposes"].as_array().ok_or("no purposes")?;
    let labels: Vec<&str> = purposes
        .iter()
        .map(|purpose| text(purpose, "label"))
        .collect::<Result<_, _>>()?;
    let registry: Vec<&str> = Purpose::ALL.iter().map(|purpose| purpose.label()).collect();
    assert_eq!(labels, registry);
    for (entry, purpose) in purposes.iter().zip(Purpose::ALL) {
        assert_eq!(
            entry["follows_lookup"].as_bool(),
            Some(purpose.follows_lookup()),
            "{}",
            purpose.label()
        );
    }
    assert_eq!(text(&vectors["hkdf"], "salt")?, "sdk-auth/root/v1");
    assert_eq!(text(&vectors["hkdf"], "info_prefix")?, "sdk-auth/v1/");
    Ok(())
}

#[test]
fn the_published_test_roots_derive_the_published_subkeys() -> TestResult {
    let vectors: Value = serde_json::from_str(VECTORS)?;
    for (active, root) in [(1, "r1"), (2, "r2")] {
        let keyring = RootKeyring::published_test_keyring(Some(generation(active)?), None)?;
        assert!(keyring.is_published_test());
        for entry in vectors["purposes"].as_array().ok_or("no purposes")? {
            let label = text(entry, "label")?;
            let purpose = Purpose::ALL
                .into_iter()
                .find(|purpose| purpose.label() == label)
                .ok_or("unknown label")?;
            assert_eq!(
                subkey(&keyring, purpose)?.as_deref(),
                Some(text(entry, root)?),
                "{label} of {root}"
            );
            if purpose == Purpose::KeyCheck {
                let kcv = keyring.kcv(generation(active)?)?.ok_or("no kcv")?;
                assert_eq!(hex(&kcv), text(entry, root)?[..32]);
            }
        }
    }
    Ok(())
}

#[test]
fn the_selection_vectors_hold() -> TestResult {
    let vectors: Value = serde_json::from_str(VECTORS)?;
    for case in vectors["selection"].as_array().ok_or("no selection")? {
        let number = |value: &Value| -> Result<Option<Generation>, String> {
            match value.as_u64() {
                None | Some(0) => Ok(None),
                Some(value) => {
                    generation(u16::try_from(value).map_err(|e| e.to_string())?).map(Some)
                }
            }
        };
        let listed: Vec<u16> = case["generations"]
            .as_array()
            .ok_or("no generations")?
            .iter()
            .map(|value| value.as_u64().and_then(|value| u16::try_from(value).ok()))
            .collect::<Option<_>>()
            .ok_or("bad generation")?;
        let roots: Vec<(Generation, [u8; 32])> = listed
            .iter()
            .map(|&value| Ok((generation(value)?, material(value))))
            .collect::<Result<_, String>>()?;
        let keyring = RootKeyring::from_roots(
            roots
                .iter()
                .map(|(generation, root)| (*generation, &root[..])),
            number(&case["active"])?,
            number(&case["lookup"])?,
        )?;
        let expected: Vec<(u16, KeyState)> = case["states"]
            .as_array()
            .ok_or("no states")?
            .iter()
            .map(|entry| {
                let state = match text(entry, "state")? {
                    "active" => KeyState::Active,
                    "standby" => KeyState::Standby,
                    "retired" => KeyState::Retired,
                    other => return Err(format!("unknown state {other}")),
                };
                let value = entry["generation"].as_u64().ok_or("no generation")?;
                Ok((u16::try_from(value).map_err(|e| e.to_string())?, state))
            })
            .collect::<Result<_, String>>()?;
        assert_eq!(states(&keyring), expected, "{case}");
        let sealing = number(&case["sealing_generation"])?;
        let lookup = number(&case["lookup_generation"])?;
        assert_eq!(keyring.active(), sealing, "{case}");
        assert_eq!(keyring.lookup(), lookup, "{case}");
        // Each kind of purpose uses its own pointer's root.
        for (purpose, pointer) in [(Purpose::Vault, sealing), (Purpose::BffIndex, lookup)] {
            let alone = match pointer {
                Some(pointer) => {
                    let single = RootKeyring::from_root(
                        &material(pointer.get()),
                        pointer,
                        KeyState::Active,
                    )?;
                    subkey(&single, purpose)?
                }
                None => None,
            };
            assert_eq!(
                subkey(&keyring, purpose)?,
                alone,
                "{} in {case}",
                purpose.label()
            );
        }
    }
    Ok(())
}

#[test]
fn root_key_ids_are_canonical() -> TestResult {
    for value in [1, 42, 32_767] {
        let id = generation(value)?.key_id();
        assert_eq!(id, format!("root:{value}"));
        assert_eq!(Generation::from_key_id(&id), Some(generation(value)?));
    }
    for id in [
        "root:0",
        "root:32768",
        "root:99999",
        "root:01",
        "root:",
        "root:+1",
        "root:-1",
        "root:1a",
        "root: 1",
        "ROOT:1",
        "root:1 ",
        "auth-v1",
    ] {
        assert_eq!(Generation::from_key_id(id), None, "{id:?}");
    }
    assert_eq!(Generation::new(0), None);
    assert_eq!(Generation::new(Generation::MAX + 1), None);
    Ok(())
}

#[test]
fn stored_rows_may_carry_root_ids_but_configured_keys_may_not() -> TestResult {
    let nonce = [0_u8; 24];
    for id in ["root:1", "root:32767", "auth-v1"] {
        assert!(
            SealedSecret::from_parts(id.to_owned(), &nonce, vec![0; 16]).is_ok(),
            "{id}"
        );
    }
    for id in ["root:0", "root:32768", "root:01", "root:"] {
        assert!(
            SealedSecret::from_parts(id.to_owned(), &nonce, vec![0; 16]).is_err(),
            "{id}"
        );
    }
    assert_eq!(
        refusal(VaultKey::new("root:1", SecretBytes::new(vec![7; 32]))),
        misconfigured("root:N key identifiers belong to keys derived from a root key")
    );
    assert_eq!(
        refusal(VaultKey::new("root:", SecretBytes::new(vec![7; 32]))),
        misconfigured("vault key identifier is invalid")
    );
    Ok(())
}

/// Turning a root on keeps the legacy vault key readable: it opens what the
/// legacy key sealed, and a fingerprint stored under the legacy id still
/// compares equal.
#[test]
fn a_root_vault_opens_what_the_legacy_key_sealed() -> TestResult {
    let legacy = || VaultKey::new("auth-v1", SecretBytes::new(vec![0x5a; 32]));
    let before = XChaCha20Vault::new("auth-v1", vec![legacy()?])?;
    let sealed = before.seal(b"totp seed", b"aad")?;
    let proof = before.fingerprint(None, b"flow", b"receipt")?;

    let keyring = RootKeyring::from_root(&material(1), generation(1)?, KeyState::Active)?;
    let (active, mut keys) = keyring.vault_keys(Purpose::Vault)?;
    assert_eq!(active.as_deref(), Some("root:1"));
    assert_eq!(
        keys.iter().map(VaultKey::id).collect::<Vec<_>>(),
        ["root:1"]
    );
    keys.push(legacy()?);
    let after = XChaCha20Vault::new(active.ok_or("no active id")?, keys)?;

    assert_eq!(after.open(&sealed, b"aad")?.expose_secret(), b"totp seed");
    assert!(
        after
            .fingerprint(Some("auth-v1"), b"flow", b"receipt")?
            .constant_time_eq(&proof)
    );
    let resealed = after.seal(b"totp seed", b"aad")?;
    assert_eq!(resealed.key_id(), "root:1");
    let stored = SealedSecret::from_parts(
        resealed.key_id().to_owned(),
        resealed.nonce(),
        resealed.ciphertext().to_vec(),
    )?;
    assert_eq!(after.open(&stored, b"aad")?.expose_secret(), b"totp seed");
    Ok(())
}

/// The other purposes would hand out their raw subkeys, of every generation,
/// as vault keys. They are refused before anything is derived.
#[test]
fn only_the_xchacha_purposes_have_vault_keys() -> TestResult {
    let (first, second) = (material(1), material(2));
    let keyring = RootKeyring::from_roots(
        [(generation(1)?, &first[..]), (generation(2)?, &second[..])],
        Some(generation(2)?),
        None,
    )?;
    let mut refused = 0;
    for purpose in Purpose::ALL {
        let result = keyring.vault_keys(purpose);
        if matches!(
            purpose,
            Purpose::Vault | Purpose::BffRecordXChaCha | Purpose::PasswordSeal
        ) {
            let (active, keys) = result?;
            assert_eq!(active.as_deref(), Some("root:2"), "{}", purpose.label());
            assert_eq!(
                keys.iter().map(VaultKey::id).collect::<Vec<_>>(),
                ["root:1", "root:2"],
                "{}",
                purpose.label()
            );
        } else {
            refused += 1;
            assert_eq!(
                refusal(result),
                misconfigured(
                    "only the vault, bff-record/xchacha and password-seal purposes have vault keys"
                ),
                "{}",
                purpose.label()
            );
        }
    }
    assert_eq!(refused, 12);
    assert_eq!(keyring.derivations(), 6);
    Ok(())
}

#[test]
fn a_single_root_is_active_or_on_standby() -> TestResult {
    let active = RootKeyring::from_root(&material(3), generation(3)?, KeyState::Active)?;
    assert_eq!(states(&active), [(3, KeyState::Active)]);
    assert_eq!(
        (active.active(), active.lookup()),
        (Some(generation(3)?), Some(generation(3)?))
    );

    let standby = RootKeyring::from_root(&material(3), generation(3)?, KeyState::Standby)?;
    assert_eq!(states(&standby), [(3, KeyState::Standby)]);
    assert_eq!((standby.active(), standby.lookup()), (None, None));
    for purpose in Purpose::ALL {
        assert!(
            standby.active_subkey(purpose)?.is_none(),
            "{}",
            purpose.label()
        );
    }
    let (sealing, keys) = standby.vault_keys(Purpose::Vault)?;
    assert_eq!(sealing, None);
    assert_eq!(
        keys.iter().map(VaultKey::id).collect::<Vec<_>>(),
        ["root:3"]
    );

    assert_eq!(
        refusal(RootKeyring::from_root(
            &material(3),
            generation(3)?,
            KeyState::Retired
        )),
        misconfigured("a single root key is active or on standby")
    );
    Ok(())
}

#[test]
fn weak_or_inconsistent_roots_are_refused() -> TestResult {
    let one = generation(1)?;
    let two = generation(2)?;
    let three = generation(3)?;
    let counting: Vec<u8> = (0..32).collect();
    let cases: [(&[u8], &str); 5] = [
        (&[0; 32], "a root key must not be all zeros"),
        (
            &counting,
            "the published test root keys are refused outside tests",
        ),
        (
            &[0xff; 32],
            "the published test root keys are refused outside tests",
        ),
        (&[7; 31], "a root key must contain exactly 32 bytes"),
        (&[7; 33], "a root key must contain exactly 32 bytes"),
    ];
    for (root, message) in cases {
        assert_eq!(
            refusal(RootKeyring::from_root(root, one, KeyState::Active)),
            misconfigured(message)
        );
    }
    let (first, second) = (material(1), material(2));
    let pair = |a: &[u8; 32], b: &[u8; 32], active, lookup| {
        RootKeyring::from_roots([(one, &a[..]), (two, &b[..])], active, lookup)
    };
    assert_eq!(
        refusal(pair(&first, &first, Some(two), None)),
        misconfigured("root keys must be distinct")
    );
    assert_eq!(
        refusal(RootKeyring::from_roots(
            [(one, &first[..]), (one, &second[..])],
            Some(one),
            None
        )),
        misconfigured("root key generations must be unique")
    );
    assert_eq!(
        refusal(RootKeyring::from_roots([], None, None)),
        misconfigured("a keyring holds 1 to 32 root keys")
    );
    let many: Vec<(Generation, [u8; 32])> = (1..=33)
        .map(|value| Ok((generation(value)?, material(value))))
        .collect::<Result<_, String>>()?;
    assert_eq!(
        refusal(RootKeyring::from_roots(
            many.iter()
                .map(|(generation, root)| (*generation, &root[..])),
            None,
            None
        )),
        misconfigured("a keyring holds 1 to 32 root keys")
    );
    assert!(
        RootKeyring::from_roots(
            many[..32]
                .iter()
                .map(|(generation, root)| (*generation, &root[..])),
            None,
            None
        )
        .is_ok()
    );
    assert_eq!(
        refusal(pair(&first, &second, Some(three), None)),
        misconfigured("the active generation is not in the keyring")
    );
    let lookup_rule =
        misconfigured("the lookup generation must be in the keyring, at or before the active one");
    assert_eq!(
        refusal(pair(&first, &second, Some(one), Some(two))),
        lookup_rule
    );
    assert_eq!(refusal(pair(&first, &second, None, Some(one))), lookup_rule);
    assert_eq!(
        refusal(pair(&first, &second, Some(two), Some(three))),
        lookup_rule
    );
    Ok(())
}

#[test]
fn matches_finds_any_root() -> TestResult {
    let (first, second) = (material(1), material(2));
    let keyring = RootKeyring::from_roots(
        [(generation(1)?, &first[..]), (generation(2)?, &second[..])],
        Some(generation(2)?),
        None,
    )?;
    assert!(keyring.matches(&first));
    assert!(keyring.matches(&second));
    assert!(!keyring.matches(&material(3)));
    assert!(!keyring.matches(&first[..31]));
    assert!(!keyring.matches(&[]));
    Ok(())
}

#[test]
fn derivations_are_counted_and_debug_shows_no_key() -> TestResult {
    let (first, second) = (material(1), material(2));
    let keyring = RootKeyring::from_roots(
        [(generation(2)?, &second[..]), (generation(1)?, &first[..])],
        Some(generation(2)?),
        Some(generation(1)?),
    )?;
    let debug = format!("{keyring:?}");
    assert_eq!(
        debug,
        r#"RootKeyring { generations: [(1, "retired"), (2, "active")], active: Some(2), lookup: Some(1), published_test: false, .. }"#
    );
    let _ = keyring.matches(&first);
    let _ = keyring.generations().count();
    assert_eq!(keyring.derivations(), 0);
    let _ = keyring.active_subkey(Purpose::BffIndex)?;
    assert_eq!(keyring.derivations(), 1);
    let _ = keyring.vault_keys(Purpose::Vault)?;
    assert_eq!(keyring.derivations(), 3);
    let _ = keyring.kcv(generation(1)?)?;
    assert_eq!(keyring.kcv(generation(9)?)?, None);
    assert_eq!(keyring.derivations(), 4);
    Ok(())
}

#[cfg(feature = "keyring-file")]
mod file {
    use super::*;
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
    };

    const NEGATIVES: &str = include_str!("../../../security/vectors/keyring-v1-negative.json");

    #[test]
    fn every_negative_document_is_refused_with_its_message() -> TestResult {
        let negatives: Value = serde_json::from_str(NEGATIVES)?;
        let cases = negatives["cases"].as_array().ok_or("no cases")?;
        assert_eq!(cases.len(), 47);
        for case in cases {
            let name = text(case, "name")?;
            assert_eq!(
                refusal(RootKeyring::from_json(text(case, "document")?)),
                misconfigured(text(case, "error")?),
                "{name}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_document_reads_the_three_base64_forms_and_the_pointers() -> TestResult {
        let roots = [material(1), material(2), material(3)];
        let document = format!(
            r#"{{
                "format": 1, "active": 2, "lookup": 1,
                "keys": [
                    {{ "generation": 3, "material": "{}" }},
                    {{ "generation": 1, "material": "{}" }},
                    {{ "generation": 2, "material": "{}" }}
                ]
            }}"#,
            URL_SAFE_NO_PAD.encode(roots[2]),
            STANDARD.encode(roots[0]),
            URL_SAFE.encode(roots[1]),
        );
        let keyring = RootKeyring::from_json(&document)?;
        assert_eq!(
            states(&keyring),
            [
                (1, KeyState::Retired),
                (2, KeyState::Active),
                (3, KeyState::Standby)
            ]
        );
        assert_eq!(keyring.lookup(), Some(generation(1)?));
        for (index, root) in roots.iter().enumerate() {
            assert!(keyring.matches(root), "root {index}");
        }

        let adoption = RootKeyring::from_json(&format!(
            r#"{{"format":1,"active":0,"keys":[{{"generation":1,"material":"{}"}},{{"generation":2,"material":"{}"}}]}}"#,
            STANDARD.encode(roots[0]),
            STANDARD.encode(roots[1]),
        ))?;
        assert_eq!(
            states(&adoption),
            [(1, KeyState::Standby), (2, KeyState::Standby)]
        );
        assert_eq!((adoption.active(), adoption.lookup()), (None, None));
        Ok(())
    }

    #[test]
    fn thirty_three_keys_are_refused() -> TestResult {
        let entries: Vec<String> = (1..=33_u16)
            .map(|value| {
                format!(
                    r#"{{"generation":{value},"material":"{}"}}"#,
                    STANDARD.encode(material(value))
                )
            })
            .collect();
        let document = |count: usize| {
            format!(
                r#"{{"format":1,"active":1,"keys":[{}]}}"#,
                entries[..count].join(",")
            )
        };
        assert!(RootKeyring::from_json(&document(32)).is_ok());
        assert_eq!(
            refusal(RootKeyring::from_json(&document(33))),
            misconfigured("a keyring holds 1 to 32 root keys")
        );
        Ok(())
    }

    /// A random root put where a parser would quote it: in a field of the
    /// wrong type, as the name of an unknown field, twice, or under an
    /// unlisted active generation. No message and no `Debug` shows it.
    #[test]
    fn no_refusal_and_no_debug_quotes_a_random_root() -> TestResult {
        use rand_core::{OsRng, RngCore as _};
        let mut root = [0_u8; 32];
        OsRng.fill_bytes(&mut root);
        let standard = STANDARD.encode(root);
        let needles = [
            standard.clone(),
            URL_SAFE.encode(root),
            URL_SAFE_NO_PAD.encode(root),
            hex(&root),
            hex(&root).to_uppercase(),
        ];
        let documents = [
            format!(
                r#"{{"format":1,"active":1,"keys":[{{"generation":"{standard}","material":"{standard}"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"active":1,"{standard}":1,"keys":[{{"generation":1,"material":"{standard}"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"active":1,"keys":[{{"generation":1,"material":1,"{standard}":"{standard}"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"active":2,"keys":[{{"generation":1,"material":"{standard}"}},{{"generation":2,"material":"{standard}"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"active":3,"keys":[{{"generation":1,"material":"{standard}"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"active":1,"keys":[{{"generation":1,"material":"{standard} "}}]}}"#
            ),
        ];
        for document in &documents {
            let error = RootKeyring::from_json(document)
                .err()
                .ok_or("the document was accepted")?;
            let shown = format!("{error} {error:?}");
            for needle in &needles {
                assert!(!shown.contains(needle.as_str()), "{shown}");
            }
        }
        let keyring = RootKeyring::from_json(&format!(
            r#"{{"format":1,"active":1,"keys":[{{"generation":1,"material":"{standard}"}}]}}"#
        ))?;
        let (_, keys) = keyring.vault_keys(Purpose::Vault)?;
        let shown = format!("{keyring:?} {keys:?}");
        for needle in &needles {
            assert!(!shown.contains(needle.as_str()), "{shown}");
        }
        Ok(())
    }
}
