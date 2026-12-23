//! The root key variables: what `keyring_from_env` accepts, refuses and logs,
//! and how `AuthKitBuilder::from_env_source` treats the per-purpose keys
//! next to a root.
#![cfg(feature = "memory")]

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use sdk_auth::keys::{KeyState, RootKeyring, keyring_from_env};
use sdk_auth::prelude::*;
use serde_json::Value;
use tracing_subscriber::util::SubscriberInitExt as _;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const NEGATIVES: &str = include_str!("../../../security/vectors/keyring-v1-negative.json");

/// A root key whose base64 differs between the standard and URL alphabets.
const ROOT: [u8; 32] = [0xfb; 32];

fn text(root: &[u8]) -> String {
    STANDARD.encode(root)
}

fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn refusal<T>(result: Result<T, AuthError>) -> (ErrorCode, String) {
    match result {
        Ok(_) => (ErrorCode::Internal, "accepted".to_owned()),
        Err(error) => (error.code(), error.message().to_owned()),
    }
}

/// The states of the keyring in `pairs`, by generation.
fn states(pairs: &[(&str, &str)]) -> TestResult<Vec<(u16, KeyState)>> {
    let keyring = keyring_from_env(&vars(pairs))?.ok_or("no keyring")?;
    Ok(keyring
        .generations()
        .map(|(generation, state)| (generation.get(), state))
        .collect())
}

thread_local! {
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct ThreadLog;

impl Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOGGED.with(|logged| logged.borrow_mut().extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One global subscriber for this test binary, writing to the log of the
/// running test. Every test that logs calls it first, so no callsite is
/// registered before the subscriber is.
fn logs() -> String {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    assert!(*INSTALLED.get_or_init(|| {
        tracing_subscriber::fmt()
            .with_writer(|| ThreadLog)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish()
            .try_init()
            .is_ok()
    }));
    LOGGED.with(|logged| String::from_utf8_lossy(&logged.take()).into_owned())
}

/// A file under the temporary directory that no other test uses.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str, content: &str) -> TestResult<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sdk-auth-env-keyring-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::write(&path, content)?;
        #[cfg(unix)]
        set_mode(&path, 0o600)?;
        Ok(Self(path))
    }

    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[test]
fn a_root_reads_the_three_base64_forms_and_both_states() -> TestResult {
    let _ = logs();
    for encoded in [
        STANDARD.encode(ROOT),
        URL_SAFE.encode(ROOT),
        URL_SAFE_NO_PAD.encode(ROOT),
    ] {
        let root = ("SDK_AUTH_ROOT_KEY_B64", encoded.as_str());
        let generation = ("SDK_AUTH_ROOT_KEY_GENERATION", "32767");
        for (state, expected) in [
            (None, KeyState::Active),
            (Some("active"), KeyState::Active),
            (Some("standby"), KeyState::Standby),
        ] {
            let mut pairs = vec![root, generation];
            pairs.extend(state.map(|state| ("SDK_AUTH_ROOT_KEY_STATE", state)));
            assert_eq!(states(&pairs)?, [(32767, expected)]);
        }
        let keyring = keyring_from_env(&vars(&[root, generation]))?.ok_or("no keyring")?;
        assert!(keyring.matches(&ROOT));
    }
    Ok(())
}

#[test]
fn a_keyring_file_lists_generations_and_the_log_compares_instances() -> TestResult {
    let _ = logs();
    let keys: Vec<String> = [1_u8, 2, 3]
        .iter()
        .map(|n| {
            format!(
                r#"{{"generation": {n}, "material": "{}"}}"#,
                text(&[*n; 32])
            )
        })
        .collect();
    let document = |active: u8| {
        format!(
            r#"{{"format": 1, "active": {active}, "keys": [{}]}}"#,
            keys.join(",")
        )
    };
    let file = Scratch::new("three", &document(2))?;
    let pairs = [("SDK_AUTH_KEYRING_FILE", file.path())];
    let pairs = [(pairs[0].0, pairs[0].1.as_str())];
    assert_eq!(
        states(&pairs)?,
        [
            (1, KeyState::Retired),
            (2, KeyState::Active),
            (3, KeyState::Standby)
        ]
    );
    let log = logs();
    let keyring = RootKeyring::from_json(&document(2))?;
    let checks: Vec<String> = keyring
        .generations()
        .map(|(generation, _)| {
            let [a, b, c, d, ..] = keyring.kcv(generation)?.unwrap_or_default();
            Ok(format!("{generation}:{a:02x}{b:02x}{c:02x}{d:02x}"))
        })
        .collect::<Result<_, AuthError>>()?;
    assert_eq!(
        log.trim(),
        format!(
            "INFO keyring source=file generations=[1:retired,2:active,3:standby] lookup=2 kcv=[{}]",
            checks.join(",")
        )
    );
    // `active: 0` is the adoption step: the per-purpose keys stay in charge.
    let waiting = document(0);
    assert!(
        states(&[("SDK_AUTH_KEYRING", &waiting)])?
            .iter()
            .all(|(_, state)| *state == KeyState::Standby)
    );
    Ok(())
}

#[test]
fn without_a_root_the_deprecation_is_logged_once() -> TestResult {
    let _ = logs();
    assert!(keyring_from_env(&vars(&[("SDK_AUTH_ROOT_KEY_B64", " ")]))?.is_none());
    assert_eq!(
        logs().trim(),
        "WARN no root key configured; per-purpose key variables are deprecated (ADR 0021)"
    );
    Ok(())
}

#[test]
fn every_wrong_root_variable_is_refused_by_name() {
    const NEEDS_ROOT: &str =
        "SDK_AUTH_ROOT_KEY_GENERATION and SDK_AUTH_ROOT_KEY_STATE need SDK_AUTH_ROOT_KEY_B64";
    const NOT_32: &str = "SDK_AUTH_ROOT_KEY_B64 must be base64 of 32 random bytes";
    const PUBLISHED: &str =
        "SDK_AUTH_ROOT_KEY_B64: the published test root keys are refused outside tests";
    const RANGE: &str = "SDK_AUTH_ROOT_KEY_GENERATION must be 1 to 32767";
    let good = text(&ROOT);
    let counting: Vec<u8> = (0..32).collect();
    let root = "SDK_AUTH_ROOT_KEY_B64";
    let generation = "SDK_AUTH_ROOT_KEY_GENERATION";
    let state = "SDK_AUTH_ROOT_KEY_STATE";
    let mut cases: Vec<(Vec<(&str, String)>, &str)> = vec![
        (vec![(generation, "1".into())], NEEDS_ROOT),
        (vec![(state, "standby".into())], NEEDS_ROOT),
        (
            vec![(generation, "1".into()), ("SDK_AUTH_KEYRING", "{}".into())],
            NEEDS_ROOT,
        ),
        (
            vec![(root, good.clone())],
            "SDK_AUTH_ROOT_KEY_GENERATION is required with SDK_AUTH_ROOT_KEY_B64",
        ),
        (
            vec![(root, good.clone()), ("SDK_AUTH_KEYRING", "{}".into())],
            "SDK_AUTH_ROOT_KEY_B64 and SDK_AUTH_KEYRING are both set",
        ),
    ];
    for wrong in ["0", "32768", "70000", "-1", "+1", "1.0", "one"] {
        cases.push((
            vec![(root, good.clone()), (generation, wrong.into())],
            RANGE,
        ));
    }
    for wrong in ["retired", "Active", "1"] {
        cases.push((
            vec![
                (root, good.clone()),
                (generation, "1".into()),
                (state, wrong.into()),
            ],
            "SDK_AUTH_ROOT_KEY_STATE must be active or standby",
        ));
    }
    for (wrong, message) in [
        (text(&[7; 31]), NOT_32),
        (text(&[7; 33]), NOT_32),
        ("not base64!".into(), NOT_32),
        (good.trim_end_matches('=').to_owned(), NOT_32),
        (
            text(&[0; 32]),
            "SDK_AUTH_ROOT_KEY_B64: a root key must not be all zeros",
        ),
        (text(&counting), PUBLISHED),
        (text(&[0xff; 32]), PUBLISHED),
    ] {
        cases.push((vec![(root, wrong), (generation, "1".into())], message));
    }
    for (pairs, message) in cases {
        let env: HashMap<String, String> = pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        assert_eq!(
            refusal(keyring_from_env(&env)),
            (ErrorCode::Misconfigured, message.to_owned())
        );
    }
}

#[test]
fn every_wrong_document_is_refused_by_name() -> TestResult {
    let negatives: Value = serde_json::from_str(NEGATIVES)?;
    let cases = negatives["cases"].as_array().ok_or("no cases")?;
    assert_eq!(cases.len(), 47);
    for case in cases {
        let document = case["document"].as_str().ok_or("no document")?;
        let error = case["error"].as_str().ok_or("no error")?;
        assert_eq!(
            refusal(keyring_from_env(&vars(&[("SDK_AUTH_KEYRING", document)]))),
            (
                ErrorCode::Misconfigured,
                format!("SDK_AUTH_KEYRING: {error}")
            ),
            "{}",
            case["name"]
        );
    }
    let large = Scratch::new("large", &" ".repeat(64 * 1024 + 1))?;
    assert_eq!(
        refusal(keyring_from_env(&vars(&[(
            "SDK_AUTH_KEYRING_FILE",
            &large.path()
        )])))
        .1,
        "SDK_AUTH_KEYRING_FILE: an SDK-Auth secret file is larger than 64 KiB"
    );
    Ok(())
}

/// A deployment that already has every per-purpose key of an `AuthKit`.
fn site(state: &str, extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut env = vars(&[
        ("SDK_AUTH_STORE", "memory"),
        ("SDK_AUTH_ROOT_KEY_B64", &text(&ROOT)),
        ("SDK_AUTH_ROOT_KEY_GENERATION", "1"),
        ("SDK_AUTH_ROOT_KEY_STATE", state),
    ]);
    env.extend(vars(extra));
    env
}

#[tokio::test]
async fn the_vault_key_is_optional_only_with_an_active_root() -> TestResult {
    let _ = logs();
    const REQUIRED: &str =
        "SDK_AUTH_VAULT_KEY_B64 is required unless a root key is active (SDK_AUTH_ROOT_KEY_B64)";
    let (root, vault) = (text(&ROOT), text(&[0x21; 32]));
    let vault = ("SDK_AUTH_VAULT_KEY_B64", vault.as_str());
    let accepted = [
        site("active", &[]),
        site("active", &[vault]),
        site("standby", &[vault]),
        vars(&[("SDK_AUTH_STORE", "memory"), vault]),
        // A legacy id that looks like a generation is still a legacy id.
        site("active", &[vault, ("SDK_AUTH_VAULT_KEY_ID", "r1")]),
        site(
            "active",
            &[
                ("SDK_AUTH_RETIRED_VAULT_KEY_B64", vault.1),
                ("SDK_AUTH_RETIRED_VAULT_KEY_ID", "auth-v1"),
            ],
        ),
    ];
    for env in accepted {
        AuthKitBuilder::from_env_source(&env).await?.build().await?;
    }
    let derived_id = "root:N key identifiers belong to keys derived from a root key";
    for (env, message) in [
        (
            site("standby", &[]),
            "SDK_AUTH_VAULT_KEY_B64 is required while the root key is on standby; restore the key in use"
                .to_owned(),
        ),
        (
            vars(&[("SDK_AUTH_STORE", "memory")]),
            REQUIRED.to_owned(),
        ),
        (
            site("active", &[("SDK_AUTH_VAULT_KEY_B64", &root)]),
            "SDK_AUTH_VAULT_KEY_B64 must differ from every root key".to_owned(),
        ),
        (
            site("active", &[("SDK_AUTH_VAULT_KEY_B64", "short")]),
            "SDK_AUTH_VAULT_KEY_B64 must be base64 of 32 random bytes".to_owned(),
        ),
        (
            site("active", &[vault, ("SDK_AUTH_VAULT_KEY_ID", "root:1")]),
            format!("SDK_AUTH_VAULT_KEY_ID: {derived_id}"),
        ),
        (
            site("active", &[("SDK_AUTH_RETIRED_VAULT_KEY_B64", vault.1)]),
            "SDK_AUTH_RETIRED_VAULT_KEY_ID is required with SDK_AUTH_RETIRED_VAULT_KEY_B64"
                .to_owned(),
        ),
        (
            site(
                "active",
                &[
                    ("SDK_AUTH_RETIRED_VAULT_KEY_B64", vault.1),
                    ("SDK_AUTH_RETIRED_VAULT_KEY_ID", "root:1"),
                ],
            ),
            format!("SDK_AUTH_RETIRED_VAULT_KEY_ID: {derived_id}"),
        ),
        #[cfg(feature = "redis")]
        (
            site(
                "standby",
                &[vault, ("SDK_AUTH_REDIS_URL", "rediss://cache.example.com")],
            ),
            "SDK_AUTH_REDIS_PRIVACY_KEY_B64 is required while the root key is on standby; restore the key in use"
                .to_owned(),
        ),
        #[cfg(feature = "redis")]
        (
            site("active", &[("SDK_AUTH_REDIS_PRIVACY_KEY_B64", vault.1)]),
            "SDK_AUTH_REDIS_PRIVACY_KEY_B64 needs SDK_AUTH_REDIS_URL".to_owned(),
        ),
        #[cfg(feature = "redis")]
        (
            site("active", &[("SDK_AUTH_REDIS_PRIVACY_KEY_B64", &root)]),
            "SDK_AUTH_REDIS_PRIVACY_KEY_B64 must differ from every root key".to_owned(),
        ),
        #[cfg(feature = "email-otp")]
        (
            site("active", &[("SDK_AUTH_EMAIL_OTP_KEY_B64", &root)]),
            "SDK_AUTH_EMAIL_OTP_KEY_B64 must differ from every root key".to_owned(),
        ),
    ] {
        assert_eq!(
            refusal(AuthKitBuilder::from_env_source(&env).await),
            (ErrorCode::Misconfigured, message)
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_root_file_other_users_can_read_is_refused() -> TestResult {
    let _ = logs();
    let document = format!(
        r#"{{"format": 1, "active": 1, "keys": [{{"generation": 1, "material": "{}"}}]}}"#,
        text(&ROOT)
    );
    for (name, content) in [
        ("SDK_AUTH_ROOT_KEY_B64", text(&ROOT)),
        ("SDK_AUTH_KEYRING", document),
    ] {
        let file = Scratch::new("mode", &content)?;
        // The way Kubernetes mounts a secret: a link to the file.
        let link = PathBuf::from(format!("{}-link", file.path()));
        std::os::unix::fs::symlink(&file.0, &link)?;
        let link = Scratch(link);
        let read = |path: &str| {
            let mut env = vars(&[(&format!("{name}_FILE"), path)]);
            if name == "SDK_AUTH_ROOT_KEY_B64" {
                env.extend(vars(&[("SDK_AUTH_ROOT_KEY_GENERATION", "1")]));
            }
            keyring_from_env(&env)
        };
        for mode in [0o400, 0o440, 0o600] {
            set_mode(&file.0, mode)?;
            assert!(read(&file.path())?.is_some(), "{name} {mode:o}");
            assert!(read(&link.path())?.is_some(), "{name} {mode:o} link");
        }
        for mode in [0o644, 0o604, 0o602, 0o601, 0o444] {
            set_mode(&file.0, mode)?;
            assert_eq!(
                refusal(read(&file.path())).1,
                format!(
                    "{name}_FILE: the key file is readable by other users; use mode 0400 (or defaultMode 0440)"
                ),
                "{mode:o}"
            );
        }
    }
    Ok(())
}
