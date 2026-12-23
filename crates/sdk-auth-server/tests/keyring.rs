//! A root key in the server: which per-purpose keys it replaces, one read of
//! it per start, browser sessions that survive its adoption, no derivation
//! while serving, and no key material in any log, error or `Debug`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use http_body_util::BodyExt as _;
use rand_core::{OsRng, RngCore as _};
use sdk_auth::env::EnvSource;
use sdk_auth::keys::{Generation, KeyState, Purpose, RootKeyring};
use sdk_auth::types::SecretString;
use sdk_auth::{AuthError, AuthKit, AuthKitBuilder};
use sdk_auth_axum::{AtomicBlobStore, BffKeys, MemoryBlobStore, browser};
use sdk_auth_server::app;
use sdk_auth_server::config::ServerConfig;
use sdk_auth_server::device::NetworkFingerprint;
use serde_json::{Value, json};
use sha2::Sha256;
use tower::ServiceExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Env = HashMap<String, String>;

const ORIGIN: &str = "https://app.example";
const EMAIL: &str = "root@example.com";
const PASSWORD: &str = "correct horse battery staple";
const LEGACY: [&str; 4] = [
    "SDK_AUTH_VAULT_KEY_B64",
    "SDK_AUTH_BFF_KEY_B64",
    "SDK_AUTH_BFF_INDEX_KEY_B64",
    "SDK_AUTH_NETWORK_HASH_KEY_B64",
];

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn vars(pairs: &[(&str, &str)]) -> Env {
    let mut env: Env = [
        ("SDK_AUTH_STORE", "memory"),
        ("SDK_AUTH_PUBLIC_ORIGIN", ORIGIN),
        ("SDK_AUTH_REALM_ID", "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e"),
        ("SDK_AUTH_LISTEN_ADDR", "127.0.0.1:0"),
        ("SDK_AUTH_ADMIN_ADDR", "off"),
        ("SDK_AUTH_BREACH_CHECK", "off"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    for (name, value) in pairs {
        env.insert((*name).to_owned(), (*value).to_owned());
    }
    env
}

/// `env` with the four keys a server without a root needs.
fn with_legacy(mut env: Env) -> Env {
    for (byte, name) in (0x31..).zip(LEGACY) {
        env.insert(name.to_owned(), key(byte));
    }
    env
}

fn with_root(mut env: Env, root: &str, state: &str) -> Env {
    for (name, value) in [
        ("SDK_AUTH_ROOT_KEY_B64", root),
        ("SDK_AUTH_ROOT_KEY_GENERATION", "1"),
        ("SDK_AUTH_ROOT_KEY_STATE", state),
    ] {
        env.insert(name.to_owned(), value.to_owned());
    }
    env
}

fn message<T>(result: Result<T, AuthError>) -> String {
    result
        .err()
        .map_or_else(|| "accepted".to_owned(), |error| error.message().to_owned())
}

thread_local! {
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct ThreadLog;

impl io::Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        LOGGED.with(|logged| logged.borrow_mut().extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Installs once the global subscriber of this test binary, at TRACE, and
/// takes what the running test logged so far.
fn logs() -> String {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    assert!(*INSTALLED.get_or_init(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| ThreadLog)
            .with_ansi(false)
            .finish()
            .try_init()
            .is_ok()
    }));
    LOGGED.with(|logged| String::from_utf8_lossy(&logged.take()).into_owned())
}

#[test]
fn only_an_active_root_replaces_the_required_keys() -> TestResult {
    let _ = logs();
    let root = key(0x42);
    assert!(ServerConfig::from_env(&with_root(vars(&[]), &root, "active")).is_ok());
    for name in &LEGACY[1..] {
        let standby =
            format!("{name} is required while the root key is on standby; restore the key in use");
        let without = |env: Env| {
            let mut env = with_legacy(env);
            env.remove(*name);
            message(ServerConfig::from_env(&env))
        };
        let required =
            format!("{name} is required unless a root key is active (SDK_AUTH_ROOT_KEY_B64)");
        assert!(without(vars(&[])).starts_with(&required), "{name}");
        assert_eq!(without(with_root(vars(&[]), &root, "standby")), standby);
        assert_eq!(without(with_root(vars(&[]), &root, "active")), "accepted");
        let mut same = with_root(vars(&[]), &root, "active");
        same.insert((*name).to_owned(), root.clone());
        assert_eq!(
            message(ServerConfig::from_env(&same)),
            format!("{name} must differ from every root key")
        );
    }
    let mut named = with_root(with_legacy(vars(&[])), &root, "active");
    named.insert("SDK_AUTH_BFF_KEY_ID".to_owned(), "root:1".to_owned());
    assert_eq!(
        message(ServerConfig::from_env(&named)),
        "SDK_AUTH_BFF_KEY_ID: root:N key identifiers belong to keys derived from a root key"
    );
    let _ = logs();
    let _ = ServerConfig::from_env(&with_root(with_legacy(vars(&[])), &root, "active"))?;
    assert!(logs().contains(
        "keyring legacy overrides: SDK_AUTH_BFF_INDEX_KEY_B64 (bff-index), SDK_AUTH_NETWORK_HASH_KEY_B64 (network-hash)"
    ));
    Ok(())
}

/// Counts the reads of each variable.
struct Counting(Env, Mutex<HashMap<String, usize>>);

impl EnvSource for Counting {
    fn var(&self, name: &str) -> Option<String> {
        if let Ok(mut reads) = self.1.lock() {
            *reads.entry(name.to_owned()).or_default() += 1;
        }
        self.0.get(name).cloned()
    }
}

#[tokio::test]
async fn a_start_reads_the_root_once() -> TestResult {
    let _ = logs();
    let env = Counting(with_root(vars(&[]), &key(0x42), "active"), Mutex::default());
    let config = ServerConfig::from_env(&env)?;
    let server = app::start(&env, config, async {}).await?;
    server.wait().await?;
    let reads = env.1.lock().map_err(|_| "poisoned")?;
    for name in [
        "SDK_AUTH_ROOT_KEY_B64",
        "SDK_AUTH_ROOT_KEY_B64_FILE",
        "SDK_AUTH_KEYRING",
        "SDK_AUTH_KEYRING_FILE",
    ] {
        assert_eq!(reads.get(name), Some(&1), "{name}");
    }
    Ok(())
}

/// One deployment, whose accounts and browser records outlive each
/// configuration of its keys.
struct Site {
    kit: Arc<AuthKit>,
    records: Arc<dyn AtomicBlobStore>,
}

impl Site {
    async fn new(realm: sdk_auth::types::RealmId) -> TestResult<Self> {
        let kit = AuthKit::builder()
            .breach_check_off()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .build()
            .await?;
        let registration = kit
            .identity()
            .register(sdk_auth::RegisterRequest {
                realm_id: realm,
                email: EMAIL.to_owned(),
                password: SecretString::new(PASSWORD),
                device: Default::default(),
            })
            .await?;
        let token = SecretString::new(registration.verification.token.expose_secret());
        kit.identity().verify_email(realm, &token).await?;
        Ok(Self {
            kit: Arc::new(kit),
            records: Arc::new(MemoryBlobStore::new(64)),
        })
    }

    fn routes(&self, config: ServerConfig) -> Result<Router, AuthError> {
        let settings = app::browser_config(&config)?;
        Ok(browser::router(
            Arc::clone(&self.kit),
            settings,
            Arc::clone(&self.records),
            config.keys,
        ))
    }
}

/// The cookies `response` set, as the browser sends them back.
fn cookies(response: &axum::response::Response) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok()?.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}

async fn get(routes: &Router, path: &str, cookie: &str) -> TestResult<(String, Value)> {
    let request = Request::builder()
        .uri(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())?;
    let response = routes.clone().oneshot(request).await?;
    let set = cookies(&response);
    let bytes = response.into_body().collect().await?.to_bytes();
    Ok((set, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}

/// Signs in through the browser routes; the session cookie.
async fn sign_in(routes: &Router) -> TestResult<String> {
    let (cookie, csrf) = get(routes, "/auth/csrf", "").await?;
    let request = Request::builder()
        .method("POST")
        .uri("/auth/password")
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header(
            "x-csrf-token",
            csrf["csrfToken"].as_str().ok_or("no csrf token")?,
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": EMAIL, "password": PASSWORD }).to_string(),
        ))?;
    let response = routes.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    Ok(cookies(&response))
}

async fn signed_in(routes: &Router, cookie: &str) -> TestResult<bool> {
    let (_, session) = get(routes, "/auth/session", cookie).await?;
    Ok(session["authenticated"] == true)
}

#[tokio::test]
async fn browser_sessions_survive_the_adoption_of_a_root() -> TestResult {
    let _ = logs();
    let root = key(0x42);
    let config = |env: Env| ServerConfig::from_env(&env);
    let before = config(with_legacy(vars(&[])))?;
    let site = Site::new(before.realm_id).await?;
    let before = site.routes(before)?;
    let standby = site.routes(config(with_root(with_legacy(vars(&[])), &root, "standby"))?)?;
    let active = config(with_root(with_legacy(vars(&[])), &root, "active"))?;
    // The keys derived for these purposes, and no others, are the ones in use.
    let mut by_hand = config(with_root(vars(&[]), &root, "active"))?;
    let derived = by_hand.keyring.clone().ok_or("no keyring")?;
    assert_eq!(
        by_hand
            .network
            .as_ref()
            .map(|network| network.key.expose_secret()),
        derived
            .active_subkey(Purpose::NetworkHash)?
            .as_ref()
            .map(|key| key.expose_secret())
    );
    let from_root = site.routes(config(with_root(vars(&[]), &root, "active"))?)?;
    let (_, mut records) = derived.vault_keys(Purpose::BffRecordXChaCha)?;
    by_hand.keys = BffKeys::new(
        records.pop().ok_or("no record key")?,
        records,
        derived
            .active_subkey(Purpose::BffIndex)?
            .ok_or("no index key")?,
    )?;
    let by_hand = site.routes(by_hand)?;
    let cookie = sign_in(&from_root).await?;
    assert!(signed_in(&by_hand, &cookie).await?);
    let keyring = active.keyring.clone().ok_or("no keyring")?;
    let active = site.routes(active)?;
    let derived_at_start = keyring.derivations();
    assert!(derived_at_start > 0);

    // Nobody is signed out by the root, on standby or active.
    let old = sign_in(&before).await?;
    assert!(signed_in(&standby, &old).await?);
    assert!(signed_in(&active, &old).await?);
    // What a standby instance seals, one without the root still opens.
    let waiting = sign_in(&standby).await?;
    assert!(signed_in(&before, &waiting).await?);
    // What the active one seals needs the root, active or on standby.
    let new = sign_in(&active).await?;
    assert!(signed_in(&active, &new).await?);
    assert!(signed_in(&standby, &new).await?);
    // An instance without it deletes the record it cannot open, which is why
    // the root goes everywhere on standby first.
    let lost = sign_in(&active).await?;
    assert!(!signed_in(&before, &lost).await?);
    assert!(!signed_in(&active, &lost).await?);
    assert_eq!(
        keyring.derivations(),
        derived_at_start,
        "a request derived a key"
    );

    // The record key can go once its records expired. Without the index key
    // every cookie points nowhere: the documented one-time sign-out.
    let mut env = with_root(with_legacy(vars(&[])), &root, "active");
    env.remove("SDK_AUTH_BFF_KEY_B64");
    let routes = site.routes(config(env.clone())?)?;
    assert!(signed_in(&routes, &new).await?);
    env.remove("SDK_AUTH_BFF_INDEX_KEY_B64");
    let routes = site.routes(config(env)?)?;
    assert!(!signed_in(&routes, &new).await?);
    let again = sign_in(&routes).await?;
    assert!(signed_in(&routes, &again).await?);
    Ok(())
}

/// Shared with the TypeScript host, which hashes the same addresses.
#[test]
fn the_derived_network_key_gives_the_published_fingerprints() -> TestResult {
    let keyring = RootKeyring::published_test_keyring(Generation::new(1), None)?;
    let network = NetworkFingerprint::new(
        keyring
            .active_subkey(Purpose::NetworkHash)?
            .ok_or("no key")?,
        0,
    )?;
    let v4 = "veeDZ0b95Rw3oHkwpP48eO9Cutc6O3uf9o4w17KGb4U";
    let v6 = "xRPh3cvzlUcsQ9H3XiDc3AOdjtyT2V38jKd-Mg8-8ig";
    for (address, expected) in [
        ("203.0.113.7", v4),
        ("::ffff:203.0.113.7", v4),
        ("2001:db8:1:2:3:4:5:6", v6),
        ("2001:db8:1:2:ffff::1", v6),
        (
            "2001:db8:1:3::1",
            "sBmQHUU8FliYxoI4NAd8ldaJmu60WbkGQKMDE4t8sh8",
        ),
    ] {
        assert_eq!(
            network.fingerprint(address.parse()?).as_deref(),
            Some(expected),
            "{address}"
        );
    }
    Ok(())
}

/// Every text form of `secret` a log could carry.
fn forms(secret: &[u8]) -> [String; 4] {
    let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
    [
        STANDARD_NO_PAD.encode(secret),
        URL_SAFE_NO_PAD.encode(secret),
        hex.to_uppercase(),
        hex,
    ]
}

/// Reads `env` the way the server does and returns everything it can show:
/// the error of the refusal, or the `Debug` of what was built.
async fn shown(env: &Env) -> (bool, String) {
    let outcome = async {
        let config = ServerConfig::from_env(env)?;
        let debug = format!("{config:?} {:?} {:?}", config.keyring, config.keys);
        AuthKitBuilder::from_env_source_with(env, config.keyring.clone())
            .await?
            .build()
            .await?;
        Ok::<_, AuthError>(debug)
    }
    .await;
    match outcome {
        Ok(debug) => (true, debug),
        Err(error) => (false, format!("{error} {error:?} {}", error.message())),
    }
}

#[tokio::test]
async fn no_log_error_or_debug_carries_key_material() -> TestResult {
    let _ = logs();
    let mut root = [0_u8; 32];
    OsRng.try_fill_bytes(&mut root)?;
    let encoded = STANDARD.encode(root);
    let first = Generation::new(1).ok_or("generation 1")?;
    let keyring = RootKeyring::from_root(&root, first, KeyState::Active)?;
    let mut prk = Hmac::<Sha256>::new_from_slice(b"sdk-auth/root/v1")?;
    prk.update(&root);
    let mut needles: Vec<String> = forms(&root).to_vec();
    needles.extend(forms(&prk.finalize().into_bytes()));
    for purpose in [
        Purpose::Vault,
        Purpose::BffRecordXChaCha,
        Purpose::BffRecordAesGcm,
        Purpose::BffIndex,
        Purpose::NetworkHash,
        Purpose::RedisPrivacy,
        Purpose::EmailOtp,
    ] {
        let subkey = keyring.active_subkey(purpose)?.ok_or("no subkey")?;
        needles.extend(forms(subkey.expose_secret()));
    }
    let directory = std::env::temp_dir().join(format!("sdk-auth-canary-{}", std::process::id()));
    std::fs::create_dir_all(&directory)?;
    let file = directory.join("root");
    std::fs::write(&file, "not a key")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    }
    let path = file.to_string_lossy().into_owned();
    needles.extend([
        "sdk-auth-canary".to_owned(),
        "canary-field".to_owned(),
        "not a key".to_owned(),
    ]);

    let document = |entry: &str| format!(r#"{{"format": 1, "active": 1, "keys": [{{{entry}}}]}}"#);
    let good = document(&format!(r#""generation": 1, "material": "{encoded}""#));
    let mut accepted = vec![
        with_root(vars(&[]), &encoded, "active"),
        with_root(with_legacy(vars(&[])), &encoded, "active"),
        with_root(with_legacy(vars(&[])), &encoded, "standby"),
        vars(&[("SDK_AUTH_KEYRING", &good)]),
    ];
    for env in accepted.drain(..) {
        let (ok, text) = shown(&env).await;
        assert!(ok, "{text}");
        assert_clean(&needles, &text);
    }
    let started = logs();
    assert!(started.contains("keyring source=env generations=[1:active]"));
    assert!(started.contains("keyring source=file generations=[1:active]"));
    assert_clean(&needles, &started);

    let mut refused: Vec<Env> = vec![
        vars(&[("SDK_AUTH_ROOT_KEY_B64", &encoded)]),
        vars(&[("SDK_AUTH_ROOT_KEY_GENERATION", &encoded)]),
        vars(&[
            ("SDK_AUTH_ROOT_KEY_B64", &encoded),
            ("SDK_AUTH_KEYRING", &good),
        ]),
        vars(&[
            ("SDK_AUTH_ROOT_KEY_B64", &format!("{encoded}{encoded}")),
            ("SDK_AUTH_ROOT_KEY_GENERATION", "1"),
        ]),
        with_root(vars(&[]), &encoded, &encoded),
        with_root(vars(&[]), &encoded, "standby"),
        vars(&[
            ("SDK_AUTH_ROOT_KEY_B64_FILE", &path),
            ("SDK_AUTH_ROOT_KEY_GENERATION", "1"),
        ]),
        vars(&[
            ("SDK_AUTH_ROOT_KEY_B64_FILE", &format!("{path}-missing")),
            ("SDK_AUTH_ROOT_KEY_GENERATION", "1"),
        ]),
        vars(&[("SDK_AUTH_KEYRING_FILE", &path)]),
        vars(&[("SDK_AUTH_KEYRING", &encoded)]),
    ];
    for entry in [
        format!(r#""generation": "{encoded}", "material": "{encoded}""#),
        format!(r#""generation": 1, "material": 1, "canary-field": "{encoded}""#),
        format!(r#""generation": 1, "material": "{encoded}", "{encoded}": 1"#),
        format!(r#""generation": 1, "material": "{encoded}{encoded}""#),
        format!(r#""generation": 0, "material": "{encoded}""#),
        format!(r#""generation": 1, "material": "{encoded}", "kek": "canary-field""#),
    ] {
        refused.push(vars(&[("SDK_AUTH_KEYRING", &document(&entry))]));
    }
    for name in LEGACY {
        let mut same = with_root(with_legacy(vars(&[])), &encoded, "active");
        same.insert(name.to_owned(), encoded.clone());
        refused.push(same);
    }
    for name in ["SDK_AUTH_VAULT_KEY_ID", "SDK_AUTH_BFF_KEY_ID"] {
        let mut id = with_root(with_legacy(vars(&[])), &encoded, "active");
        id.insert(name.to_owned(), encoded.clone());
        refused.push(id);
    }
    for (index, env) in refused.iter().enumerate() {
        let (ok, text) = shown(env).await;
        assert!(!ok, "case {index} was accepted");
        assert!(text.contains("SDK_AUTH_"), "case {index} names no variable");
        assert_clean(&needles, &text);
    }
    assert_clean(&needles, &logs());

    // Serving, too: a sign-in with every key derived.
    let config = ServerConfig::from_env(&with_root(vars(&[]), &encoded, "active"))?;
    let site = Site::new(config.realm_id).await?;
    let routes = site.routes(config)?;
    let cookie = sign_in(&routes).await?;
    assert!(signed_in(&routes, &cookie).await?);
    assert_clean(&needles, &logs());
    std::fs::remove_dir_all(&directory)?;
    Ok(())
}

fn assert_clean(needles: &[String], text: &str) {
    for (index, needle) in needles.iter().enumerate() {
        // The index, not the needle: a failure must not print the key.
        assert!(!text.contains(needle.as_str()), "needle {index} was shown");
    }
}
