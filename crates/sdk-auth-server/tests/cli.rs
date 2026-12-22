//! The `sdk-auth-server` binary: commands, exit codes and what it prints.
//! Every run gets a clean SDK-Auth environment, so variables of the test
//! process (service URLs) never leak into a command.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use sdk_auth::AuthError;
use sdk_auth_server::app;
use sdk_auth_server::config::ServerConfig;

const KEY_A: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const KEY_B: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
const KEY_C: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
const NETWORK_KEY: &str = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=";
const REALM: &str = "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e";

fn broken(what: &'static str) -> AuthError {
    AuthError::new(sdk_auth::ErrorCode::Internal, what, false)
}

/// Runs the binary with `args` and only the given SDK-Auth variables.
fn run(args: &[&str], vars: &[(&str, &str)]) -> Result<Output, AuthError> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sdk-auth-server"));
    command.args(args);
    for (name, _) in std::env::vars() {
        if name.starts_with("SDK_AUTH_") {
            command.env_remove(name);
        }
    }
    command.env("SDK_AUTH_LOG", "off");
    for (name, value) in vars {
        command.env(name, value);
    }
    command.output().map_err(|_| broken("spawn"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A fresh directory under the system temp dir, removed by the caller.
fn scratch(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    std::env::temp_dir().join(format!(
        "sdk-auth-server-cli-{name}-{nanos}-{}",
        std::process::id()
    ))
}

fn remove(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn version_and_help_exit_zero() -> Result<(), AuthError> {
    for flag in ["--version", "-V"] {
        let output = run(&[flag], &[])?;
        assert!(output.status.success(), "{flag}");
        assert_eq!(
            stdout(&output).trim(),
            format!("sdk-auth-server {}", env!("CARGO_PKG_VERSION"))
        );
    }
    for flag in ["--help", "-h", "help"] {
        let output = run(&[flag], &[])?;
        assert!(output.status.success(), "{flag}");
        assert!(stdout(&output).contains("keygen --out <dir>"), "{flag}");
    }
    Ok(())
}

#[test]
fn unknown_commands_are_usage_errors() -> Result<(), AuthError> {
    for args in [
        &[][..],
        &["start"][..],
        &["keygen"][..],
        &["serve", "now"][..],
    ] {
        let output = run(args, &[])?;
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            stderr(&output).contains("usage: sdk-auth-server"),
            "{args:?}"
        );
        assert!(stdout(&output).is_empty(), "{args:?}");
    }
    Ok(())
}

#[test]
fn a_bad_log_setting_stops_before_anything_runs() -> Result<(), AuthError> {
    let output = run(&["--version"], &[("SDK_AUTH_LOG", "trace")])?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    let message = stderr(&output);
    assert!(message.contains("SDK_AUTH_LOG"), "{message}");
    assert!(message.contains("(MISCONFIGURED)"), "{message}");
    // Text and JSON logs both start.
    for json in ["0", "1"] {
        let output = run(
            &["--version"],
            &[("SDK_AUTH_LOG", "debug"), ("SDK_AUTH_LOG_JSON", json)],
        )?;
        assert!(output.status.success(), "json={json}");
    }
    Ok(())
}

fn keygen_legacy_into(dir: &Path) -> Result<(), AuthError> {
    let output = run(
        &["keygen", "--out", &dir.to_string_lossy(), "--legacy"],
        &[],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("SDK_AUTH_VAULT_KEY_B64_FILE="), "{text}");
    assert!(
        text.contains("# SDK_AUTH_REDIS_PRIVACY_KEY_B64_FILE="),
        "{text}"
    );
    assert!(text.contains("SDK_AUTH_REALM_ID="), "{text}");
    let mut files = 0;
    for entry in std::fs::read_dir(dir).map_err(|_| broken("read dir"))? {
        let path = entry.map_err(|_| broken("entry"))?.path();
        let key = std::fs::read_to_string(&path).map_err(|_| broken("read key"))?;
        assert!(!key.trim().is_empty());
        assert!(
            !text.contains(key.trim()),
            "{} leaked to stdout",
            path.display()
        );
        files += 1;
    }
    assert_eq!(files, 7);
    let again = run(&["keygen", "--out", &dir.to_string_lossy()], &[])?;
    assert_eq!(again.status.code(), Some(1));
    assert!(stderr(&again).contains("never overwrites"));
    assert!(stdout(&again).lines().all(|line| line.starts_with('#')));
    Ok(())
}

#[test]
fn keygen_prints_file_lines_never_keys_and_never_overwrites() -> Result<(), AuthError> {
    let dir = scratch("keygen-legacy");
    let outcome = keygen_legacy_into(&dir);
    remove(&dir);
    outcome
}

fn keygen_into(dir: &Path) -> Result<(), AuthError> {
    let output = run(&["keygen", "--out", &dir.to_string_lossy()], &[])?;
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .map_err(|_| broken("read dir"))?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    files.sort();
    assert_eq!(
        files,
        ["SDK_AUTH_DELIVERY_WEBHOOK_SECRET", "SDK_AUTH_ROOT_KEY_B64"]
    );
    for file in files {
        let key = std::fs::read_to_string(dir.join(file)).map_err(|_| broken("read key"))?;
        assert!(!text.contains(key.trim()));
    }
    // The printed lines are the whole key configuration of a server.
    let mut env: std::collections::HashMap<String, String> = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    assert_eq!(env.len(), 3, "{text}");
    env.insert(
        "SDK_AUTH_PUBLIC_ORIGIN".to_owned(),
        "https://app.example".to_owned(),
    );
    let config = ServerConfig::from_env(&env)?;
    assert!(config.network.is_some());
    assert!(
        config
            .keyring
            .is_some_and(|keyring| keyring.active().is_some())
    );
    Ok(())
}

#[test]
fn keygen_prints_a_configuration_that_starts() -> Result<(), AuthError> {
    let dir = scratch("keygen");
    let outcome = keygen_into(&dir);
    remove(&dir);
    outcome
}

fn migrate_sqlite_into(dir: &Path) -> Result<(), AuthError> {
    std::fs::create_dir_all(dir).map_err(|_| broken("mkdir"))?;
    let database = dir.join("auth.db");
    let output = run(
        &["migrate"],
        &[("SDK_AUTH_SQLITE_PATH", &database.to_string_lossy())],
    )?;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output).trim(), "migrations applied");
    assert!(database.exists());
    Ok(())
}

#[test]
fn migrate_needs_a_store_and_applies_sqlite_migrations() -> Result<(), AuthError> {
    let missing = run(&["migrate"], &[])?;
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("(MISCONFIGURED)"));
    assert!(stdout(&missing).is_empty());

    let memory = run(&["migrate"], &[("SDK_AUTH_STORE", "memory")])?;
    assert!(memory.status.success());
    assert_eq!(stdout(&memory).trim(), "migrations applied");

    let dir = scratch("migrate");
    let outcome = migrate_sqlite_into(&dir);
    remove(&dir);
    outcome
}

#[test]
fn serve_refuses_an_incomplete_configuration() -> Result<(), AuthError> {
    let output = run(&["serve"], &[("SDK_AUTH_STORE", "memory")])?;
    assert_eq!(output.status.code(), Some(1));
    let message = stderr(&output);
    assert!(message.contains("SDK_AUTH_PUBLIC_ORIGIN"), "{message}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_fails_when_its_port_is_taken() -> Result<(), AuthError> {
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| broken("bind"))?;
    let address = taken
        .local_addr()
        .map_err(|_| broken("address"))?
        .to_string();
    let output = tokio::task::spawn_blocking(move || {
        run(
            &["serve"],
            &[
                ("SDK_AUTH_STORE", "memory"),
                ("SDK_AUTH_VAULT_KEY_B64", KEY_A),
                ("SDK_AUTH_PUBLIC_ORIGIN", "https://app.example"),
                ("SDK_AUTH_REALM_ID", REALM),
                ("SDK_AUTH_BFF_KEY_B64", KEY_B),
                ("SDK_AUTH_BFF_INDEX_KEY_B64", KEY_C),
                ("SDK_AUTH_NETWORK_HASH_KEY_B64", NETWORK_KEY),
                ("SDK_AUTH_LISTEN_ADDR", &address),
                ("SDK_AUTH_ADMIN_ADDR", "off"),
            ],
        )
    })
    .await
    .map_err(|_| broken("join"))??;
    drop(taken);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("cannot be bound"),
        "{}",
        stderr(&output)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_reports_whether_the_local_server_is_ready() -> Result<(), AuthError> {
    let env: std::collections::HashMap<String, String> = [
        ("SDK_AUTH_STORE", "memory"),
        ("SDK_AUTH_VAULT_KEY_B64", KEY_A),
        ("SDK_AUTH_PUBLIC_ORIGIN", "https://app.example"),
        ("SDK_AUTH_REALM_ID", REALM),
        ("SDK_AUTH_BFF_KEY_B64", KEY_B),
        ("SDK_AUTH_BFF_INDEX_KEY_B64", KEY_C),
        ("SDK_AUTH_NETWORK_HASH_KEY_B64", NETWORK_KEY),
        ("SDK_AUTH_LISTEN_ADDR", "127.0.0.1:0"),
        ("SDK_AUTH_ADMIN_ADDR", "off"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    let config = ServerConfig::from_env(&env)?;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = app::start(&env, config, async move {
        let _ = stopped.await;
    })
    .await?;
    let listen = server.public.to_string();
    let up =
        tokio::task::spawn_blocking(move || run(&["health"], &[("SDK_AUTH_LISTEN_ADDR", &listen)]))
            .await
            .map_err(|_| broken("join"))??;
    assert!(up.status.success(), "{}", stderr(&up));

    let _ = stop.send(());
    tokio::time::timeout(Duration::from_secs(10), server.wait())
        .await
        .map_err(|_| broken("shutdown"))??;

    let listen = server_address_after_stop()?;
    let down =
        tokio::task::spawn_blocking(move || run(&["health"], &[("SDK_AUTH_LISTEN_ADDR", &listen)]))
            .await
            .map_err(|_| broken("join"))??;
    assert_eq!(down.status.code(), Some(1));
    assert!(stderr(&down).contains("(DEPENDENCY_UNAVAILABLE)"));

    let invalid = run(&["health"], &[("SDK_AUTH_LISTEN_ADDR", "8080")])?;
    assert_eq!(invalid.status.code(), Some(1));
    assert!(stderr(&invalid).contains("SDK_AUTH_LISTEN_ADDR"));
    Ok(())
}

/// A loopback address nothing listens on: bound once, then released.
fn server_address_after_stop() -> Result<String, AuthError> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|_| broken("bind"))?;
    let address = listener.local_addr().map_err(|_| broken("address"))?;
    drop(listener);
    Ok(address.to_string())
}

/// Waits until `serve` answers `/readyz`, sends it SIGTERM (what container
/// runtimes send) and waits for a clean exit.
#[cfg_attr(not(unix), allow(dead_code))]
fn stop_on_sigterm(child: &mut std::process::Child, address: &str) -> Result<(), AuthError> {
    let mut ready = false;
    for _ in 0..100 {
        if run(&["health"], &[("SDK_AUTH_LISTEN_ADDR", address)])?
            .status
            .success()
        {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !ready {
        return Err(broken("the server never became ready"));
    }
    let signalled = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .map_err(|_| broken("kill"))?;
    if !signalled.success() {
        return Err(broken("SIGTERM was not delivered"));
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().map_err(|_| broken("wait"))? {
            return if status.success() {
                Ok(())
            } else {
                Err(broken("serve failed after SIGTERM"))
            };
        }
        if std::time::Instant::now() > deadline {
            return Err(broken("serve ignored SIGTERM"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Runs `serve` in the foreground until SIGTERM and returns its log.
#[cfg_attr(not(unix), allow(dead_code))]
fn serve_until_sigterm() -> Result<String, AuthError> {
    use std::io::Read as _;
    use std::process::Stdio;

    let address = server_address_after_stop()?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_sdk-auth-server"));
    command
        .arg("serve")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (name, _) in std::env::vars() {
        if name.starts_with("SDK_AUTH_") {
            command.env_remove(name);
        }
    }
    for (name, value) in [
        ("SDK_AUTH_STORE", "memory"),
        ("SDK_AUTH_VAULT_KEY_B64", KEY_A),
        ("SDK_AUTH_PUBLIC_ORIGIN", "https://app.example"),
        ("SDK_AUTH_REALM_ID", REALM),
        ("SDK_AUTH_BFF_KEY_B64", KEY_B),
        ("SDK_AUTH_BFF_INDEX_KEY_B64", KEY_C),
        ("SDK_AUTH_NETWORK_HASH_KEY_B64", NETWORK_KEY),
        ("SDK_AUTH_LISTEN_ADDR", address.as_str()),
        ("SDK_AUTH_ADMIN_ADDR", "off"),
        ("SDK_AUTH_LOG", "info"),
    ] {
        command.env(name, value);
    }
    let mut child = command.spawn().map_err(|_| broken("spawn"))?;
    let stopped = stop_on_sigterm(&mut child, &address);
    if stopped.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    stopped?;
    let mut log = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        stderr
            .read_to_string(&mut log)
            .map_err(|_| broken("read log"))?;
    }
    Ok(log)
}

#[cfg(unix)]
#[test]
fn serve_stops_cleanly_on_sigterm() -> Result<(), AuthError> {
    let log = serve_until_sigterm()?;
    assert!(log.contains("sdk-auth-server ready"), "{log}");
    assert!(log.contains("sdk-auth-server stopped"), "{log}");
    for key in [KEY_A, KEY_B, KEY_C] {
        assert!(!log.contains(key), "a key reached the log");
    }
    Ok(())
}
