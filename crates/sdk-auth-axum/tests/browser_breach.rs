//! The breach check after a sign-in, behind the browser routes: a password
//! found breached gets `403 password_change_required` and a reset link on
//! the next correct sign-in, or, under `flag`, a session that says the
//! password must change. Under `require_change` the finding also ends the
//! sessions the account has open.

mod support;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use sdk_auth::crypto::VaultKey;
use sdk_auth::types::{RealmId, SecretBytes};
use sdk_auth::{
    AuthKit, BreachCheckMode, BreachUnavailable, CompromisedPasswordPolicy, PasswordBreachChecker,
};
use sdk_auth_axum::{
    AtomicBlobStore, BffKeys, BrowserConfig, DeliveryKind, MemoryBlobStore, browser,
};
use serde_json::{Value, json};
use support::{Browser, NEW_PASSWORD, ORIGIN, PASSWORD, Setup, TestResult, harness_with};
use tokio::sync::Notify;
use tracing_subscriber::util::SubscriberInitExt as _;
use zeroize::Zeroizing;

const EMAIL: &str = "pat.reis@example.com";

/// Reports every password while `listed`. While `held`, it answers only
/// after [`Self::release`], so a test can open a session before the lookup
/// finds the password.
#[derive(Default)]
struct Switch {
    listed: AtomicBool,
    held: AtomicBool,
    gate: Notify,
}

impl Switch {
    fn set(&self, on: bool) {
        self.listed.store(on, Ordering::SeqCst);
    }

    fn hold(&self) {
        self.held.store(true, Ordering::SeqCst);
    }

    fn release(&self) {
        self.held.store(false, Ordering::SeqCst);
        // Kept as a permit when the lookup has not started waiting yet.
        self.gate.notify_one();
    }
}

#[async_trait]
impl PasswordBreachChecker for Switch {
    async fn check(&self, _sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        if self.held.load(Ordering::SeqCst) {
            self.gate.notified().await;
        }
        Ok(self.listed.load(Ordering::SeqCst))
    }
}

/// Whether the session says the password must change, within 2 s: the
/// lookup runs in the kit's background tasks.
async fn flagged_within_two_seconds(app: &Router, browser: &mut Browser) -> TestResult<bool> {
    for _ in 0..40 {
        let body = browser.get(app, "/session").await?.body;
        if body["user"]["passwordChangeRequired"] == json!(true) {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(false)
}

/// Whether the browser's session ends within 2 s: the lookup finds the
/// password in the kit's background tasks, and the finding revokes the
/// account's sessions.
async fn revoked_within_two_seconds(app: &Router, browser: &mut Browser) -> TestResult<bool> {
    for _ in 0..40 {
        if !browser.authenticated(app).await? {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(false)
}

/// What is logged.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("log sink poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink {
    /// The logged lines that contain `text`.
    fn lines(&self, text: &str) -> Vec<String> {
        self.0.lock().map_or_else(
            |_| Vec::new(),
            |logged| {
                String::from_utf8_lossy(&logged)
                    .lines()
                    .filter(|line| line.contains(text))
                    .map(str::to_owned)
                    .collect()
            },
        )
    }
}

/// Logs at `level` into the returned sink, for the rest of the test.
fn capture(level: tracing::Level) -> (Sink, tracing::subscriber::DefaultGuard) {
    let sink = Sink::default();
    let writer = sink.clone();
    let guard = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(level)
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    (sink, guard)
}

fn sign_in(password: &str) -> Value {
    json!({ "email": EMAIL, "password": password })
}

#[tokio::test]
async fn a_breached_password_gets_a_reset_link_instead_of_a_session() -> TestResult {
    let source = Arc::new(Switch::default());
    let harness = harness_with(Setup {
        breach: Some((
            Arc::clone(&source) as _,
            CompromisedPasswordPolicy::RequireChange,
        )),
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    source.set(true);
    // The first sign-in opens a session, with the lookup held back until it
    // is open; the finding then ends it.
    source.hold();
    let mut first = harness.signed_in(EMAIL).await?;
    assert!(first.authenticated(&harness.app).await?);
    source.release();
    assert!(revoked_within_two_seconds(&harness.app, &mut first).await?);

    let mut second = Browser::ready(&harness).await?;
    let refused = second
        .post(&harness.app, "/password", &sign_in(PASSWORD))
        .await?;
    assert!(refused.set_cookie(&second.name("session")).is_none());
    assert_eq!(
        (refused.status, refused.body),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": "password_change_required" })
        )
    );
    assert!(!second.authenticated(&harness.app).await?);
    let (kind, recipient, token) = harness.next_message().await?;
    assert_eq!(
        (kind, recipient.as_str()),
        (DeliveryKind::PasswordReset, EMAIL)
    );
    let wrong = second
        .post(
            &harness.app,
            "/password",
            &sign_in("not the password at all 9"),
        )
        .await?;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);

    // The reset link replaces the password; the new one signs in.
    source.set(false);
    let reset = second
        .post(
            &harness.app,
            "/password/reset/complete",
            &json!({ "token": token, "newPassword": NEW_PASSWORD }),
        )
        .await?;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);
    let signed_in = second
        .post(&harness.app, "/password", &sign_in(NEW_PASSWORD))
        .await?;
    assert_eq!(signed_in.status, StatusCode::NO_CONTENT);
    let session = second.get(&harness.app, "/session").await?.body;
    assert_eq!(session["authenticated"], json!(true));
    assert_eq!(session["user"].get("passwordChangeRequired"), None);
    Ok(())
}

#[tokio::test]
async fn under_flag_the_sign_in_goes_on_and_the_session_says_so() -> TestResult {
    let source = Arc::new(Switch::default());
    let harness = harness_with(Setup {
        breach: Some((Arc::clone(&source) as _, CompromisedPasswordPolicy::Flag)),
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    source.set(true);
    let mut first = harness.signed_in(EMAIL).await?;
    assert!(flagged_within_two_seconds(&harness.app, &mut first).await?);
    let mut second = harness.signed_in(EMAIL).await?;
    let session = second.get(&harness.app, "/session").await?.body;
    assert_eq!(session["user"]["passwordChangeRequired"], json!(true));
    assert!(harness.no_message().await?);
    Ok(())
}

/// Once the reset path throttles the links, a correct sign-in still gets the
/// same `403`; only the link stops going out, and that is logged at debug:
/// whoever knows the password makes one line per attempt, so it must not
/// reach the default log level.
#[tokio::test]
async fn a_throttled_reset_link_keeps_the_same_answer() -> TestResult {
    let (logged, _logging) = capture(tracing::Level::DEBUG);
    let source = Arc::new(Switch::default());
    let harness = harness_with(Setup {
        breach: Some((
            Arc::clone(&source) as _,
            CompromisedPasswordPolicy::RequireChange,
        )),
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    source.set(true);
    source.hold();
    let mut first = harness.signed_in(EMAIL).await?;
    source.release();
    assert!(revoked_within_two_seconds(&harness.app, &mut first).await?);

    let mut browser = Browser::ready(&harness).await?;
    // Five reset links an hour per address, then none.
    for attempt in 1..=6 {
        let refused = browser
            .post(&harness.app, "/password", &sign_in(PASSWORD))
            .await?;
        assert_eq!(
            (refused.status, refused.body),
            (
                StatusCode::FORBIDDEN,
                json!({ "error": "password_change_required" })
            ),
            "sign-in {attempt}"
        );
        if attempt <= 5 {
            assert_eq!(harness.next_message().await?.0, DeliveryKind::PasswordReset);
        } else {
            assert!(harness.no_message().await?, "sign-in {attempt}");
        }
    }
    assert!(!browser.authenticated(&harness.app).await?);
    let throttled = logged.lines("the reset path is throttled");
    assert_eq!(throttled.len(), 1, "{throttled:?}");
    assert!(throttled[0].contains("DEBUG"), "{}", throttled[0]);
    assert!(logged.lines("the reset path refused").is_empty());
    Ok(())
}

/// Under `require_change` the finding ends the sessions the account has
/// open, so one opened by the sign-in that queued the lookup does not outlive
/// it; under `flag` the sessions stay and only say the password must change.
#[tokio::test]
async fn the_finding_ends_the_open_sessions_under_require_change_only() -> TestResult {
    for (policy, revoked) in [
        (CompromisedPasswordPolicy::RequireChange, true),
        (CompromisedPasswordPolicy::Flag, false),
    ] {
        let source = Arc::new(Switch::default());
        let harness = harness_with(Setup {
            breach: Some((Arc::clone(&source) as _, policy)),
            ..Setup::default()
        })
        .await?;
        harness.account(EMAIL).await?;
        source.set(true);
        source.hold();
        let mut first = harness.signed_in(EMAIL).await?;
        let mut other = harness.signed_in(EMAIL).await?;
        source.release();
        if revoked {
            assert!(revoked_within_two_seconds(&harness.app, &mut first).await?);
            assert!(revoked_within_two_seconds(&harness.app, &mut other).await?);
        } else {
            assert!(flagged_within_two_seconds(&harness.app, &mut first).await?);
            assert!(first.authenticated(&harness.app).await?);
            assert!(other.authenticated(&harness.app).await?);
        }
    }
    Ok(())
}

/// A marked account answers a wrong password, and an address that has no
/// account, with the same `401`: the `403` is for whoever knows the password.
#[tokio::test]
async fn a_marked_account_looks_like_any_other_until_the_password_is_right() -> TestResult {
    let source = Arc::new(Switch::default());
    let harness = harness_with(Setup {
        breach: Some((
            Arc::clone(&source) as _,
            CompromisedPasswordPolicy::RequireChange,
        )),
        ..Setup::default()
    })
    .await?;
    harness.account(EMAIL).await?;
    source.set(true);
    source.hold();
    let mut first = harness.signed_in(EMAIL).await?;
    source.release();
    assert!(revoked_within_two_seconds(&harness.app, &mut first).await?);

    let mut browser = Browser::ready(&harness).await?;
    let wrong = browser
        .post(
            &harness.app,
            "/password",
            &sign_in("not the password at all 9"),
        )
        .await?;
    let unknown = browser
        .post(
            &harness.app,
            "/password",
            &json!({ "email": "nobody.here@example.com", "password": PASSWORD }),
        )
        .await?;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        (wrong.status, &wrong.body, &wrong.headers),
        (unknown.status, &unknown.body, &unknown.headers)
    );
    assert!(wrong.headers.get(axum::http::header::SET_COOKIE).is_none());
    // Neither sent a reset link; the right password is what does.
    assert!(harness.no_message().await?);
    let right = browser
        .post(&harness.app, "/password", &sign_in(PASSWORD))
        .await?;
    assert_eq!(right.status, StatusCode::FORBIDDEN);
    assert!(right.headers.get(axum::http::header::SET_COOKIE).is_none());
    Ok(())
}

/// A host that sends no mail gets a warning when the router is built under
/// `require_change`, once per router, and none under `flag` or with a
/// delivery: the `403` it answers has no link.
#[tokio::test]
async fn a_router_without_a_delivery_warns_under_require_change() -> TestResult {
    const WARNING: &str = "without a delivery no reset link is sent";
    let (logged, _logging) = capture(tracing::Level::INFO);
    let mut warnings = Vec::new();
    for policy in [
        CompromisedPasswordPolicy::RequireChange,
        CompromisedPasswordPolicy::Flag,
        CompromisedPasswordPolicy::Off,
    ] {
        let kit = Arc::new(
            AuthKit::builder()
                .ephemeral_dev_keys()
                .store(sdk_auth::storage::memory())
                .breach_check(Arc::new(Switch::default()), BreachCheckMode::Api)
                .compromised_password(policy)
                .build()
                .await?,
        );
        let keys = BffKeys::new(
            VaultKey::new("bff-1", SecretBytes::new(vec![7; 32]))?,
            vec![],
            SecretBytes::new(vec![8; 32]),
        )?;
        let store = Arc::new(MemoryBlobStore::new(1_024)) as Arc<dyn AtomicBlobStore>;
        let _router = browser::router(
            kit,
            BrowserConfig::new(ORIGIN, RealmId::new())?,
            store,
            keys,
        );
        warnings.push(logged.lines(WARNING).len());
    }
    // One for `require_change`; the other policies add none.
    assert_eq!(warnings, [1, 1, 1]);
    let warned = logged.lines(WARNING);
    assert!(warned[0].contains("WARN"), "{}", warned[0]);

    // With a delivery, `require_change` is quiet too.
    let source = Arc::new(Switch::default());
    let _harness = harness_with(Setup {
        breach: Some((source, CompromisedPasswordPolicy::RequireChange)),
        ..Setup::default()
    })
    .await?;
    assert_eq!(logged.lines(WARNING).len(), 1);
    Ok(())
}
