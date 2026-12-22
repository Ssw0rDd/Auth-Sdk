//! The breach check after a sign-in as the kit builder wires it: a policy
//! that was named must be able to run, the default says why it does not, and
//! a lookup that panics ends one run, not the background tasks.
#![cfg(all(feature = "memory", any(feature = "tokio", feature = "breach-check")))]

use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use sdk_auth::prelude::*;
use sdk_auth::{
    BreachCheckMode, BreachUnavailable, CompromisedPasswordPolicy, PasswordBreachChecker,
};
use tracing_subscriber::util::SubscriberInitExt as _;
use zeroize::Zeroizing;

const EMAIL: &str = "pat.reis@example.com";
const PASSWORD: &str = "a long and unique passphrase 42";

fn harness_failure() -> AuthError {
    AuthError::new(ErrorCode::Internal, "kit login stage harness failed", false)
}

/// Finds every password clean, and can be told to hold a lookup, then panic.
#[derive(Default)]
struct Source {
    panics: AtomicBool,
    /// Holds every lookup until it is cleared.
    hold: AtomicBool,
    calls: AtomicUsize,
    /// Lookups that have begun and not been dropped.
    alive: AtomicUsize,
}

/// Counts a lookup out when its future is dropped, finished or not.
struct Alive<'a>(&'a AtomicUsize);

impl Drop for Alive<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl PasswordBreachChecker for Source {
    #[allow(clippy::panic)]
    async fn check(&self, _sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.alive.fetch_add(1, Ordering::SeqCst);
        let _alive = Alive(&self.alive);
        while self.hold.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if self.panics.load(Ordering::SeqCst) {
            panic!("a host's breach source that panics");
        }
        Ok(false)
    }
}

fn builder() -> AuthKitBuilder {
    AuthKit::builder()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
}

fn source() -> Arc<Source> {
    Arc::new(Source::default())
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
    fn count(&self, text: &str) -> usize {
        self.0.lock().map_or(0, |logged| {
            String::from_utf8_lossy(&logged).matches(text).count()
        })
    }
}

/// Builds the kit on the calling thread, with no Tokio runtime to run in.
fn build_outside_a_runtime(builder: AuthKitBuilder) -> Result<AuthKit, AuthError> {
    let mut building = std::pin::pin!(builder.build());
    match building
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(built) => built,
        Poll::Pending => Err(harness_failure()),
    }
}

fn refusal(built: Result<AuthKit, AuthError>) -> Option<(ErrorCode, String)> {
    built
        .err()
        .map(|error| (error.code(), error.message().to_owned()))
}

#[tokio::test]
async fn a_named_policy_needs_a_breach_source() -> Result<(), AuthError> {
    for policy in [
        CompromisedPasswordPolicy::RequireChange,
        CompromisedPasswordPolicy::Flag,
    ] {
        let refused = refusal(
            builder()
                .breach_check_off()
                .compromised_password(policy)
                .build()
                .await,
        );
        let (code, message) = refused.ok_or_else(harness_failure)?;
        assert_eq!(code, ErrorCode::Misconfigured, "{policy:?}");
        assert!(
            message.contains("SDK_AUTH_COMPROMISED_PASSWORD"),
            "{message}"
        );
        assert!(message.contains("breach source"), "{message}");
    }
    // `off` asks for nothing, and the default is no promise.
    for named in [Some(CompromisedPasswordPolicy::Off), None] {
        let mut builder = builder().breach_check_off();
        if let Some(policy) = named {
            builder = builder.compromised_password(policy);
        }
        let kit = builder.build().await?;
        assert_eq!(
            kit.authentication().compromised_password(),
            CompromisedPasswordPolicy::Off
        );
        assert!(kit.authentication().login_breach_worker().is_none());
    }
    // With a source the default is `require_change`.
    let kit = builder()
        .breach_check(source(), BreachCheckMode::Api)
        .build()
        .await?;
    assert_eq!(
        kit.authentication().compromised_password(),
        CompromisedPasswordPolicy::RequireChange
    );
    assert!(kit.authentication().login_breach_worker().is_some());
    Ok(())
}

#[test]
fn outside_a_runtime_a_named_policy_stops_the_kit_and_the_default_says_why() -> Result<(), AuthError>
{
    let logged = Sink::default();
    let writer = logged.clone();
    let _logging = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    const WARNING: &str = "outside a Tokio runtime";
    let with_source = || builder().breach_check(source(), BreachCheckMode::Api);

    for policy in [
        CompromisedPasswordPolicy::RequireChange,
        CompromisedPasswordPolicy::Flag,
    ] {
        let refused = refusal(build_outside_a_runtime(
            with_source().compromised_password(policy),
        ));
        let (code, message) = refused.ok_or_else(harness_failure)?;
        assert_eq!(code, ErrorCode::Misconfigured, "{policy:?}");
        assert!(
            message.contains("SDK_AUTH_COMPROMISED_PASSWORD"),
            "{message}"
        );
        assert!(message.contains("Tokio runtime"), "{message}");
    }
    assert_eq!(logged.count(WARNING), 0);

    // Not named, the stage is off and the log says why, once per kit.
    let kit = build_outside_a_runtime(with_source())?;
    assert_eq!(
        kit.authentication().compromised_password(),
        CompromisedPasswordPolicy::Off
    );
    #[cfg(feature = "breach-check")]
    assert_eq!(logged.count(WARNING), 1);

    // Named `off`, and with no source at all, there is nothing to say.
    build_outside_a_runtime(with_source().compromised_password(CompromisedPasswordPolicy::Off))?;
    build_outside_a_runtime(builder().breach_check_off())?;
    #[cfg(feature = "breach-check")]
    assert_eq!(logged.count(WARNING), 1);
    Ok(())
}

async fn sign_in(kit: &AuthKit, realm: RealmId) -> Result<(), AuthError> {
    sign_in_as(kit, realm, EMAIL).await
}

async fn register_as(kit: &AuthKit, realm: RealmId, email: &str) -> Result<(), AuthError> {
    let registration = kit
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    kit.identity()
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await
}

async fn sign_in_as(kit: &AuthKit, realm: RealmId, email: &str) -> Result<(), AuthError> {
    let outcome = kit
        .authentication()
        .login(LoginRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?;
    matches!(outcome, LoginOutcome::Authenticated(_))
        .then_some(())
        .ok_or_else(harness_failure)
}

/// Waits up to five seconds for `done`.
async fn within_five_seconds(mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// A breach source that panics takes down the run that asked it, never the
/// kit's four background tasks, and the password it was asked about is
/// queued again by the next sign-in rather than left marked as in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_that_panics_does_not_stop_the_background_tasks() -> Result<(), AuthError> {
    let source = source();
    let kit = builder()
        .breach_check(Arc::clone(&source) as _, BreachCheckMode::Api)
        .compromised_password(CompromisedPasswordPolicy::Flag)
        .build()
        .await?;
    let realm = RealmId::new();
    let registration = kit
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    kit.identity()
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;

    // More panics than tasks: without the guard and the fresh run, none is
    // left to look the password up.
    source.panics.store(true, Ordering::SeqCst);
    let before = source.calls.load(Ordering::SeqCst);
    for taken in 1..=6 {
        sign_in(&kit, realm).await?;
        let asked = within_five_seconds(|| source.calls.load(Ordering::SeqCst) == before + taken);
        assert!(asked.await, "lookup {taken} never ran");
    }
    source.panics.store(false, Ordering::SeqCst);
    sign_in(&kit, realm).await?;
    let looked_up = within_five_seconds(|| {
        kit.recovery()
            .breach_metrics()
            .is_some_and(|metrics| metrics.login.clean == 1)
    });
    assert!(looked_up.await, "the password was never looked up again");
    Ok(())
}

/// A panicked lookup is logged, without the panic's message, and the lookups
/// queued behind it run without waiting for another sign-in: four tasks
/// busy with a held lookup each, two more queued, all four panic, and the
/// two are taken by the one wake that was kept.
#[tokio::test(flavor = "current_thread")]
async fn a_panicked_lookup_is_logged_and_the_queue_behind_it_still_runs() -> Result<(), AuthError> {
    let logged = Sink::default();
    let writer = logged.clone();
    let _logging = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    let source = source();
    let kit = builder()
        .breach_check(Arc::clone(&source) as _, BreachCheckMode::Api)
        .compromised_password(CompromisedPasswordPolicy::Flag)
        .build()
        .await?;
    let realm = RealmId::new();
    let emails: Vec<String> = (0..6)
        .map(|n| format!("pat.reis.{n}@example.com"))
        .collect();
    for email in &emails {
        register_as(&kit, realm, email).await?;
    }

    source.hold.store(true, Ordering::SeqCst);
    source.panics.store(true, Ordering::SeqCst);
    let before = source.calls.load(Ordering::SeqCst);
    for (index, email) in emails.iter().take(4).enumerate() {
        sign_in_as(&kit, realm, email).await?;
        let begun =
            within_five_seconds(|| source.calls.load(Ordering::SeqCst) == before + index + 1);
        assert!(begun.await, "lookup {index} never began");
    }
    for email in emails.iter().skip(4) {
        sign_in_as(&kit, realm, email).await?;
    }
    source.hold.store(false, Ordering::SeqCst);
    let all_asked = within_five_seconds(|| source.calls.load(Ordering::SeqCst) == before + 6);
    assert!(all_asked.await, "the lookups behind the panics never ran");
    let all_logged = within_five_seconds(|| logged.count("a breach lookup panicked") == 6);
    assert!(all_logged.await, "{} warnings", logged.count("panicked"));
    assert_eq!(logged.count("breach source that panics"), 0);
    Ok(())
}

/// A kit that is dropped leaves no lookup running behind it: the one in
/// flight is dropped with the task that waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_kit_stops_the_lookup_in_flight() -> Result<(), AuthError> {
    let source = source();
    let kit = builder()
        .breach_check(Arc::clone(&source) as _, BreachCheckMode::Api)
        .compromised_password(CompromisedPasswordPolicy::Flag)
        .build()
        .await?;
    let realm = RealmId::new();
    register_as(&kit, realm, EMAIL).await?;

    source.hold.store(true, Ordering::SeqCst);
    sign_in(&kit, realm).await?;
    let begun = within_five_seconds(|| source.alive.load(Ordering::SeqCst) == 1);
    assert!(begun.await, "the lookup never began");
    drop(kit);
    let stopped = within_five_seconds(|| source.alive.load(Ordering::SeqCst) == 0);
    assert!(stopped.await, "the lookup outlived the kit");
    Ok(())
}
