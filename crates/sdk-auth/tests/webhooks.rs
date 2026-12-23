//! Webhook delivery end to end: a local receiver, signatures, retries,
//! dead letters, redirects and the SSRF guard.
#![cfg(all(feature = "webhooks", feature = "memory"))]

use std::sync::{Arc, Mutex};

use sdk_auth::prelude::*;
use sdk_auth::webhook::{
    DEFAULT_TOLERANCE, DeliveryFailure, DispatchReport, WebhookConfig, WebhookDispatcher,
    WebhookEndpoint, WebhookSecret, WebhookSender, is_public, sign_webhook, verify_webhook,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

const PASSWORD: &str = "a long and unique passphrase 42";

#[derive(Debug, Clone)]
struct Received {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Received {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

type Inbox = Arc<Mutex<Vec<Received>>>;

fn failure() -> AuthError {
    AuthError::new(ErrorCode::Internal, "webhook test harness failed", false)
}

/// A one-request-per-connection HTTP receiver answering `status_line`.
async fn receiver(status_line: impl Into<Arc<str>>) -> Result<(u16, Inbox), AuthError> {
    let status_line: Arc<str> = status_line.into();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| failure())?;
    let port = listener.local_addr().map_err(|_| failure())?.port();
    let inbox: Inbox = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&inbox);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let sink = Arc::clone(&sink);
            let status_line = Arc::clone(&status_line);
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    buffer.extend_from_slice(chunk.get(..read).unwrap_or_default());
                    let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let head =
                        String::from_utf8_lossy(buffer.get(..end).unwrap_or_default()).into_owned();
                    let headers: Vec<(String, String)> = head
                        .lines()
                        .skip(1)
                        .filter_map(|line| line.split_once(':'))
                        .map(|(key, value)| {
                            (key.trim().to_ascii_lowercase(), value.trim().to_owned())
                        })
                        .collect();
                    let length = headers
                        .iter()
                        .find(|(key, _)| key == "content-length")
                        .and_then(|(_, value)| value.parse::<usize>().ok())
                        .unwrap_or(0);
                    let Some(body) = buffer.get(end + 4..end + 4 + length) else {
                        continue;
                    };
                    let received = Received {
                        headers,
                        body: body.to_vec(),
                    };
                    if let Ok(mut inbox) = sink.lock() {
                        inbox.push(received);
                    }
                    let response =
                        format!("{status_line}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                    if socket.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                    return;
                }
            });
        }
    });
    Ok((port, inbox))
}

fn received(inbox: &Inbox) -> Vec<Received> {
    inbox.lock().map(|inbox| inbox.clone()).unwrap_or_default()
}

/// A kit whose outbox holds the events of one sign-up and one sign-in.
async fn kit_with_events() -> Result<AuthKit, AuthError> {
    kit_with_events_from(AuthKit::builder().breach_check_off()).await
}

async fn kit_with_events_from(builder: AuthKitBuilder) -> Result<AuthKit, AuthError> {
    let auth = builder
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
        .build()
        .await?;
    let realm = RealmId::new();
    let registration = auth
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: "hooks@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    auth.identity()
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    auth.authentication()
        .login(LoginRequest {
            realm_id: realm,
            email: "hooks@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?;
    Ok(auth)
}

fn secret() -> Result<WebhookSecret, AuthError> {
    WebhookSecret::from_bytes(&[9_u8; 32])
}

#[tokio::test]
async fn delivers_signed_events_once() -> Result<(), AuthError> {
    let auth = kit_with_events().await?;
    let (port, inbox) = receiver("HTTP/1.1 204 No Content").await?;
    let endpoint = WebhookEndpoint::danger_http_for_tests(
        &format!("http://127.0.0.1:{port}/hook"),
        secret()?,
    )?;
    let config = WebhookConfig::new(vec![endpoint])?.danger_allow_loopback_for_tests();
    let dispatcher = WebhookDispatcher::new(auth.outbox().clone(), config);

    let report = dispatcher.dispatch_once().await?;
    assert!(report.delivered >= 2, "{report:?}");
    assert_eq!(report.retrying + report.dead_lettered, 0);
    assert_eq!(dispatcher.dispatch_once().await?.total(), 0);

    let deliveries = received(&inbox);
    assert_eq!(deliveries.len(), report.delivered as usize);
    let mut kinds = Vec::new();
    for delivery in &deliveries {
        let id = delivery.header("webhook-id").ok_or_else(failure)?;
        let timestamp = delivery.header("webhook-timestamp").ok_or_else(failure)?;
        let signature = delivery.header("webhook-signature").ok_or_else(failure)?;
        verify_webhook(
            &[secret()?],
            id,
            timestamp,
            signature,
            &delivery.body,
            sdk_auth::chrono::Utc::now(),
            DEFAULT_TOLERANCE,
        )?;
        let body = String::from_utf8_lossy(&delivery.body).into_owned();
        assert!(body.contains(&format!("\"id\":\"{id}\"")));
        assert!(!body.contains(PASSWORD));
        kinds.push(body);
    }
    assert!(
        kinds
            .iter()
            .any(|body| body.contains("\"type\":\"login_succeeded\""))
    );
    assert!(
        kinds
            .iter()
            .any(|body| body.contains("\"type\":\"email_verification_requested\""))
    );
    Ok(())
}

#[tokio::test]
async fn failures_stay_leased_and_end_in_the_dead_letter_hook() -> Result<(), AuthError> {
    let auth = kit_with_events().await?;
    let (port, inbox) = receiver("HTTP/1.1 500 Internal Server Error").await?;
    let url = format!("http://127.0.0.1:{port}/hook");

    let retrying = WebhookDispatcher::new(
        auth.outbox().clone(),
        WebhookConfig::new(vec![WebhookEndpoint::danger_http_for_tests(
            &url,
            secret()?,
        )?])?
        .danger_allow_loopback_for_tests(),
    );
    let first = retrying.dispatch_once().await?;
    assert!(first.retrying >= 2 && first.delivered == 0, "{first:?}");
    // Still leased: nothing to claim until the retry interval passes.
    assert_eq!(retrying.dispatch_once().await?.total(), 0);
    assert!(!received(&inbox).is_empty());

    let auth = kit_with_events().await?;
    let dead = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&dead);
    let giving_up = WebhookDispatcher::new(
        auth.outbox().clone(),
        WebhookConfig::new(vec![WebhookEndpoint::danger_http_for_tests(
            &url,
            secret()?,
        )?])?
        .danger_allow_loopback_for_tests()
        .max_attempts(1)?
        .dead_letter(Arc::new(move |event: &sdk_auth::types::AuthEvent| {
            if let Ok(mut dead) = sink.lock() {
                dead.push(event.id);
            }
        })),
    );
    let report = giving_up.dispatch_once().await?;
    assert!(report.dead_lettered >= 2, "{report:?}");
    assert_eq!(
        dead.lock().map(|dead| dead.len()).unwrap_or_default(),
        report.dead_lettered as usize
    );
    assert_eq!(giving_up.dispatch_once().await?.total(), 0);
    Ok(())
}

#[tokio::test]
async fn redirects_are_not_followed() -> Result<(), AuthError> {
    let auth = kit_with_events().await?;
    let (target, target_inbox) = receiver("HTTP/1.1 204 No Content").await?;
    let (port, inbox) = receiver(format!(
        "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{target}/stolen"
    ))
    .await?;
    let dispatcher = WebhookDispatcher::new(
        auth.outbox().clone(),
        WebhookConfig::new(vec![WebhookEndpoint::danger_http_for_tests(
            &format!("http://127.0.0.1:{port}/hook"),
            secret()?,
        )?])?
        .danger_allow_loopback_for_tests(),
    );
    let report = dispatcher.dispatch_once().await?;
    assert_eq!(report.delivered, 0, "{report:?}");
    assert!(!received(&inbox).is_empty());
    assert!(received(&target_inbox).is_empty());
    Ok(())
}

#[tokio::test]
async fn internal_addresses_are_refused_without_a_request() -> Result<(), AuthError> {
    let auth = kit_with_events().await?;
    let (port, inbox) = receiver("HTTP/1.1 204 No Content").await?;
    // A real https endpoint on loopback, with the production guard on.
    let dispatcher = WebhookDispatcher::new(
        auth.outbox().clone(),
        WebhookConfig::new(vec![WebhookEndpoint::new(
            &format!("https://127.0.0.1:{port}/hook"),
            secret()?,
        )?])?,
    );
    let report = dispatcher.dispatch_once().await?;
    assert_eq!(report.delivered, 0, "{report:?}");
    assert!(report.retrying >= 2);
    assert!(received(&inbox).is_empty());
    Ok(())
}

#[tokio::test]
async fn endpoints_filter_event_kinds() -> Result<(), AuthError> {
    let auth = kit_with_events().await?;
    let (port, inbox) = receiver("HTTP/1.1 200 OK").await?;
    let endpoint = WebhookEndpoint::danger_http_for_tests(
        &format!("http://127.0.0.1:{port}/hook"),
        secret()?,
    )?
    .only([sdk_auth::types::AuthEventKind::LoginSucceeded]);
    let dispatcher = WebhookDispatcher::new(
        auth.outbox().clone(),
        WebhookConfig::new(vec![endpoint])?.danger_allow_loopback_for_tests(),
    );
    let report = dispatcher.dispatch_once().await?;
    // Every claimed event is acknowledged; only the wanted kind is sent.
    assert!(report.delivered >= 2);
    let deliveries = received(&inbox);
    assert_eq!(deliveries.len(), 1);
    let body = String::from_utf8_lossy(&deliveries[0].body).into_owned();
    assert!(body.contains("\"type\":\"login_succeeded\""));
    Ok(())
}

fn loopback_endpoint(port: u16) -> Result<WebhookEndpoint, AuthError> {
    WebhookEndpoint::danger_http_for_tests(&format!("http://127.0.0.1:{port}/hook"), secret()?)
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[test]
fn delivery_settings_are_bounded() -> Result<(), AuthError> {
    let endpoint = WebhookEndpoint::new("https://hooks.example.com/auth", secret()?)?;
    let config = || WebhookConfig::new(vec![endpoint.clone()]);

    assert_eq!(
        code(WebhookConfig::new(Vec::new())),
        Some(ErrorCode::InvalidInput)
    );
    assert_eq!(
        code(WebhookConfig::new(vec![endpoint.clone(); 17])),
        Some(ErrorCode::InvalidInput)
    );
    WebhookConfig::new(vec![endpoint.clone(); 16])?;

    for wait in [
        sdk_auth::chrono::Duration::seconds(4),
        sdk_auth::chrono::Duration::minutes(16),
    ] {
        assert_eq!(
            code(config()?.retry_after(wait)),
            Some(ErrorCode::InvalidInput)
        );
    }
    for attempts in [0, 1_001] {
        assert_eq!(
            code(config()?.max_attempts(attempts)),
            Some(ErrorCode::InvalidInput)
        );
    }
    for timeout in [
        std::time::Duration::from_millis(999),
        std::time::Duration::from_secs(31),
    ] {
        assert_eq!(
            code(config()?.request_timeout(timeout)),
            Some(ErrorCode::InvalidInput)
        );
        let sender = WebhookSender::new(endpoint.clone()).request_timeout(timeout);
        assert_eq!(code(sender), Some(ErrorCode::InvalidInput));
    }
    for id in ["   ".to_owned(), "c".repeat(129)] {
        assert_eq!(
            code(config()?.consumer_id(id)),
            Some(ErrorCode::InvalidInput)
        );
    }

    config()?
        .retry_after(sdk_auth::chrono::Duration::seconds(5))?
        .retry_after(sdk_auth::chrono::Duration::minutes(15))?
        .max_attempts(1_000)?
        .request_timeout(std::time::Duration::from_secs(30))?
        .consumer_id("c".repeat(128))?;
    WebhookSender::new(endpoint).request_timeout(std::time::Duration::from_secs(1))?;
    assert_eq!(DispatchReport::default().total(), 0);
    Ok(())
}

#[tokio::test]
async fn debug_output_never_shows_signing_secrets() -> Result<(), AuthError> {
    let (signing, encoded) = WebhookSecret::generate()?;
    let raw = encoded.trim_start_matches("whsec_").to_owned();
    let endpoint = WebhookEndpoint::new("https://hooks.example.com/auth", signing)?;
    let config = WebhookConfig::new(vec![endpoint.clone()])?;
    let auth = AuthKit::builder()
        .breach_check_off()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
        .build()
        .await?;
    let dispatcher = WebhookDispatcher::new(auth.outbox().clone(), config.clone());
    let sender = WebhookSender::new(endpoint);
    for rendered in [
        format!("{config:?}"),
        format!("{dispatcher:?}"),
        format!("{sender:?}"),
    ] {
        assert!(rendered.contains("hooks.example.com"), "{rendered}");
        assert!(!rendered.contains(&raw), "{rendered}");
        assert!(!rendered.contains("whsec_"), "{rendered}");
    }
    assert!(format!("{config:?}").contains("max_attempts: 24"));
    Ok(())
}

#[test]
fn test_receivers_must_be_plain_http_on_loopback() -> Result<(), AuthError> {
    for url in [
        "https://127.0.0.1/hook",
        "http://203.0.113.5/hook",
        "http://localhost/hook",
        "http://[2001:db8::1]/hook",
        "not a url",
    ] {
        assert_eq!(
            code(WebhookEndpoint::danger_http_for_tests(url, secret()?)),
            Some(ErrorCode::InvalidInput),
            "{url}"
        );
    }
    WebhookEndpoint::danger_http_for_tests("http://[::1]:8080/hook", secret()?)?;
    assert_eq!(
        code(WebhookEndpoint::new("not a url", secret()?)),
        Some(ErrorCode::InvalidInput)
    );
    Ok(())
}

#[test]
fn signing_needs_a_secret_and_verification_is_strict() -> Result<(), AuthError> {
    assert_eq!(
        code(sign_webhook(&[], "evt_1", 1_700_000_000, b"{}")),
        Some(ErrorCode::InvalidInput)
    );
    let now = sdk_auth::chrono::Utc::now();
    let timestamp = now.timestamp();
    let header = sign_webhook(&[secret()?], "evt_1", timestamp, b"{}")?;
    let verify = |id: &str, timestamp: &str, signature: &str| {
        verify_webhook(
            &[secret()?],
            id,
            timestamp,
            signature,
            b"{}",
            now,
            DEFAULT_TOLERANCE,
        )
    };
    let current = timestamp.to_string();

    assert_eq!(
        code(verify("evt_1", "yesterday", &header)),
        Some(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        code(verify("evt_1", &i64::MAX.to_string(), &header)),
        Some(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        code(verify("", &current, &header)),
        Some(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        code(verify(&"e".repeat(257), &current, &header)),
        Some(ErrorCode::TokenInvalid)
    );

    // Unknown versions and undecodable entries are skipped, not fatal.
    verify("evt_1", &current, &format!("v2,abc v1,%%% {header}"))?;
    // At most 16 entries are examined.
    let padding = vec!["v1,AAAA"; 15].join(" ");
    verify("evt_1", &current, &format!("{padding} {header}"))?;
    let too_far = vec!["v1,AAAA"; 16].join(" ");
    assert_eq!(
        code(verify("evt_1", &current, &format!("{too_far} {header}"))),
        Some(ErrorCode::TokenInvalid)
    );
    Ok(())
}

#[tokio::test]
async fn the_sender_signs_with_current_and_previous_secrets() -> Result<(), AuthError> {
    let (port, inbox) = receiver("HTTP/1.1 202 Accepted").await?;
    let previous = WebhookSecret::from_bytes(&[3_u8; 32])?;
    let ignored = WebhookSecret::from_bytes(&[4_u8; 32])?;
    let extra = WebhookSecret::from_bytes(&[6_u8; 32])?;
    let endpoint = loopback_endpoint(port)?
        .with_previous_secret(previous.clone())
        .with_previous_secret(extra.clone())
        // A fourth secret is dropped: at most three signatures per request.
        .with_previous_secret(ignored.clone());
    let sender = WebhookSender::new(endpoint).danger_allow_loopback_for_tests();
    sender
        .send("msg_rotation", br#"{"link":"https://app.example.com/x"}"#)
        .await
        .map_err(|_| failure())?;

    let deliveries = received(&inbox);
    let delivery = deliveries.first().ok_or_else(failure)?;
    assert_eq!(delivery.header("webhook-id"), Some("msg_rotation"));
    assert_eq!(delivery.header("content-type"), Some("application/json"));
    let signature = delivery.header("webhook-signature").ok_or_else(failure)?;
    assert_eq!(signature.split(' ').count(), 3, "{signature}");
    let timestamp = delivery.header("webhook-timestamp").ok_or_else(failure)?;
    let now = sdk_auth::chrono::Utc::now();
    for accepted in [secret()?, previous, extra] {
        verify_webhook(
            &[accepted],
            "msg_rotation",
            timestamp,
            signature,
            &delivery.body,
            now,
            DEFAULT_TOLERANCE,
        )?;
    }
    assert_eq!(
        code(verify_webhook(
            &[ignored],
            "msg_rotation",
            timestamp,
            signature,
            &delivery.body,
            now,
            DEFAULT_TOLERANCE,
        )),
        Some(ErrorCode::TokenInvalid)
    );
    Ok(())
}

#[tokio::test]
async fn the_sender_reports_refusals_and_receiver_errors() -> Result<(), AuthError> {
    let (port, inbox) = receiver("HTTP/1.1 503 Service Unavailable").await?;
    let failing = WebhookSender::new(loopback_endpoint(port)?).danger_allow_loopback_for_tests();
    assert_eq!(
        failing.send("msg_1", b"{}").await,
        Err(DeliveryFailure::Status(503))
    );
    assert_eq!(received(&inbox).len(), 1);

    // Without the test override the guard refuses loopback before connecting.
    let (guarded_port, guarded_inbox) = receiver("HTTP/1.1 204 No Content").await?;
    let guarded = WebhookSender::new(WebhookEndpoint::new(
        &format!("https://127.0.0.1:{guarded_port}/hook"),
        secret()?,
    )?);
    assert_eq!(
        guarded.send("msg_2", b"{}").await,
        Err(DeliveryFailure::ForbiddenAddress)
    );
    let plaintext = WebhookSender::new(loopback_endpoint(guarded_port)?);
    assert_eq!(
        plaintext.send("msg_3", b"{}").await,
        Err(DeliveryFailure::ForbiddenAddress)
    );
    assert!(received(&guarded_inbox).is_empty());
    Ok(())
}

/// Test-controlled time, so outbox leases can expire without waiting.
struct ManualClock(Mutex<sdk_auth::chrono::DateTime<sdk_auth::chrono::Utc>>);

impl ManualClock {
    fn advance(&self, by: sdk_auth::chrono::Duration) -> Result<(), AuthError> {
        let mut now = self.0.lock().map_err(|_| failure())?;
        *now += by;
        Ok(())
    }
}

impl sdk_auth::Clock for ManualClock {
    fn now(&self) -> sdk_auth::chrono::DateTime<sdk_auth::chrono::Utc> {
        match self.0.lock() {
            Ok(now) => *now,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }
}

/// Runs one pass against a receiver that fails, then lets the lease expire
/// and runs a pass against a receiver that accepts.
async fn fail_then_retry(max_attempts: u32) -> Result<(DispatchReport, DispatchReport), AuthError> {
    let clock = Arc::new(ManualClock(Mutex::new(sdk_auth::chrono::Utc::now())));
    let auth =
        kit_with_events_from(AuthKit::builder().breach_check_off().clock(clock.clone())).await?;
    let (failing, _) = receiver("HTTP/1.1 500 Internal Server Error").await?;
    let first = WebhookDispatcher::new(
        auth.outbox().clone(),
        WebhookConfig::new(vec![loopback_endpoint(failing)?])?
            .danger_allow_loopback_for_tests()
            .consumer_id("auth-webhooks-test")?
            .retry_after(sdk_auth::chrono::Duration::seconds(30))?
            .max_attempts(max_attempts)?,
    )
    .dispatch_once()
    .await?;

    clock.advance(sdk_auth::chrono::Duration::minutes(1))?;
    let (accepting, _) = receiver("HTTP/1.1 204 No Content").await?;
    let second = WebhookDispatcher::new(
        auth.outbox().clone(),
        WebhookConfig::new(vec![loopback_endpoint(accepting)?])?.danger_allow_loopback_for_tests(),
    )
    .dispatch_once()
    .await?;
    Ok((first, second))
}

#[tokio::test]
async fn failed_events_come_back_once_their_lease_expires() -> Result<(), AuthError> {
    let (first, second) = fail_then_retry(24).await?;
    assert_eq!(first.delivered + first.dead_lettered, 0, "{first:?}");
    assert!(first.retrying >= 2, "{first:?}");
    assert_eq!(second.delivered, first.retrying, "{second:?}");
    Ok(())
}

#[tokio::test]
async fn named_receivers_are_resolved_checked_and_still_need_tls() -> Result<(), AuthError> {
    let (port, inbox) = receiver("HTTP/1.1 204 No Content").await?;
    // `localhost` resolves to loopback, which only the test override accepts.
    // The client is pinned to the checked address and the URL asks for TLS,
    // so the plaintext receiver never gets a request.
    let sender = WebhookSender::new(WebhookEndpoint::new(
        &format!("https://localhost:{port}/hook"),
        secret()?,
    )?)
    .danger_allow_loopback_for_tests()
    .request_timeout(std::time::Duration::from_secs(1))?;
    assert_eq!(
        sender.send("msg_tls", b"{}").await,
        Err(DeliveryFailure::Transport)
    );
    assert!(received(&inbox).is_empty());
    Ok(())
}

#[test]
fn special_purpose_ipv6_ranges_are_internal() -> Result<(), std::net::AddrParseError> {
    // ORCHID (2001:10::/28), ORCHIDv2 (2001:20::/28) and the 3fff::/20
    // documentation block.
    for address in ["2001:10::1", "2001:2f::1", "3fff::1", "3fff:fff:ffff::1"] {
        assert!(!is_public(address.parse()?), "{address} must be internal");
    }
    for address in ["2001:4860:4860::8888", "3fff:1000::1"] {
        assert!(is_public(address.parse()?), "{address} must be public");
    }
    Ok(())
}

#[tokio::test]
async fn exhausted_events_without_a_hook_are_acknowledged_and_dropped() -> Result<(), AuthError> {
    let (first, second) = fail_then_retry(1).await?;
    assert_eq!(first.delivered + first.retrying, 0, "{first:?}");
    assert!(first.dead_lettered >= 2, "{first:?}");
    // Acknowledged, not merely leased: nothing comes back after the lease.
    assert_eq!(second.total(), 0, "{second:?}");
    Ok(())
}

#[allow(deprecated)] // the legacy single-consumer view is what these two tests count
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawned_delivery_runs_in_the_background_until_stopped() -> Result<(), AuthError> {
    let auth = kit_with_events().await?;
    let (port, inbox) = receiver("HTTP/1.1 204 No Content").await?;
    let config = WebhookConfig::new(vec![loopback_endpoint(port)?])?
        .danger_allow_loopback_for_tests()
        .request_timeout(std::time::Duration::from_secs(5))?;
    let expected = auth.outbox().pending_events(100).await?.len();
    assert!(expected >= 2, "{expected}");
    let handle = auth.spawn_webhooks(config, std::time::Duration::from_millis(20))?;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while received(&inbox).len() < expected {
        if tokio::time::Instant::now() > deadline {
            return Err(failure());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let delivered = received(&inbox).len();
    assert_eq!(delivered, expected);
    for delivery in received(&inbox) {
        verify_webhook(
            &[secret()?],
            delivery.header("webhook-id").ok_or_else(failure)?,
            delivery.header("webhook-timestamp").ok_or_else(failure)?,
            delivery.header("webhook-signature").ok_or_else(failure)?,
            &delivery.body,
            sdk_auth::chrono::Utc::now(),
            DEFAULT_TOLERANCE,
        )?;
    }

    handle.stop();
    // Let the abort land at the worker's next await before creating an event.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // A new event after the stop is never sent.
    auth.identity()
        .register(RegisterRequest {
            realm_id: RealmId::new(),
            email: "after-stop@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(received(&inbox).len(), delivered);
    // Unclaimed: no worker is left running.
    assert_eq!(auth.outbox().pending_events(100).await?.len(), 1);
    Ok(())
}
