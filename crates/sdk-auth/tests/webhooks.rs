//! Webhook delivery end to end: a local receiver, signatures, retries,
//! dead letters, redirects and the SSRF guard.
#![cfg(all(feature = "webhooks", feature = "memory"))]

use std::sync::{Arc, Mutex};

use sdk_auth::prelude::*;
use sdk_auth::webhook::{
    DEFAULT_TOLERANCE, WebhookConfig, WebhookDispatcher, WebhookEndpoint, WebhookSecret,
    verify_webhook,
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
async fn receiver(status_line: &'static str) -> Result<(u16, Inbox), AuthError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| failure())?;
    let port = listener.local_addr().map_err(|_| failure())?.port();
    let inbox: Inbox = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&inbox);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let sink = Arc::clone(&sink);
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
    let auth = AuthKit::builder()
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
    let redirect: &'static str = Box::leak(
        format!("HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{target}/stolen")
            .into_boxed_str(),
    );
    let (port, inbox) = receiver(redirect).await?;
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
