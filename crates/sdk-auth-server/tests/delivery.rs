//! Delivery webhooks against a loopback receiver: format, signature, retries.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sdk_auth::AuthError;
use sdk_auth::chrono::{TimeDelta, Utc};
use sdk_auth::types::SecretString;
use sdk_auth::webhook::{
    DEFAULT_TOLERANCE, WebhookEndpoint, WebhookSecret, WebhookSender, verify_webhook,
};
use sdk_auth_axum::{Delivery, DeliveryKind, OutboundMessage};
use sdk_auth_server::delivery::WebhookDelivery;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const SECRET: &str = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn broken(what: &'static str) -> AuthError {
    AuthError::new(sdk_auth::ErrorCode::Internal, what, false)
}

/// One received request: lower-case headers and the body.
#[derive(Debug, Clone)]
struct Received {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Received {
    fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map_or("", |(_, value)| value.as_str())
    }
}

/// Answers each request with the next status of `script` (the last one
/// repeats) and records what it received.
async fn receiver(script: Vec<u16>) -> Result<(String, Arc<Mutex<Vec<Received>>>), AuthError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| broken("bind"))?;
    let address = listener.local_addr().map_err(|_| broken("address"))?;
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&log);
    tokio::spawn(async move {
        let mut index = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            let received = loop {
                let Ok(read) = stream.read(&mut chunk).await else {
                    break None;
                };
                if read == 0 {
                    break None;
                }
                raw.extend_from_slice(&chunk[..read]);
                let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&raw[..end]).to_string();
                let headers: Vec<(String, String)> = head
                    .split("\r\n")
                    .skip(1)
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, value)| {
                        (name.trim().to_ascii_lowercase(), value.trim().to_owned())
                    })
                    .collect();
                let length = headers
                    .iter()
                    .find(|(name, _)| name == "content-length")
                    .and_then(|(_, value)| value.parse::<usize>().ok())
                    .unwrap_or(0);
                if raw.len() >= end + 4 + length {
                    let body = raw[end + 4..end + 4 + length].to_vec();
                    break Some(Received { headers, body });
                }
            };
            if let Some(received) = received
                && let Ok(mut log) = seen.lock()
            {
                log.push(received);
            }
            let status = script.get(index).or(script.last()).copied().unwrap_or(204);
            index += 1;
            let response =
                format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{address}/hooks/auth"), log))
}

fn delivery(url: &str) -> Result<WebhookDelivery, AuthError> {
    let endpoint = WebhookEndpoint::danger_http_for_tests(url, WebhookSecret::parse(SECRET)?)?;
    WebhookDelivery::with_sender(WebhookSender::new(endpoint).danger_allow_loopback_for_tests())
        .retry_waits(vec![Duration::from_millis(10), Duration::from_millis(10)])
}

fn message() -> OutboundMessage {
    OutboundMessage {
        kind: DeliveryKind::PasswordReset,
        recipient: "ada@example.com".to_owned(),
        token: SecretString::new("reset-token-value"),
        expires_at: Utc::now() + TimeDelta::minutes(30),
    }
}

fn received(log: &Arc<Mutex<Vec<Received>>>) -> Vec<Received> {
    log.lock().map(|log| log.clone()).unwrap_or_default()
}

#[tokio::test]
async fn a_delivery_is_a_signed_standard_webhook() -> Result<(), AuthError> {
    let (url, log) = receiver(vec![204]).await?;
    delivery(&url)?.deliver(message()).await?;
    let requests = received(&log);
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.header("content-type"), "application/json");
    verify_webhook(
        &[WebhookSecret::parse(SECRET)?],
        request.header("webhook-id"),
        request.header("webhook-timestamp"),
        request.header("webhook-signature"),
        &request.body,
        Utc::now(),
        DEFAULT_TOLERANCE,
    )?;
    assert!(request.header("webhook-id").starts_with("msg_"));
    let body: serde_json::Value =
        serde_json::from_slice(&request.body).map_err(|_| broken("json"))?;
    assert_eq!(body["type"], "password_reset");
    assert_eq!(body["recipient"], "ada@example.com");
    assert_eq!(body["token"], "reset-token-value");
    assert!(
        body["expires_at"]
            .as_str()
            .is_some_and(|at| at.ends_with('Z'))
    );
    assert_eq!(body.as_object().map(serde_json::Map::len), Some(4));
    Ok(())
}

#[tokio::test]
async fn transient_failures_are_retried_with_the_same_id() -> Result<(), AuthError> {
    let (url, log) = receiver(vec![503, 429, 204]).await?;
    delivery(&url)?.deliver(message()).await?;
    let requests = received(&log);
    assert_eq!(requests.len(), 3);
    let id = requests[0].header("webhook-id");
    assert!(
        requests
            .iter()
            .all(|request| request.header("webhook-id") == id)
    );
    Ok(())
}

#[tokio::test]
async fn permanent_failures_stop_at_once_and_retries_are_bounded() -> Result<(), AuthError> {
    let (url, log) = receiver(vec![400]).await?;
    assert!(delivery(&url)?.deliver(message()).await.is_err());
    assert_eq!(received(&log).len(), 1);

    let (url, log) = receiver(vec![503]).await?;
    assert!(delivery(&url)?.deliver(message()).await.is_err());
    assert_eq!(received(&log).len(), 3, "one attempt plus two retries");
    Ok(())
}

#[tokio::test]
async fn internal_receivers_are_refused_outside_tests() -> Result<(), AuthError> {
    let (url, log) = receiver(vec![204]).await?;
    // Same loopback receiver, production guard: never contacted.
    let endpoint = WebhookEndpoint::danger_http_for_tests(&url, WebhookSecret::parse(SECRET)?)?;
    let production =
        WebhookDelivery::with_sender(WebhookSender::new(endpoint)).retry_waits(Vec::new())?;
    assert!(production.deliver(message()).await.is_err());
    assert!(received(&log).is_empty());
    Ok(())
}
