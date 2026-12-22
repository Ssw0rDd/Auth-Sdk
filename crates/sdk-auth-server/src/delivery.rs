//! Verification and reset links, handed to the host's mailer as a signed
//! webhook (`SDK_AUTH_DELIVERY_WEBHOOK_URL`).
//!
//! The request follows the Standard Webhooks format (`webhook-id`,
//! `webhook-timestamp`, `webhook-signature`), so the receiver verifies it with
//! any of its libraries and the `whsec_` secret. The JSON body is
//!
//! ```json
//! {"type": "email_verification", "recipient": "ada@example.com",
//!  "token": "...", "expires_at": "2026-12-07T12:00:00.000Z"}
//! ```
//!
//! `type` is `email_verification` or `password_reset`. `token` is a
//! single-use bearer secret: the receiver puts it in the link it emails and
//! never logs it. The connection goes through the SDK's SSRF guard (public
//! addresses only, pinned, no redirects, no proxies, `https` only).
//!
//! A failed attempt is retried twice (after 2 s and 10 s) on transport errors
//! and on `408`, `429` and `5xx`, with the same `webhook-id` so the receiver
//! can deduplicate. Nothing is persisted: a link lost after the last attempt
//! is requested again by the user.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use rand_core::{OsRng, RngCore as _};
use sdk_auth::webhook::{DeliveryFailure, WebhookEndpoint, WebhookSender};
use sdk_auth::{AuthError, ErrorCode};
use sdk_auth_axum::{Delivery, DeliveryKind, OutboundMessage};
use zeroize::Zeroizing;

/// Sends [`OutboundMessage`]s to one webhook receiver.
pub struct WebhookDelivery {
    sender: WebhookSender,
    retry_waits: Vec<Duration>,
    extra_kinds: Vec<DeliveryKind>,
}

impl fmt::Debug for WebhookDelivery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebhookDelivery")
            .field("sender", &self.sender)
            .field("retry_waits", &self.retry_waits)
            .field("extra_kinds", &self.extra_kinds)
            .finish()
    }
}

impl WebhookDelivery {
    /// Posts to `endpoint`, 10 s per attempt, three attempts.
    #[must_use]
    pub fn new(endpoint: WebhookEndpoint) -> Self {
        Self::with_sender(WebhookSender::new(endpoint))
    }

    /// Uses a prepared sender (tests point one at a loopback receiver).
    #[must_use]
    pub fn with_sender(sender: WebhookSender) -> Self {
        Self {
            sender,
            retry_waits: vec![Duration::from_secs(2), Duration::from_secs(10)],
            extra_kinds: Vec::new(),
        }
    }

    /// Kinds the receiver handles beyond verification and password reset
    /// (default none). Each turns on the routes that need it.
    #[must_use]
    pub fn extra_kinds(mut self, kinds: Vec<DeliveryKind>) -> Self {
        self.extra_kinds = kinds;
        self
    }

    /// Waits before each retry (at most 5 retries).
    pub fn retry_waits(mut self, waits: Vec<Duration>) -> Result<Self, AuthError> {
        if waits.len() > 5 || waits.iter().any(|wait| *wait > Duration::from_secs(60)) {
            return Err(AuthError::invalid_input());
        }
        self.retry_waits = waits;
        Ok(self)
    }
}

/// Whether another attempt can succeed.
const fn retryable(failure: DeliveryFailure) -> bool {
    match failure {
        DeliveryFailure::Transport | DeliveryFailure::Unresolvable => true,
        DeliveryFailure::Status(status) => status == 408 || status == 429 || status >= 500,
        _ => false,
    }
}

fn message_id() -> Result<String, AuthError> {
    let mut bytes = [0_u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| AuthError::crypto_failure())?;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("msg_{hex}"))
}

#[async_trait]
impl Delivery for WebhookDelivery {
    fn supports(&self, kind: DeliveryKind) -> bool {
        !DeliveryKind::OPTIONAL.contains(&kind) || self.extra_kinds.contains(&kind)
    }

    async fn deliver(&self, message: OutboundMessage) -> Result<(), AuthError> {
        let id = message_id()?;
        let body = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "type": message.kind.as_str(),
                "recipient": message.recipient,
                "token": message.token.expose_secret(),
                "expires_at": message
                    .expires_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            }))
            .map_err(|_| AuthError::new(ErrorCode::Internal, "delivery body", false))?,
        );
        let mut waits = self.retry_waits.iter();
        loop {
            match self.sender.send(&id, &body).await {
                Ok(()) => return Ok(()),
                Err(failure) => {
                    // Only the kind and the failure class: never the recipient.
                    tracing::debug!(
                        kind = message.kind.as_str(),
                        ?failure,
                        "delivery attempt failed"
                    );
                    match waits.next() {
                        Some(wait) if retryable(failure) => tokio::time::sleep(*wait).await,
                        _ => return Err(AuthError::dependency_unavailable()),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_transient_failures_are_retried() {
        for (failure, expected) in [
            (DeliveryFailure::Transport, true),
            (DeliveryFailure::Unresolvable, true),
            (DeliveryFailure::Status(503), true),
            (DeliveryFailure::Status(429), true),
            (DeliveryFailure::Status(408), true),
            (DeliveryFailure::Status(400), false),
            (DeliveryFailure::Status(401), false),
            (DeliveryFailure::Status(302), false),
            (DeliveryFailure::ForbiddenAddress, false),
        ] {
            assert_eq!(retryable(failure), expected, "{failure:?}");
        }
    }

    #[test]
    fn message_ids_are_random_and_prefixed() -> Result<(), AuthError> {
        let first = message_id()?;
        assert!(first.starts_with("msg_") && first.len() == 36);
        assert_ne!(first, message_id()?);
        Ok(())
    }
}
