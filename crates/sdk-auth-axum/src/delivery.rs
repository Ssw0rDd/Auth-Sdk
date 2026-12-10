//! Out-of-band messages (verification links, reset links) the host delivers.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth::AuthError;
use sdk_auth::types::SecretString;

/// What a message is for; the host picks the template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeliveryKind {
    /// Confirms the address of a new account.
    EmailVerification,
    /// Lets the account owner choose a new password.
    PasswordReset,
}

impl DeliveryKind {
    /// Stable name for logs and templates.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailVerification => "email_verification",
            Self::PasswordReset => "password_reset",
        }
    }
}

/// One message to send. `token` is a bearer secret: put it in the link and
/// never log it.
pub struct OutboundMessage {
    /// Purpose of the message.
    pub kind: DeliveryKind,
    /// Address stored on the account, never the text the browser typed.
    pub recipient: String,
    /// Single-use secret the link redeems.
    pub token: SecretString,
    /// When the token stops working.
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for OutboundMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundMessage")
            .field("kind", &self.kind)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Sends messages for the browser routes (email, a queue, a webhook).
#[async_trait]
pub trait Delivery: Send + Sync + 'static {
    /// Sends one message. Errors are logged by kind only; the browser has
    /// already received its answer.
    async fn deliver(&self, message: OutboundMessage) -> Result<(), AuthError>;
}

/// Starts a delivery without waiting for it.
///
/// A message exists only for a real account, so waiting would make answers
/// for real accounts slower and reveal which addresses are registered.
pub(crate) fn dispatch(delivery: &Arc<dyn Delivery>, message: OutboundMessage) {
    let delivery = Arc::clone(delivery);
    let kind = message.kind;
    tokio::spawn(async move {
        if delivery.deliver(message).await.is_err() {
            // The error may carry the recipient; only the kind is logged.
            tracing::warn!(kind = kind.as_str(), "background delivery failed");
        }
    });
}
