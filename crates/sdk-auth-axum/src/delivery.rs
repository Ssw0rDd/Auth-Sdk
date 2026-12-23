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
    /// Confirms, at the new address, that the account moves there.
    EmailChange,
    /// Lets the previous address undo the move.
    EmailChangeRevert,
    /// Lets the owner undo a scheduled deletion.
    AccountRestore,
    /// Signs in: `token` is an eight-digit code to type, not a link.
    EmailOtp,
}

impl DeliveryKind {
    /// The kinds a delivery sends only when it says so
    /// ([`Delivery::supports`]).
    pub const OPTIONAL: &'static [Self] = &[
        Self::EmailChange,
        Self::EmailChangeRevert,
        Self::AccountRestore,
        Self::EmailOtp,
    ];

    /// Stable name for logs and templates.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailVerification => "email_verification",
            Self::PasswordReset => "password_reset",
            Self::EmailChange => "email_change",
            Self::EmailChangeRevert => "email_change_revert",
            Self::AccountRestore => "account_restore",
            Self::EmailOtp => "email_otp",
        }
    }
}

/// One message to send. `token` is a bearer secret: put it in the link (or,
/// for [`DeliveryKind::EmailOtp`], in the text) and never log it.
pub struct OutboundMessage {
    /// Purpose of the message.
    pub kind: DeliveryKind,
    /// Address stored on the account, never the text the browser typed.
    pub recipient: String,
    /// Single-use secret the link redeems, or the code to type.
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

    /// Whether this delivery has a message for `kind`. The routes that need
    /// one it lacks answer `404` and stay out of `/capabilities`:
    /// changing the address needs both `EmailChange` kinds, deleting the
    /// account needs `AccountRestore`, and signing in with a code needs
    /// `EmailOtp` (and email codes on in the kit). Verification and password reset are
    /// never asked about, every delivery sends them.
    fn supports(&self, kind: DeliveryKind) -> bool {
        matches!(
            kind,
            DeliveryKind::EmailVerification | DeliveryKind::PasswordReset
        )
    }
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
