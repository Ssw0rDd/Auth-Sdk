//! Account data export: what the SDK stores about one account, for its owner.
//!
//! Every field is copied explicitly from a stored record. Token digests,
//! password hashes, TOTP seeds, recovery codes, passkey public keys and
//! network fingerprints are never part of it.

use chrono::{DateTime, Utc};
use sdk_auth_types::{
    AuditActor, AuditOutcome, AuditRecord, AuthEventKind, AuthenticationMethod, Passkey, Session,
    TrustedDevice,
};
use serde::Serialize;

use crate::FederatedIdentity;

/// Most recent audit records included in one export.
pub const EXPORT_AUDIT_LIMIT: u32 = 500;

/// Everything the SDK stores about one account, without secrets. Serialize
/// it (for example with `serde_json`) and hand it to the account owner.
#[derive(Debug, Clone, Serialize)]
pub struct AccountDataExport {
    /// Version of this layout.
    pub format_version: u32,
    /// When the export was assembled.
    pub generated_at: DateTime<Utc>,
    /// The account record.
    pub account: ExportedAccount,
    /// Sessions, newest first.
    pub sessions: Vec<ExportedSession>,
    /// Remembered devices that may skip the second factor.
    pub trusted_devices: Vec<ExportedDevice>,
    /// Linked external identities.
    pub federated_identities: Vec<ExportedIdentity>,
    /// Registered passkeys.
    pub passkeys: Vec<ExportedPasskey>,
    /// Security events about the account, newest first.
    pub audit: Vec<ExportedAuditRecord>,
    /// True when older audit records exist beyond [`EXPORT_AUDIT_LIMIT`].
    pub audit_truncated: bool,
}

/// The account record.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedAccount {
    /// Account identifier.
    pub id: String,
    /// Primary address.
    pub email: String,
    /// Whether the address was verified.
    pub email_verified: bool,
    /// Whether a local password exists (never the password or its hash).
    pub has_password: bool,
    /// Whether an authenticator app is enrolled (never its seed).
    pub mfa_enabled: bool,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

/// One session, without its tokens or network fingerprint.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedSession {
    /// Session identifier.
    pub id: String,
    /// How the session signed in.
    pub authentication_method: AuthenticationMethod,
    /// Device label the application recorded.
    pub device_name: Option<String>,
    /// Browser or client the application recorded.
    pub user_agent: Option<String>,
    /// Start time.
    pub created_at: DateTime<Utc>,
    /// Last use, to the session touch interval.
    pub last_seen_at: DateTime<Utc>,
    /// Absolute expiry.
    pub expires_at: DateTime<Utc>,
    /// Revocation time, when revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<Session> for ExportedSession {
    fn from(session: Session) -> Self {
        Self {
            id: session.id.to_string(),
            authentication_method: session.authentication_method,
            device_name: session.device.name,
            user_agent: session.device.user_agent,
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
            revoked_at: session.revoked_at,
        }
    }
}

/// One trusted device, without its token or network fingerprint.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedDevice {
    /// Grant identifier.
    pub id: String,
    /// Device label the application recorded.
    pub device_name: Option<String>,
    /// Browser or client the application recorded.
    pub user_agent: Option<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Last use.
    pub last_used_at: DateTime<Utc>,
    /// Expiry.
    pub expires_at: DateTime<Utc>,
    /// Revocation time, when revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<TrustedDevice> for ExportedDevice {
    fn from(device: TrustedDevice) -> Self {
        Self {
            id: device.id.to_string(),
            device_name: device.device.name,
            user_agent: device.device.user_agent,
            created_at: device.created_at,
            last_used_at: device.last_used_at,
            expires_at: device.expires_at,
            revoked_at: device.revoked_at,
        }
    }
}

/// One linked external identity.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedIdentity {
    /// Provider configuration key.
    pub provider_id: String,
    /// Issuer that vouched for the identity.
    pub issuer: String,
    /// Subject at that issuer.
    pub subject: String,
    /// Address the provider verified when it was linked.
    pub verified_email: String,
    /// Link time.
    pub created_at: DateTime<Utc>,
    /// Last sign-in through it.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Unlink time, when unlinked.
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<FederatedIdentity> for ExportedIdentity {
    fn from(identity: FederatedIdentity) -> Self {
        Self {
            provider_id: identity.provider_id,
            issuer: identity.issuer,
            subject: identity.subject,
            verified_email: identity.verified_email.as_str().to_owned(),
            created_at: identity.created_at,
            last_used_at: identity.last_used_at,
            revoked_at: identity.revoked_at,
        }
    }
}

/// One passkey, without its credential id or public key.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedPasskey {
    /// Passkey identifier in this SDK.
    pub id: String,
    /// Label the owner chose.
    pub label: String,
    /// Whether the authenticator may sync it.
    pub backup_eligible: bool,
    /// Whether it was synced when last used.
    pub backed_up: bool,
    /// Registration time.
    pub created_at: DateTime<Utc>,
    /// Last use.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Revocation time, when revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<Passkey> for ExportedPasskey {
    fn from(passkey: Passkey) -> Self {
        Self {
            id: passkey.id.to_string(),
            label: passkey.label,
            backup_eligible: passkey.backup_eligible,
            backed_up: passkey.backed_up,
            created_at: passkey.created_at,
            last_used_at: passkey.last_used_at,
            revoked_at: passkey.revoked_at,
        }
    }
}

/// One security event about the account.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedAuditRecord {
    /// What happened.
    pub kind: AuthEventKind,
    /// Whether it succeeded.
    pub outcome: AuditOutcome,
    /// Who did it.
    pub actor: AuditActor,
    /// When.
    pub occurred_at: DateTime<Utc>,
}

impl From<AuditRecord> for ExportedAuditRecord {
    fn from(record: AuditRecord) -> Self {
        Self {
            kind: record.kind,
            outcome: record.outcome,
            actor: record.actor,
            occurred_at: record.occurred_at,
        }
    }
}
