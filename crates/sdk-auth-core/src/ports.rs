//! Hexagonal ports and atomic persistence commands implemented by adapters.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sdk_auth_crypto::{Generation, KeyedFingerprint, SealedSecret, TokenDigest};
use sdk_auth_error::AuthError;
use sdk_auth_types::{
    AuditOutcome, AuditRecord, AuthEvent, AuthEventKind, AuthFlowId, AuthenticationMethod,
    DeviceContext, EmailAddress, EventId, MfaEnrollmentId, MfaFactorId, OutboxClaimId, RealmId,
    Session, SessionId, TokenFamilyId, TrustedDevice, TrustedDeviceId, User, UserId,
};

use crate::{
    AccessTokenRecord, AccessValidation, AuthFlow, AuthFlowStep, AuthFlowStepKind, ChallengeKind,
    LoginAttemptPolicy, PrimaryAuthMethod, SecondFactorMethod,
};

/// Clock boundary used to make expiration behavior deterministic in tests.
pub trait Clock: Send + Sync {
    /// Returns current UTC time.
    fn now(&self) -> DateTime<Utc>;
}

/// How far apart the clocks of two nodes sharing a store may be. Within it a
/// flow transition stamped before the last one keeps the later time, and a
/// session's `last_seen_at` stamped ahead by another node is kept. Past it the
/// flow transition fails retryably, and a `last_seen_at` or a refresh-token
/// `consumed_at` further ahead is not trusted. Expiry gets no tolerance.
pub const MAX_CLOCK_SKEW: Duration = Duration::seconds(2);

/// The `last_seen_at` a refresh rotation at `now` records over `stored`.
///
/// A `stored` up to [`MAX_CLOCK_SKEW`] ahead was stamped by a node whose clock
/// runs a little ahead and is kept, so the value never goes back. One further
/// ahead is not trusted and gives way to `now`: kept, it would stretch the
/// idle timeout for as long as that clock was wrong.
#[must_use]
pub fn refreshed_last_seen_at(stored: DateTime<Utc>, now: DateTime<Utc>) -> DateTime<Utc> {
    if stored > now && stored - now <= MAX_CLOCK_SKEW {
        stored
    } else {
        now
    }
}

/// Whether a refresh token consumed at `consumed_at` may be presented again
/// at `now` under a reuse `grace`. A `consumed_at` more than
/// [`MAX_CLOCK_SKEW`] in the future is not trusted and falls outside, so the
/// family is revoked: the safe side.
#[must_use]
pub fn within_refresh_reuse_grace(
    consumed_at: DateTime<Utc>,
    now: DateTime<Utc>,
    grace: Duration,
) -> bool {
    (-MAX_CLOCK_SKEW..=grace).contains(&(now - consumed_at))
}

/// Atomic mutation applied to one resumable authentication flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthFlowMutation {
    /// Complete the current step after its mechanism-specific proof succeeded.
    Advance(AuthFlowStepKind),
    /// Abandon the pending flow.
    Cancel,
}

/// Compare-and-swap command for a persisted authentication flow.
#[derive(Debug, Clone, Copy)]
pub struct MutateAuthFlow {
    /// Owning realm used for mandatory partition isolation.
    pub realm_id: RealmId,
    /// Flow being changed.
    pub flow_id: AuthFlowId,
    /// Revision observed by the caller.
    pub expected_revision: u64,
    /// Ordered state transition.
    pub mutation: AuthFlowMutation,
    /// Trusted server time for expiration and monotonic transition checks.
    pub now: DateTime<Utc>,
}

/// Durable storage seam for resumable authentication flows.
#[async_trait]
pub trait AuthFlowStore: Send + Sync {
    /// Inserts a new flow and rejects an existing realm/id pair.
    async fn create_auth_flow(&self, flow: AuthFlow) -> Result<(), AuthError>;

    /// Loads one secret-free flow within its owning realm.
    async fn find_auth_flow(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
    ) -> Result<Option<AuthFlow>, AuthError>;

    /// Applies one transition atomically using the expected revision.
    async fn mutate_auth_flow(&self, command: MutateAuthFlow) -> Result<AuthFlow, AuthError>;
}

/// Operation whose result may be recovered after a lost response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FlowReceiptOperation {
    /// Password proof either completed a session or issued an MFA challenge.
    PasswordPrimary,
    /// MFA proof completed the session.
    MfaCompletion,
}

impl FlowReceiptOperation {
    /// Stable storage discriminant.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasswordPrimary => "password_primary",
            Self::MfaCompletion => "mfa_completion",
        }
    }

    /// Rejects unknown values read from persistence.
    pub fn from_stored(value: &str) -> Result<Self, AuthError> {
        match value {
            "password_primary" => Ok(Self::PasswordPrimary),
            "mfa_completion" => Ok(Self::MfaCompletion),
            _ => Err(AuthError::schema_incompatible()),
        }
    }
}

/// Resource created by a receipt-bearing Flow transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlowReceiptGrant {
    /// Active device session for a completed Flow.
    Session(SessionId),
    /// Pending, Flow-bound MFA challenge.
    Challenge(TokenDigest),
}

/// Authenticated, encrypted result committed with the Flow and its grant.
#[derive(Clone)]
pub struct StoredFlowReceipt {
    /// Owning realm and Flow, checked in the same transaction.
    pub realm_id: RealmId,
    /// Flow that created this result.
    pub flow_id: AuthFlowId,
    /// Step whose result is represented.
    pub operation: FlowReceiptOperation,
    /// Digest of a high-entropy key held only by the trusted host.
    pub key_digest: TokenDigest,
    /// Keyed fingerprint of the original input, including its proof.
    pub request_fingerprint: KeyedFingerprint,
    /// AEAD ciphertext of the response; never a plaintext bearer.
    pub sealed_result: SealedSecret,
    /// Session or challenge created by the same commit.
    pub grant: FlowReceiptGrant,
    /// Trusted time at which this result was committed.
    pub created_at: DateTime<Utc>,
    /// Last instant at which the original result may be replayed.
    pub expires_at: DateTime<Utc>,
}

impl StoredFlowReceipt {
    /// Rejects a malformed receipt before it can enter persistence.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.expires_at <= self.created_at {
            return Err(AuthError::invalid_input());
        }
        match (self.operation, self.grant) {
            (FlowReceiptOperation::PasswordPrimary, FlowReceiptGrant::Session(_))
            | (FlowReceiptOperation::PasswordPrimary, FlowReceiptGrant::Challenge(_))
            | (FlowReceiptOperation::MfaCompletion, FlowReceiptGrant::Session(_)) => Ok(()),
            _ => Err(AuthError::invalid_input()),
        }
    }
}

impl std::fmt::Debug for StoredFlowReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredFlowReceipt")
            .field("realm_id", &self.realm_id)
            .field("flow_id", &self.flow_id)
            .field("operation", &self.operation)
            .field("key_digest", &self.key_digest)
            .field("request_fingerprint", &self.request_fingerprint)
            .field("sealed_result", &self.sealed_result)
            .field("grant", &self.grant)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Production clock backed by the operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// User plus its credential representation read by the core.
#[derive(Debug, Clone)]
pub struct StoredUser {
    /// Public user state.
    pub user: User,
    /// Argon2id PHC string when the user has established a local credential.
    pub password_hash: Option<String>,
}

/// Credential representation and semantic revision read in one storage snapshot.
/// Contains a password hash; never log this value.
#[derive(Clone)]
pub struct StoredPasswordUser {
    /// Existing identity and credential representation.
    pub stored: StoredUser,
    /// Incremented by credential replacement, but not by password rehash.
    pub revision: u64,
}

/// Server-side proof context that must still hold when password access is issued.
#[derive(Debug, Clone, Copy)]
pub struct PasswordLoginGuard {
    /// Realm of the identity whose password was verified.
    pub realm_id: RealmId,
    /// Identity whose password was verified.
    pub user_id: UserId,
    /// Semantic credential revision read before verification.
    pub revision: u64,
    /// Active factor observed when selecting the login branch.
    pub expected_factor_id: Option<MfaFactorId>,
}

/// One password-derived grant, committed only while its guard remains current.
#[derive(Clone)]
pub enum PasswordLoginGrant {
    /// Password-only session; requires no active second factor.
    Session(Box<CreateSession>),
    /// Pending second-factor login; requires the observed active factor.
    Challenge(Box<StoredMfaLoginChallenge>),
    /// Password plus an already trusted, rotating device token.
    Trusted(Box<RotateTrustedLogin>),
}

impl PasswordLoginGuard {
    /// Rejects mismatched owners/branches before any persistence side effect.
    pub fn validate_grant(&self, grant: &PasswordLoginGrant) -> Result<(), AuthError> {
        let (realm, user, branch_valid) = match grant {
            PasswordLoginGrant::Session(c) => (
                c.session.realm_id,
                c.session.user_id,
                self.expected_factor_id.is_none()
                    && c.session.authentication_method
                        == sdk_auth_types::AuthenticationMethod::Password,
            ),
            PasswordLoginGrant::Challenge(c) => {
                (c.realm_id, c.user_id, self.expected_factor_id.is_some())
            }
            PasswordLoginGrant::Trusted(c) => (
                c.realm_id,
                c.user_id,
                self.expected_factor_id.is_some()
                    && c.session.session.realm_id == c.realm_id
                    && c.session.session.user_id == c.user_id
                    && c.session.session.authentication_method
                        == sdk_auth_types::AuthenticationMethod::PasswordTrustedDevice,
            ),
        };
        if realm != self.realm_id || user != self.user_id || !branch_valid {
            return Err(AuthError::invalid_credentials());
        }
        Ok(())
    }
}

/// Password-only session and final Flow transition committed as one unit.
///
/// The same command must not be used for MFA: that branch needs a durable
/// challenge bound to the Flow before a session can be created.
#[derive(Clone)]
pub struct FlowBoundPasswordLogin {
    /// Credential revision and factor snapshot checked after password proof.
    pub guard: PasswordLoginGuard,
    /// Session, bearer digests and audit record to persist.
    pub session: CreateSession,
    /// Expected final `VerifyPrimary` transition at trusted server time.
    pub flow: MutateAuthFlow,
    /// Optional result sealed before entering the atomic store commit.
    pub receipt: Option<StoredFlowReceipt>,
}

impl FlowBoundPasswordLogin {
    /// Checks the cross-resource owner and branch before entering a store.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.flow.realm_id != self.guard.realm_id
            || self.flow.mutation != AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary)
            || self.flow.now != self.session.session.created_at
        {
            return Err(AuthError::invalid_input());
        }
        if let Some(receipt) = &self.receipt {
            receipt.validate()?;
            if receipt.realm_id != self.flow.realm_id
                || receipt.flow_id != self.flow.flow_id
                || receipt.operation != FlowReceiptOperation::PasswordPrimary
                || receipt.grant != FlowReceiptGrant::Session(self.session.session.id)
                || receipt.created_at != self.flow.now
            {
                return Err(AuthError::invalid_input());
            }
        }
        let session = &self.session.session;
        if self.guard.expected_factor_id.is_some()
            || session.realm_id != self.guard.realm_id
            || session.user_id != self.guard.user_id
            || session.authentication_method != AuthenticationMethod::Password
            || session.second_factor_verified_at.is_some()
            || session.last_seen_at != self.flow.now
            || session.expires_at <= self.flow.now
            || session.revoked_at.is_some()
            || self.session.access.expires_at <= self.flow.now
            || self.session.access.expires_at > session.expires_at
            || self.session.audit.realm_id != self.guard.realm_id
            || self.session.audit.subject_user_id != Some(self.guard.user_id)
            || self.session.audit.kind != AuthEventKind::LoginSucceeded
            || self.session.audit.outcome != AuditOutcome::Succeeded
            || self.session.audit.occurred_at != self.flow.now
            || self.session.audit.published_event().is_none()
        {
            return Err(AuthError::invalid_credentials());
        }
        Ok(())
    }

    /// Checks the immutable plan after loading it under the store transaction.
    pub fn validate_flow(&self, flow: &AuthFlow) -> Result<(), AuthError> {
        self.validate()?;
        let snapshot = flow.snapshot();
        if flow.realm_id() != self.flow.realm_id
            || flow.id() != self.flow.flow_id
            || flow.intent() != crate::AuthFlowIntent::SignIn
            || snapshot.steps.len() != 1
            || !matches!(&snapshot.steps[0], AuthFlowStep::VerifyPrimary { methods }
                if methods.contains(&PrimaryAuthMethod::Password))
        {
            return Err(AuthError::invalid_input());
        }
        Ok(())
    }
}

/// Password-verified MFA challenge and primary-step Flow CAS committed together.
#[derive(Clone)]
pub struct FlowBoundPasswordChallenge {
    /// Credential revision and factor snapshot checked after password proof.
    pub guard: PasswordLoginGuard,
    /// Challenge carrying the expected next Flow revision, never a session.
    pub challenge: StoredMfaLoginChallenge,
    /// Secret-free methods appended when the stored plan has only the primary step.
    ///
    /// `None` keeps a pre-planned second-factor step unchanged.
    pub appended_second_factor: Option<Vec<crate::SecondFactorMethod>>,
    /// Expected `VerifyPrimary` transition at trusted server time.
    pub flow: MutateAuthFlow,
    /// Optional sealed challenge result committed with its Flow transition.
    pub receipt: Option<StoredFlowReceipt>,
}

impl FlowBoundPasswordChallenge {
    /// Checks owner, revision and branch before entering a store.
    pub fn validate(&self) -> Result<(), AuthError> {
        let expected_next = self
            .flow
            .expected_revision
            .checked_add(1)
            .ok_or_else(AuthError::invalid_input)?;
        if self.flow.realm_id != self.guard.realm_id
            || self.flow.mutation != AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary)
            || self.challenge.created_at != self.flow.now
            || self.challenge.flow_binding
                != Some(MfaFlowBinding {
                    flow_id: self.flow.flow_id,
                    expected_revision: expected_next,
                })
        {
            return Err(AuthError::invalid_input());
        }
        if let Some(receipt) = &self.receipt {
            receipt.validate()?;
            if receipt.realm_id != self.flow.realm_id
                || receipt.flow_id != self.flow.flow_id
                || receipt.operation != FlowReceiptOperation::PasswordPrimary
                || receipt.grant != FlowReceiptGrant::Challenge(self.challenge.digest)
                || receipt.created_at != self.flow.now
                || receipt.expires_at > self.challenge.expires_at
            {
                return Err(AuthError::invalid_input());
            }
        }
        if let Some(methods) = &self.appended_second_factor
            && (methods.is_empty()
                || methods.len() > 2
                || (methods.len() == 2 && methods[0] == methods[1]))
        {
            return Err(AuthError::invalid_input());
        }
        self.guard
            .validate_grant(&PasswordLoginGrant::Challenge(Box::new(
                self.challenge.clone(),
            )))
    }

    /// Checks the immutable plan and current step while the store owns the lock.
    pub fn validate_flow(&self, flow: &AuthFlow) -> Result<(), AuthError> {
        self.validate()?;
        let snapshot = flow.snapshot();
        let index =
            usize::try_from(self.flow.expected_revision).map_err(|_| AuthError::invalid_input())?;
        let primary = matches!(snapshot.steps.get(index),
            Some(AuthFlowStep::VerifyPrimary { methods })
                if methods.contains(&PrimaryAuthMethod::Password));
        if flow.realm_id() != self.flow.realm_id
            || flow.id() != self.flow.flow_id
            || flow.intent() != crate::AuthFlowIntent::SignIn
            || !primary
        {
            return Err(AuthError::invalid_input());
        }
        let proposed =
            self.appended_second_factor
                .as_ref()
                .map(|methods| AuthFlowStep::VerifySecondFactor {
                    methods: methods.clone(),
                });
        let next = snapshot.steps.get(index.saturating_add(1));
        let acceptable = match (&proposed, next) {
            (None, Some(AuthFlowStep::VerifySecondFactor { .. })) => {
                snapshot.steps.len() == index.saturating_add(2)
            }
            (Some(_), None) => snapshot.steps.len() == index.saturating_add(1),
            (Some(step), Some(existing)) => {
                existing == step && snapshot.steps.len() == index.saturating_add(2)
            }
            _ => false,
        };
        if !acceptable {
            return Err(AuthError::invalid_input());
        }
        Ok(())
    }
}

/// Outcome after the credential guard and grant mutation share a transaction.
#[derive(Debug, Clone)]
pub enum PasswordLoginCommit {
    /// Session or pending challenge was committed.
    Persisted,
    /// Trusted-token rotation may succeed or require a guarded MFA fallback.
    Trusted(TrustedLoginOutcome),
}

/// One-time token persisted only as a digest.
#[derive(Debug, Clone)]
pub struct OneTimeChallenge {
    /// Digest of the raw bearer token.
    pub digest: TokenDigest,
    /// Challenge purpose.
    pub kind: ChallengeKind,
    /// User for whom the challenge was issued.
    pub user_id: UserId,
    /// Expiration time.
    pub expires_at: DateTime<Utc>,
}

/// Atomic user creation command.
#[derive(Debug, Clone)]
pub struct CreateUser {
    /// New user state.
    pub user: User,
    /// Argon2id PHC string.
    pub password_hash: String,
    /// Initial email verification challenge.
    pub challenge: OneTimeChallenge,
    /// Secret-free event persisted with the state transition.
    pub event: AuthEvent,
}

/// Atomic session creation command.
#[derive(Debug, Clone)]
pub struct CreateSession {
    /// Session state.
    pub session: Session,
    /// Refresh family used for replay response.
    pub family_id: TokenFamilyId,
    /// Initial access token record.
    pub access: AccessTokenRecord,
    /// Digest of the initial refresh token.
    pub refresh_digest: TokenDigest,
    /// Successful authentication record committed with the session; when
    /// published, its outbox event is written with it.
    pub audit: AuditRecord,
    /// `NewDeviceSignIn` event, written only when the account already has a
    /// session and none from this device (same user agent and network hash).
    pub new_device: Option<AuthEvent>,
}

/// Disabled and deletion state of an account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccountStatus {
    /// When the account was disabled; `None` while it is active.
    pub disabled_at: Option<DateTime<Utc>>,
    /// When the account is deleted for good; `None` without a scheduled deletion.
    pub deletion_scheduled_at: Option<DateTime<Utc>>,
}

/// Disables an account and ends everything that could sign it in.
#[derive(Debug, Clone)]
pub struct DisableAccount {
    /// Realm that owns the account.
    pub realm_id: RealmId,
    /// Account to disable.
    pub user_id: UserId,
    /// Session of the owner who asked, refused once it ended. `None` when an
    /// administrator blocks the account.
    pub session_id: Option<SessionId>,
    /// Trusted time of the change.
    pub at: DateTime<Utc>,
    /// Schedules the final deletion. `None` is a reversible block.
    pub delete_after: Option<DateTime<Utc>>,
    /// Digest and expiry of a restore token stored with the deletion, so
    /// the owner can undo it. Ignored without `delete_after`.
    pub restore: Option<(TokenDigest, DateTime<Utc>)>,
    /// Durable `AccountDisabled` event.
    pub event: AuthEvent,
}

/// Enables a disabled account and cancels a scheduled deletion.
#[derive(Debug, Clone)]
pub struct EnableAccount {
    /// Realm that owns the account.
    pub realm_id: RealmId,
    /// Account to enable.
    pub user_id: UserId,
    /// Trusted time of the change.
    pub at: DateTime<Utc>,
    /// Durable `AccountEnabled` event.
    pub event: AuthEvent,
}

/// Final deletion of an account whose grace period ended.
#[derive(Debug, Clone)]
pub struct DeleteAccount {
    /// Realm that owns the account.
    pub realm_id: RealmId,
    /// Account to delete.
    pub user_id: UserId,
    /// Trusted time; the scheduled deletion must not be after it.
    pub now: DateTime<Utc>,
    /// Durable `AccountDeleted` event, with an empty payload.
    pub event: AuthEvent,
}

/// Step of an email change that a one-time token proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailChangeKind {
    /// Sent to the new address: proves the owner controls it.
    Confirm,
    /// Sent to the old address after the change: undoes it.
    Revert,
}

impl EmailChangeKind {
    /// Stable storage name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Revert => "revert",
        }
    }

    /// Parses a stable storage name.
    pub fn parse(value: &str) -> Result<Self, AuthError> {
        match value {
            "confirm" => Ok(Self::Confirm),
            "revert" => Ok(Self::Revert),
            _ => Err(AuthError::storage_unavailable()),
        }
    }
}

/// A pending email change proof. Only the digest of the token is stored.
#[derive(Debug, Clone)]
pub struct EmailChangeChallenge {
    /// Digest of the one-time token.
    pub digest: TokenDigest,
    /// Account being changed.
    pub user_id: UserId,
    /// What the token proves.
    pub kind: EmailChangeKind,
    /// Address before the change.
    pub old_email: EmailAddress,
    /// Address after the change.
    pub new_email: EmailAddress,
    /// Time after which the token is refused.
    pub expires_at: DateTime<Utc>,
}

/// Consumes an email change token and applies it in one transaction.
///
/// The store checks that the account still has the address the token expects
/// (the old one to confirm, the new one to revert) and that no other account
/// holds the target address. It then moves the account, marks the address
/// verified, revokes every session and deletes reset and verification
/// tokens. A revert also revokes trusted devices and drops every pending
/// change. The store fills `user_id` into `event`; writing it also writes the audit row.
#[derive(Debug, Clone)]
pub struct CompleteEmailChange {
    /// Realm that owns the account.
    pub realm_id: RealmId,
    /// Digest of the presented token.
    pub digest: TokenDigest,
    /// Step the caller expects.
    pub kind: EmailChangeKind,
    /// Trusted time.
    pub now: DateTime<Utc>,
    /// For a confirmation: digest and expiry of the undo token for the old address.
    pub revert: Option<(TokenDigest, DateTime<Utc>)>,
    /// Durable `EmailChanged` or `EmailChangeReverted` event.
    pub event: AuthEvent,
}

/// Result of [`IdentityStore::complete_email_change`].
#[derive(Debug, Clone)]
pub enum EmailChangeOutcome {
    /// The account moved.
    Changed {
        /// Account after the change.
        user: User,
        /// Address the account had before.
        previous_email: EmailAddress,
    },
    /// Unknown, used, expired or stale token.
    Invalid,
    /// Another account holds the target address. The token stays unused.
    AddressTaken,
}

/// Stores the first local password of an account that has none.
#[derive(Debug, Clone)]
pub struct SetInitialPassword {
    /// Realm that owns the account.
    pub realm_id: RealmId,
    /// Account receiving the password.
    pub user_id: UserId,
    /// Session that asked. The store refuses it once it ended: the account may
    /// have lost its password to a sign-in that closed this very session.
    pub session_id: SessionId,
    /// Argon2id PHC string.
    pub password_hash: String,
    /// Trusted time.
    pub at: DateTime<Utc>,
    /// Durable `PasswordSet` event.
    pub event: AuthEvent,
}

/// Bounds of one [`SessionStore::purge_expired`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeExpired {
    /// Rows that expired or ended before this instant are deleted.
    pub before: DateTime<Utc>,
    /// Attempt counters with no attempt since this instant and no block still
    /// active at it are deleted. It is older than the longest attempt window,
    /// which may be much longer than the retention of the other rows.
    pub attempts_before: DateTime<Utc>,
    /// Maximum rows deleted per table in one call.
    pub limit: u32,
}

/// Rows removed by one purge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Sessions that expired or were revoked; their tokens go with them.
    pub sessions: u64,
    /// Expired access and refresh tokens of sessions that remain.
    pub tokens: u64,
    /// Expired verification, reset, email OTP, MFA and passkey challenges.
    pub challenges: u64,
    /// Idle login attempt counters.
    pub attempts: u64,
}

impl PurgeReport {
    /// Every row removed.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.sessions
            .saturating_add(self.tokens)
            .saturating_add(self.challenges)
            .saturating_add(self.attempts)
    }
}

/// Session rules a store applies while it resolves a bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCheck {
    /// Current time.
    pub now: DateTime<Utc>,
    /// A session last seen at or before this instant is idle and refused.
    pub idle_cutoff: Option<DateTime<Utc>>,
    /// `last_seen_at` is written when it is older than this instant, and when
    /// it is further ahead than [`Self::latest_trusted_last_seen_at`].
    pub touch_before: DateTime<Utc>,
}

impl SessionCheck {
    /// The latest `last_seen_at` trusted from another node's clock: `now` plus
    /// [`MAX_CLOCK_SKEW`].
    #[must_use]
    pub fn latest_trusted_last_seen_at(&self) -> DateTime<Utc> {
        self.now
            .checked_add_signed(MAX_CLOCK_SKEW)
            .unwrap_or(DateTime::<Utc>::MAX_UTC)
    }

    /// Whether validation rewrites a stored `last_seen_at` to `now`: once per
    /// touch interval, when it is older than [`Self::touch_before`], and
    /// whenever it is more than [`MAX_CLOCK_SKEW`] ahead. A node whose clock
    /// runs fast stamped that one; kept, it would stretch the idle timeout on
    /// every correct node for as long as that clock was wrong. The same rule
    /// as [`refreshed_last_seen_at`].
    #[must_use]
    pub fn touches(&self, last_seen_at: DateTime<Utc>) -> bool {
        last_seen_at < self.touch_before || last_seen_at > self.latest_trusted_last_seen_at()
    }

    /// A check that refuses nothing for idleness and always records use.
    #[must_use]
    pub const fn at(now: DateTime<Utc>) -> Self {
        Self {
            now,
            idle_cutoff: None,
            touch_before: now,
        }
    }
}

/// Everything a store needs to rotate one refresh token atomically.
#[derive(Debug, Clone)]
pub struct RotateRefresh {
    /// Realm the presented token must belong to.
    pub realm_id: RealmId,
    /// Digest of the token the client presented.
    pub presented: TokenDigest,
    /// Digest of the refresh token that replaces it.
    pub replacement: TokenDigest,
    /// Access token issued with the replacement.
    pub access: AccessTokenRecord,
    /// Idle and last-seen rules.
    pub check: SessionCheck,
    /// Retry window after a lost response. A token consumed within it whose
    /// replacement was never used rotates again; that replacement is retired.
    pub reuse_grace: Option<Duration>,
    /// Event recorded when the presented token was already consumed.
    pub reuse_event: AuthEvent,
}

/// Result of an atomic refresh rotation.
#[derive(Debug, Clone)]
pub enum RefreshRotation {
    /// Rotation succeeded; contains the updated session and its user.
    Rotated(Box<AccessValidation>),
    /// The token had already been consumed; the family was revoked.
    Reused,
    /// The digest is unknown in the requested realm.
    Invalid,
    /// The session or token expired.
    Expired,
    /// The session was already revoked.
    Revoked,
}

/// Result of atomically consuming a one-time challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OneTimeOutcome {
    /// Challenge was consumed for this user.
    Consumed(UserId),
    /// Digest or challenge kind was not found.
    Invalid,
    /// Challenge expired and was not consumed.
    Expired,
    /// Challenge was already consumed.
    Reused,
}

/// Decision returned by an atomic attempt counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptDecision {
    /// Authentication work may continue.
    Allowed,
    /// The caller must wait until the supplied instant.
    BlockedUntil(DateTime<Utc>),
}

impl AttemptDecision {
    /// Combines two decisions, keeping the later block.
    #[must_use]
    pub fn later(self, other: Self) -> Self {
        match (self, other) {
            (Self::BlockedUntil(left), Self::BlockedUntil(right)) => {
                Self::BlockedUntil(left.max(right))
            }
            (Self::BlockedUntil(until), Self::Allowed)
            | (Self::Allowed, Self::BlockedUntil(until)) => Self::BlockedUntil(until),
            (Self::Allowed, Self::Allowed) => Self::Allowed,
        }
    }
}

/// One throttling counter consulted by [`RateLimitStore::record_attempts`].
///
/// Subjects are namespaced by the core (for example `pw:acct:<email>`), so
/// adapters treat them as opaque keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptKey<'a> {
    /// Opaque counter name, unique within the realm.
    pub subject: &'a str,
    /// Window, limit and cooldown for this counter.
    pub policy: LoginAttemptPolicy,
}

/// Pending email OTP state persisted with a keyed digest.
#[derive(Debug, Clone)]
pub struct StoredEmailOtpChallenge {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Normalized destination bound into the keyed digest.
    pub email: EmailAddress,
    /// Existing or prospectively allocated user identifier.
    pub user_id: UserId,
    /// Whether successful completion must create a passwordless user.
    pub creates_user: bool,
    /// Keyed digest of the eight-digit code.
    pub digest: TokenDigest,
    /// Invalid attempts retained across resends.
    pub attempts: u32,
    /// Maximum invalid attempts accepted.
    pub max_attempts: u32,
    /// Challenge expiration.
    pub expires_at: DateTime<Utc>,
    /// Initial challenge creation time.
    pub created_at: DateTime<Utc>,
}

/// Result of loading email OTP state without exposing the code digest.
#[derive(Debug, Clone)]
pub enum EmailOtpLookup {
    /// Challenge is active.
    Active(StoredEmailOtpChallenge),
    /// No matching challenge exists.
    Invalid,
    /// Challenge expired.
    Expired,
    /// Invalid attempts reached the configured limit.
    RateLimited,
    /// Challenge was already consumed.
    Reused,
}

/// Atomic email OTP completion command.
#[derive(Debug, Clone)]
pub struct CompleteEmailOtp {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Normalized email key.
    pub normalized_email: String,
    /// Keyed digest of the presented code.
    pub presented_digest: TokenDigest,
    /// New verified passwordless user, only for sign-up mode.
    pub new_user: Option<User>,
    /// Session and bearer-token digests to create on success.
    pub session: CreateSession,
    /// Optional passwordless-registration event.
    pub registration_event: Option<AuthEvent>,
    /// Consumes a matching code without creating a session or mutating the user.
    ///
    /// Used when email OTP must not authenticate, such as an enrolled TOTP factor.
    /// A match and a mismatch both surface as [`EmailOtpCompletionOutcome::Invalid`].
    pub consume_without_session: bool,
    /// Current transition time.
    pub now: DateTime<Utc>,
}

/// Atomic result of completing an email OTP challenge.
#[derive(Debug, Clone)]
pub enum EmailOtpCompletionOutcome {
    /// User and session were committed together.
    Completed {
        /// Existing or newly created user.
        user: User,
        /// Persisted session.
        session: Box<Session>,
    },
    /// Code or challenge context was invalid.
    Invalid,
    /// Challenge expired.
    Expired,
    /// Invalid attempts reached the configured limit.
    RateLimited,
    /// Challenge was already consumed.
    Reused,
}

/// Optional storage seam for email OTP state and atomic completion.
#[async_trait]
pub trait EmailOtpStore: Send + Sync {
    /// Replaces the code while retaining invalid attempts across active resends.
    async fn replace_email_otp(
        &self,
        challenge: StoredEmailOtpChallenge,
        event: AuthEvent,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError>;

    /// Loads active state for server-side orchestration.
    async fn load_email_otp(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        now: DateTime<Utc>,
    ) -> Result<EmailOtpLookup, AuthError>;

    /// Verifies, consumes, optionally creates a user, and creates a session atomically.
    ///
    /// When the stored account was not verified yet, the code is the first
    /// proof of the mailbox, and what was there may belong to someone else.
    /// The same transaction, before the new session, removes the password
    /// (raising its revision), revokes sessions, trusted devices and passkeys,
    /// and closes pending second-factor sign-ins, enrollments, passkey
    /// ceremonies, provider links and an unconfirmed email change.
    async fn complete_email_otp(
        &self,
        command: CompleteEmailOtp,
    ) -> Result<EmailOtpCompletionOutcome, AuthError>;
}

/// Active encrypted TOTP factor loaded by the core.
#[derive(Debug, Clone)]
pub struct StoredTotpFactor {
    /// Factor identifier bound into associated data.
    pub id: MfaFactorId,
    /// Owning realm.
    pub realm_id: RealmId,
    /// Owning user.
    pub user_id: UserId,
    /// Authenticated ciphertext containing the raw seed.
    pub sealed_seed: SealedSecret,
    /// Greatest accepted RFC 6238 counter.
    pub last_accepted_counter: Option<u64>,
    /// Factor creation time.
    pub created_at: DateTime<Utc>,
    /// Last factor mutation time.
    pub updated_at: DateTime<Utc>,
}

/// Encrypted pending TOTP enrollment.
#[derive(Debug, Clone)]
pub struct PendingTotpEnrollment {
    /// Enrollment identifier.
    pub id: MfaEnrollmentId,
    /// Owning realm.
    pub realm_id: RealmId,
    /// Owning user.
    pub user_id: UserId,
    /// Seed encrypted with enrollment-specific associated data.
    pub sealed_seed: SealedSecret,
    /// Whether confirmation replaces an active factor.
    pub replacing: bool,
    /// Invalid confirmation attempts.
    pub attempts: u32,
    /// Maximum allowed attempts.
    pub max_attempts: u32,
    /// Enrollment expiration.
    pub expires_at: DateTime<Utc>,
    /// Enrollment creation time.
    pub created_at: DateTime<Utc>,
}

/// Server-owned link between an MFA challenge and an authentication Flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaFlowBinding {
    /// Flow that owns this password-verified challenge.
    pub flow_id: AuthFlowId,
    /// Revision expected when the second factor is committed.
    pub expected_revision: u64,
}

/// Post-password login state persisted without a session.
#[derive(Debug, Clone)]
pub struct StoredMfaLoginChallenge {
    /// Digest of the opaque challenge token.
    pub digest: TokenDigest,
    /// Owning realm.
    pub realm_id: RealmId,
    /// User that passed password verification.
    pub user_id: UserId,
    /// Requested device metadata.
    pub device: DeviceContext,
    /// Requested session lifetime class.
    pub remember_me: bool,
    /// Invalid proof attempts.
    pub attempts: u32,
    /// Maximum allowed attempts.
    pub max_attempts: u32,
    /// Challenge expiration.
    pub expires_at: DateTime<Utc>,
    /// Challenge creation time.
    pub created_at: DateTime<Utc>,
    /// Optional durable Flow binding; absent for pre-Flow login paths.
    pub flow_binding: Option<MfaFlowBinding>,
}

/// Result of loading a pending MFA login.
#[derive(Debug, Clone)]
pub enum MfaChallengeLookup {
    /// Challenge and factor are active.
    Active {
        /// Pending login context.
        challenge: Box<StoredMfaLoginChallenge>,
        /// Current encrypted factor.
        factor: Box<StoredTotpFactor>,
        /// Password revision the challenge was issued for. A challenge is
        /// active only while it is the account's current one.
        password_revision: u64,
    },
    /// Challenge is unknown or no factor remains active.
    Invalid,
    /// Challenge expired.
    Expired,
    /// Challenge exceeded its attempt limit.
    RateLimited,
}

/// The login stage's finding under `require_change`: the access a breached
/// password opened ends. See [`SessionStore::revoke_compromised_password_access`].
#[derive(Debug, Clone)]
pub struct RevokeCompromisedPasswordAccess {
    /// Realm of the account.
    pub realm_id: RealmId,
    /// Account whose password was found breached.
    pub user_id: UserId,
    /// Password revision that was looked up. Nothing ends when the account's
    /// revision is another one: the access then belongs to a newer password.
    pub revision: u64,
    /// Revocation time.
    pub now: DateTime<Utc>,
    /// `SessionsRevoked` record, written only when a session was revoked.
    pub audit: AuditRecord,
}

/// What [`SessionStore::revoke_compromised_password_access`] ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevokedAccess {
    /// Sessions revoked.
    pub sessions: u64,
    /// Pending second-factor sign-in challenges consumed.
    pub challenges: u64,
}

/// Proof already cryptographically checked by the core.
#[derive(Debug, Clone, Copy)]
pub enum VerifiedMfaProof {
    /// Fresh TOTP counter for the specified factor.
    Totp {
        /// Factor whose seed produced the code.
        factor_id: MfaFactorId,
        /// Fresh counter that must be stored atomically.
        counter: u64,
    },
    /// Digest of a normalized recovery code.
    RecoveryCode(TokenDigest),
}

/// A factor-management proof committed with the requested mutation.
#[derive(Debug, Clone)]
pub enum VerifiedManagementProof {
    /// TOTP proof bound to the factor and counter verified by the core.
    Totp {
        /// Factor whose seed produced the code.
        factor_id: MfaFactorId,
        /// Fresh counter to persist with the management action.
        counter: u64,
    },
    /// Recovery code and its audit event, committed only with the mutation.
    RecoveryCode {
        /// Digest of the normalized one-time recovery code.
        digest: TokenDigest,
        /// Audit event written only if the management action commits.
        used_event: AuthEvent,
    },
}

/// New trusted-device grant and first rotating token digest.
#[derive(Debug, Clone)]
pub struct CreateTrustedDevice {
    /// Public grant metadata.
    pub device: TrustedDevice,
    /// Digest of the raw token returned to the host.
    pub token_digest: TokenDigest,
}

/// Atomic trusted-device rotation and session creation command.
#[derive(Debug, Clone)]
pub struct RotateTrustedLogin {
    /// Owning realm.
    pub realm_id: RealmId,
    /// User that already passed password verification.
    pub user_id: UserId,
    /// Digest of the rotating token presented by the host.
    pub presented: TokenDigest,
    /// Digest replacing a successfully consumed token.
    pub replacement: TokenDigest,
    /// Session and bearer-token digests to insert on success.
    pub session: CreateSession,
    /// Current time used for all transition checks.
    pub now: DateTime<Utc>,
    /// Event persisted when a consumed token is replayed.
    pub replay_event: AuthEvent,
}

/// Atomic completion of a pending MFA login.
#[derive(Debug, Clone)]
pub struct CompleteMfaLogin {
    /// Digest of the presented challenge.
    pub challenge_digest: TokenDigest,
    /// Proof previously verified by the core.
    pub proof: VerifiedMfaProof,
    /// Session and bearer-token digests to insert.
    pub session: CreateSession,
    /// Optional new trusted-device grant.
    pub trusted_device: Option<CreateTrustedDevice>,
    /// Secret-free security events.
    pub events: Vec<AuthEvent>,
    /// Current time used for all transition checks.
    pub now: DateTime<Utc>,
}

/// Final MFA proof, session and Flow CAS committed as one unit.
#[derive(Debug, Clone)]
pub struct FlowBoundMfaCompletion {
    /// Mechanism-specific proof and resulting grant.
    pub completion: CompleteMfaLogin,
    /// Expected final `VerifySecondFactor` transition.
    pub flow: MutateAuthFlow,
    /// Optional sealed authentication result committed with proof consumption.
    pub receipt: Option<StoredFlowReceipt>,
}

impl FlowBoundMfaCompletion {
    /// Rejects cross-realm, partial-session and mismatched proof commands.
    pub fn validate(&self) -> Result<(), AuthError> {
        let completion = &self.completion;
        let session = &completion.session.session;
        let expected_method = match completion.proof {
            VerifiedMfaProof::Totp { .. } => AuthenticationMethod::PasswordTotp,
            VerifiedMfaProof::RecoveryCode(_) => AuthenticationMethod::PasswordRecoveryCode,
        };
        if self.flow.mutation != AuthFlowMutation::Advance(AuthFlowStepKind::VerifySecondFactor)
            || self.flow.realm_id != session.realm_id
            || self.flow.now != completion.now
            || session.authentication_method != expected_method
            || session.second_factor_verified_at != Some(completion.now)
            || session.created_at != completion.now
            || session.last_seen_at != completion.now
            || session.expires_at <= completion.now
            || session.revoked_at.is_some()
            || completion.session.access.expires_at <= completion.now
            || completion.session.access.expires_at > session.expires_at
            || completion.session.audit.realm_id != session.realm_id
            || completion.session.audit.subject_user_id != Some(session.user_id)
            || completion.session.audit.kind != AuthEventKind::LoginSucceeded
            || completion.session.audit.outcome != AuditOutcome::Succeeded
            || completion.session.audit.occurred_at != completion.now
            || completion.session.audit.published_event().is_none()
        {
            return Err(AuthError::invalid_input());
        }
        if let Some(receipt) = &self.receipt {
            receipt.validate()?;
            if receipt.realm_id != self.flow.realm_id
                || receipt.flow_id != self.flow.flow_id
                || receipt.operation != FlowReceiptOperation::MfaCompletion
                || receipt.grant != FlowReceiptGrant::Session(session.id)
                || receipt.created_at != self.flow.now
                || receipt.expires_at > completion.session.access.expires_at
                || receipt.expires_at > session.expires_at
                || completion.trusted_device.is_some()
            {
                return Err(AuthError::invalid_input());
            }
        }
        if let Some(trusted) = &completion.trusted_device {
            let device = &trusted.device;
            if device.realm_id != session.realm_id
                || device.user_id != session.user_id
                || device.device != session.device
                || device.created_at != completion.now
                || device.last_used_at != completion.now
                || device.expires_at <= completion.now
                || device.revoked_at.is_some()
            {
                return Err(AuthError::invalid_input());
            }
        }
        let recovery_used = matches!(completion.proof, VerifiedMfaProof::RecoveryCode(_));
        if completion
            .events
            .iter()
            .filter(|event| event.kind == AuthEventKind::RecoveryCodeUsed)
            .count()
            != usize::from(recovery_used)
            || completion
                .events
                .iter()
                .filter(|event| event.kind == AuthEventKind::TrustedDeviceCreated)
                .count()
                != usize::from(completion.trusted_device.is_some())
            || completion.events.iter().any(|event| {
                event.realm_id != session.realm_id
                    || event.user_id != session.user_id
                    || event.created_at != completion.now
                    || !matches!(
                        event.kind,
                        AuthEventKind::RecoveryCodeUsed | AuthEventKind::TrustedDeviceCreated
                    )
            })
        {
            return Err(AuthError::invalid_input());
        }
        Ok(())
    }

    /// Validates the loaded challenge and immutable Flow plan under one lock.
    pub fn validate_flow(
        &self,
        challenge: &StoredMfaLoginChallenge,
        flow: &AuthFlow,
    ) -> Result<(), AuthError> {
        self.validate()?;
        let session = &self.completion.session.session;
        let expected_method = match self.completion.proof {
            VerifiedMfaProof::Totp { .. } => SecondFactorMethod::Totp,
            VerifiedMfaProof::RecoveryCode(_) => SecondFactorMethod::RecoveryCode,
        };
        let snapshot = flow.snapshot();
        let index =
            usize::try_from(self.flow.expected_revision).map_err(|_| AuthError::invalid_input())?;
        if challenge.digest != self.completion.challenge_digest
            || challenge.realm_id != session.realm_id
            || challenge.user_id != session.user_id
            || challenge.device != session.device
            || challenge.flow_binding
                != Some(MfaFlowBinding {
                    flow_id: self.flow.flow_id,
                    expected_revision: self.flow.expected_revision,
                })
            || flow.realm_id() != self.flow.realm_id
            || flow.id() != self.flow.flow_id
            || flow.intent() != crate::AuthFlowIntent::SignIn
            || index == 0
            || snapshot.steps.len() != index.saturating_add(1)
            || !matches!(snapshot.steps.get(index - 1..),
                Some([AuthFlowStep::VerifyPrimary { methods: primary }, AuthFlowStep::VerifySecondFactor { methods: second }])
                    if primary.contains(&PrimaryAuthMethod::Password) && second.contains(&expected_method))
        {
            return Err(AuthError::invalid_input());
        }
        Ok(())
    }
}

/// Outcome of an atomic MFA completion.
#[derive(Debug, Clone)]
pub enum MfaCompletionOutcome {
    /// Session and optional trusted device were created.
    Completed {
        /// Persisted session state.
        session: Box<Session>,
        /// Persisted public trusted-device state.
        trusted_device: Option<Box<TrustedDevice>>,
    },
    /// Challenge, factor, counter, or recovery code was invalid.
    Invalid,
    /// Challenge expired.
    Expired,
    /// Challenge exceeded its attempt limit.
    RateLimited,
    /// Proof had already been consumed.
    Reused,
}

/// Atomic TOTP activation or replacement command.
#[derive(Debug, Clone)]
pub struct ActivateTotp {
    /// Pending enrollment being confirmed.
    pub enrollment_id: MfaEnrollmentId,
    /// New active factor.
    pub factor: StoredTotpFactor,
    /// Current session to retain and upgrade.
    pub current_session_id: SessionId,
    /// Digests of newly generated recovery codes.
    pub recovery_digests: Vec<TokenDigest>,
    /// Optional trusted-device grant for the current device.
    pub trusted_device: Option<CreateTrustedDevice>,
    /// Secret-free events persisted atomically.
    pub events: Vec<AuthEvent>,
    /// Current transition time.
    pub now: DateTime<Utc>,
}

/// Outcome of activating a factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaEnrollmentOutcome {
    /// Factor was activated or replaced.
    Activated,
    /// Enrollment was invalid or no longer current.
    Invalid,
    /// Enrollment expired.
    Expired,
    /// Enrollment exceeded its attempt limit.
    RateLimited,
    /// Counter was already consumed.
    Reused,
}

/// Result of rotating a trusted-device token and creating a session.
#[derive(Debug, Clone)]
pub enum TrustedLoginOutcome {
    /// Grant was valid, rotated, and a session was created.
    Authenticated {
        /// New session.
        session: Box<Session>,
        /// Rotated public grant.
        trusted_device: Box<TrustedDevice>,
    },
    /// Token is unknown, expired, revoked, or belongs elsewhere.
    Invalid,
    /// A consumed token was replayed and the grant was revoked.
    Reused,
}

/// Atomic credential replacement with session, credential and MFA guards.
pub struct ChangePassword {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Authenticated account.
    pub user_id: UserId,
    /// Session that must still be active at commit.
    pub session_id: SessionId,
    /// Password revision that was verified; compare-and-swap guard. A new seal
    /// or a rehash of the same password does not change it.
    pub expected_revision: u64,
    /// MFA configuration whose proof was checked.
    pub expected_factor_id: Option<MfaFactorId>,
    /// Replacement hash, as it is stored. Never log this command.
    pub new_password_hash: String,
    /// Trusted operation time.
    pub now: DateTime<Utc>,
    /// Secret-free event committed with the credential change.
    pub event: AuthEvent,
}

/// Compare-and-swap upgrade of a password representation after verification.
/// This is not a password change and must not revoke existing sessions.
/// Contains credential hashes: do not log or derive Debug for this command.
#[derive(Clone)]
pub struct RehashPassword {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Account whose password was verified.
    pub user_id: UserId,
    /// Exact PHC string verified by this login.
    pub expected_password_hash: String,
    /// Stronger representation of that same password.
    pub new_password_hash: String,
    /// Trusted operation time.
    pub now: DateTime<Utc>,
}

/// Identity persistence operations.
#[async_trait]
pub trait IdentityStore: Send + Sync {
    /// Loads a receipt by realm, Flow and operation. Adapters without the
    /// transactional receipt capability fail closed, never treating absence
    /// of support as a missing receipt.
    async fn find_flow_receipt(
        &self,
        _realm_id: RealmId,
        _flow_id: AuthFlowId,
        _operation: FlowReceiptOperation,
    ) -> Result<Option<StoredFlowReceipt>, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Removes only expired sealed results in bounded batches while retaining
    /// a durable Flow/operation tombstone. Hosts must call this from trusted
    /// maintenance code with a trusted clock; unsupported stores fail closed.
    async fn redact_expired_flow_receipts(
        &self,
        _now: DateTime<Utc>,
        _limit: u32,
    ) -> Result<u32, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Loads the immutable plan and current state for a receipt-bearing MFA
    /// challenge. A store without this capability fails closed.
    async fn find_receipt_auth_flow(
        &self,
        _realm_id: RealmId,
        _flow_id: AuthFlowId,
    ) -> Result<Option<AuthFlow>, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Reads identity/hash/revision atomically. Never load revision after verifying
    /// a separately read hash. Adapters without this capability fail closed.
    async fn find_password_user_by_email(
        &self,
        _realm_id: RealmId,
        _normalized_email: &str,
    ) -> Result<Option<StoredPasswordUser>, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Checks owner, revision and current factor, then issues the grant under
    /// one mutex/transaction. Stale proof returns InvalidCredentials with no
    /// mutation. There must be no fallback to an unguarded persistence method.
    async fn commit_password_login(
        &self,
        _guard: PasswordLoginGuard,
        _grant: PasswordLoginGrant,
    ) -> Result<PasswordLoginCommit, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Commits a password-only session, audit and final Flow CAS in one
    /// transaction. Adapters without this capability fail closed.
    async fn commit_flow_password_login(
        &self,
        _command: FlowBoundPasswordLogin,
    ) -> Result<AuthFlow, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Advances the password step and persists its Flow-bound MFA challenge
    /// under one transaction. Adapters without this capability fail closed.
    async fn commit_flow_password_challenge(
        &self,
        _command: FlowBoundPasswordChallenge,
    ) -> Result<AuthFlow, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Creates a user, challenge, and event atomically.
    async fn create_user(&self, command: CreateUser) -> Result<(), AuthError>;
    /// Finds a user by normalized email inside one realm.
    async fn find_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<StoredUser>, AuthError>;
    /// Finds a user by identifier inside one realm.
    async fn find_user_by_id(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredUser>, AuthError>;
    /// Legacy unconditional write, retained for adapter source compatibility.
    /// Never use for login rehash: it can overwrite a concurrent password change.
    /// It stores what it is given, so a host that seals passwords must not call it.
    async fn update_password_hash(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        password_hash: String,
        updated_at: DateTime<Utc>,
    ) -> Result<(), AuthError>;
    /// Rehashes only when the stored credential still equals the verified PHC.
    /// Compare and write must share one statement/transaction/mutex. A stale or
    /// absent account returns false without writing. Older adapters fail closed;
    /// never fall back to the legacy unconditional write.
    async fn rehash_password(&self, _command: RehashPassword) -> Result<bool, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Atomically replaces an unchanged credential, revokes sessions, trusted
    /// devices and outstanding reset challenges, and closes an unconfirmed
    /// email change; undo links stay. Older adapters fail closed.
    async fn change_password(&self, _command: ChangePassword) -> Result<bool, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Reads whether an account is disabled or scheduled for deletion.
    /// `None` when the account does not exist.
    async fn account_status(
        &self,
        _realm_id: RealmId,
        _user_id: UserId,
    ) -> Result<Option<AccountStatus>, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// In one transaction: marks the account disabled (keeping the first
    /// `disabled_at`), sets or clears the scheduled deletion, revokes every
    /// session, revokes trusted devices and deletes pending reset,
    /// verification, MFA, passkey, federated link and email change
    /// challenges. Credentials stay, so a block can be undone. Returns false
    /// when the account does not exist. Every store must also refuse to
    /// create a session, accept an access token or rotate a refresh token for
    /// a disabled account.
    async fn disable_account(&self, _command: DisableAccount) -> Result<bool, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Clears `disabled_at` and the scheduled deletion. Returns false when the
    /// account does not exist or is not disabled.
    async fn enable_account(&self, _command: EnableAccount) -> Result<bool, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Consumes an `AccountRestore` challenge and enables its account, but
    /// only while a deletion is still scheduled: a restore token never lifts
    /// an administrator's block. Stores without it fail closed.
    async fn restore_account(
        &self,
        _realm_id: RealmId,
        _digest: TokenDigest,
        _now: DateTime<Utc>,
        _event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Lists disabled accounts whose deletion is due at `now`.
    async fn due_account_deletions(
        &self,
        _now: DateTime<Utc>,
        _limit: u32,
    ) -> Result<Vec<(RealmId, UserId)>, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Deletes a disabled account whose deletion is due, with everything that
    /// cascades from it. Clears the metadata of its audit rows and the payload
    /// of its outbox events, then records `event`. Returns false,
    /// changing nothing, when the account is gone, enabled or not yet due.
    async fn delete_account(&self, _command: DeleteAccount) -> Result<bool, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Stores an email change confirmation, replacing any earlier unused
    /// confirmation of the account. The session that asked for it must still
    /// be active under the account's lock: a new password revokes it.
    async fn replace_email_change(
        &self,
        _realm_id: RealmId,
        _session_id: SessionId,
        _challenge: EmailChangeChallenge,
        _event: AuthEvent,
    ) -> Result<(), AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// See [`CompleteEmailChange`].
    async fn complete_email_change(
        &self,
        _command: CompleteEmailChange,
    ) -> Result<EmailChangeOutcome, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Sets the password only when the account has none, bumping the password
    /// revision. Returns false when it already has one or does not exist.
    async fn set_initial_password(&self, _command: SetInitialPassword) -> Result<bool, AuthError> {
        Err(AuthError::storage_unavailable())
    }

    /// The next `limit` accounts of the realm that have a password, by id and
    /// after `after`, each with its stored hash. The default is for stores
    /// whose host uses no root key: `reseal_passwords` reads them with one.
    async fn password_hashes(
        &self,
        _realm_id: RealmId,
        _after: Option<UserId>,
        _limit: u32,
    ) -> Result<Vec<(UserId, String)>, AuthError> {
        Err(AuthError::storage_unavailable())
    }
}

/// Session and bearer-token persistence operations.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Persists a session, access token, and refresh token atomically.
    async fn create_session(&self, command: CreateSession) -> Result<(), AuthError>;
    /// Resolves an access digest to its active session and user in one read.
    ///
    /// Refuses expired, revoked and idle sessions and disabled users. Writes
    /// `last_seen_at = check.now` only when [`SessionCheck::touches`] the
    /// stored value: older than `check.touch_before`, or more than
    /// [`MAX_CLOCK_SKEW`] ahead of `check.now`. The returned session carries
    /// the value now stored.
    async fn authenticate_access(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        check: SessionCheck,
    ) -> Result<Option<AccessValidation>, AuthError>;
    /// Finds the session an access digest belongs to even after the token
    /// expired, for logout only. Returns the owner and session id when the
    /// session is neither revoked nor past `now`, whatever the token's own
    /// expiry, the idle timeout or the user's status; `None` for an unknown
    /// digest or one of another realm.
    ///
    /// The default returns `None`: an adapter that does not implement it
    /// keeps the 0.8 behavior, where an expired token cannot log out.
    async fn find_access_session(
        &self,
        _realm_id: RealmId,
        _digest: TokenDigest,
        _now: DateTime<Utc>,
    ) -> Result<Option<(UserId, SessionId)>, AuthError> {
        Ok(None)
    }
    /// Checks whether a sealed Flow receipt still contains the active refresh
    /// token for its session. This check has no rotation or replay side effect;
    /// unsupported adapters must not re-emit a potentially consumed token.
    async fn is_flow_receipt_refresh_active(
        &self,
        _realm_id: RealmId,
        _session_id: SessionId,
        _digest: TokenDigest,
        _now: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Rotates a refresh token and issues an access token atomically.
    ///
    /// Locks the session before its tokens (see `docs/adr/0019-lock-order.md`).
    /// An idle session is `Expired`; a disabled user is `Revoked`.
    async fn rotate_refresh(&self, command: RotateRefresh) -> Result<RefreshRotation, AuthError>;
    /// Revokes one session owned by a user.
    async fn revoke_session(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError>;
    /// Revokes every active session owned by a user, except `keep`.
    async fn revoke_all_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        keep: Option<SessionId>,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<u64, AuthError>;
    /// Ends what a password found breached opened, in one transaction that
    /// follows the lock order of `docs/adr/0019-lock-order.md`: locks the
    /// account, and only while its password revision is still
    /// `command.revision`, revokes every active session and consumes every
    /// pending second-factor sign-in challenge of the account. It also closes an
    /// unconfirmed email change, which is not counted. `command.audit`
    /// is written only when a session was revoked. A changed revision or a
    /// missing account changes nothing and returns zeroes.
    ///
    /// There is no default: the revision check and both writes must share
    /// one transaction, or a sign-in could slip between them.
    async fn revoke_compromised_password_access(
        &self,
        command: RevokeCompromisedPasswordAccess,
    ) -> Result<RevokedAccess, AuthError>;
    /// Lists sessions owned by a user.
    async fn list_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<Session>, AuthError>;
    /// Deletes, in batches, rows no request can use any more: sessions that
    /// ended before `command.before` (with their tokens), expired tokens and
    /// challenges, and idle attempt counters. Audit and outbox rows stay.
    /// Call it from trusted maintenance until the report is empty. Stores
    /// without it fail closed.
    async fn purge_expired(&self, _command: PurgeExpired) -> Result<PurgeReport, AuthError> {
        Err(AuthError::storage_unavailable())
    }
}

/// Email verification and password-reset challenge operations.
#[async_trait]
pub trait ChallengeStore: Send + Sync {
    /// Replaces an active challenge and records an event atomically.
    async fn replace_challenge(
        &self,
        realm_id: RealmId,
        challenge: OneTimeChallenge,
        event: AuthEvent,
    ) -> Result<(), AuthError>;
    /// Consumes a challenge and verifies the email atomically.
    async fn consume_email_verification(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<OneTimeOutcome, AuthError>;
    /// Atomically resets a password, closes pending password-MFA challenges,
    /// enrollments and an unconfirmed email change (undo links stay), revokes
    /// sessions/trusted devices, and records an event.
    /// Existing active factors and unused recovery codes must be preserved.
    async fn reset_password(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        new_password_hash: String,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError>;
    /// Reads, without consuming it, the user a live password-reset token
    /// belongs to: `None` when the token is unknown, used or expired at
    /// `now`.
    ///
    /// The core checks the new password against that account's email before
    /// [`Self::reset_password`], so a refused password leaves the token
    /// usable. It authorizes nothing: the reset validates the token again.
    async fn find_password_reset_owner(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError>;
}

/// The refusal of [`AuditStore::append_audit`]'s default: a store that
/// writes audit records only inside the request that caused them.
const APPEND_AUDIT_UNSUPPORTED: &str = "the store does not append audit records on their own";

pub(crate) const fn append_audit_unsupported() -> AuthError {
    AuthError::new(
        sdk_auth_error::ErrorCode::Misconfigured,
        APPEND_AUDIT_UNSUPPORTED,
        false,
    )
}

/// Whether `error` is [`AuditStore::append_audit`]'s default refusal.
pub(crate) fn is_append_audit_unsupported(error: &AuthError) -> bool {
    *error == append_audit_unsupported()
}

/// Why a breach source gave no answer. The SDK logs the reason with the
/// outage warning; it names no host, URL or underlying error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BreachUnavailable {
    /// The source's name did not resolve.
    Dns,
    /// The name resolved to an address the SDK refuses to reach.
    AddressRefused,
    /// No connection, or one that broke before the answer ended.
    Connect,
    /// An answer whose status was not `200`.
    Status,
    /// An answer out of shape: too large, empty or with a malformed line.
    Shape,
    /// No answer within the lookup's time.
    Timeout,
}

impl BreachUnavailable {
    /// `dns`, `address_refused`, `connect`, `status`, `shape` or `timeout`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::AddressRefused => "address_refused",
            Self::Connect => "connect",
            Self::Status => "status",
            Self::Shape => "shape",
            Self::Timeout => "timeout",
        }
    }
}

/// Looks a new password up in a corpus of breached passwords.
///
/// It receives the SHA-1 of the password exactly as received, never the
/// password. The core calls it after every local rule passed and before the
/// password reaches the hashing queue, on sign-up, set, change and reset.
#[async_trait]
pub trait PasswordBreachChecker: Send + Sync {
    /// Whether the corpus reports the password whose SHA-1 is `sha1`.
    async fn check(&self, sha1: &zeroize::Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable>;

    /// The host the lookups go to, for the startup log: a host name or
    /// address, never a URL with a path or credentials. `None` for a source
    /// that is not a remote host.
    fn source_host(&self) -> Option<&str> {
        None
    }
}

/// What a password mutation does when the breach source cannot answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BreachCheckMode {
    /// Accept the password. The outage is logged once per window and
    /// counted.
    #[default]
    Api,
    /// Refuse with the retryable `DEPENDENCY_UNAVAILABLE`.
    Strict,
}

impl BreachCheckMode {
    /// `api` or `strict`, as `SDK_AUTH_BREACH_CHECK` names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Strict => "strict",
        }
    }
}

/// Breach lookups one process runs at once. Past it the source is not asked:
/// [`BreachCheckMode::Api`] accepts the password as during an outage, and
/// [`BreachCheckMode::Strict`] refuses the request as busy (`POOL_EXHAUSTED`,
/// retryable). Either way the answer reaches everyone who asks while the
/// places are taken, not only whoever took them: `api` lets their breached
/// passwords through unchecked, and `strict` refuses them all. So no network
/// or account may take more than [`BREACH_LOOKUPS_PER_HOLDER`] of them.
pub const BREACH_LOOKUPS_IN_FLIGHT: usize = 32;

/// Breach lookups one holder runs at once, out of
/// [`BREACH_LOOKUPS_IN_FLIGHT`]. The holder is the request's network
/// fingerprint on sign-up and reset, and the account on change and set. Past
/// it that holder's request is `RATE_LIMITED`, in either mode, and the source
/// is not asked. A sign-up or reset without a network fingerprint has only
/// the shared ceiling.
pub const BREACH_LOOKUPS_PER_HOLDER: usize = 4;

/// Breach lookups since the service was built, by outcome.
///
/// Built only by the service: a field may be added in a minor release. Start
/// from [`Default`] to make one in a test.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BreachCheckCounts {
    /// The source answered and the password is not in it.
    pub clean: u64,
    /// The source reports the password.
    pub breached: u64,
    /// The source could not answer.
    pub unavailable: u64,
    /// Not looked up: [`BREACH_LOOKUPS_IN_FLIGHT`] were already running. A
    /// holder past [`BREACH_LOOKUPS_PER_HOLDER`] is counted in `limited`
    /// instead.
    pub busy: u64,
    /// Not looked up: the request's holder (its network, or its account)
    /// already ran [`BREACH_LOOKUPS_PER_HOLDER`] lookups, so the request was
    /// rate limited. Only new passwords have a holder: this stays 0 for the
    /// lookups after a sign-in. Nothing records which holder it was.
    pub limited: u64,
}

/// What a breach lookup said about an account's password after a correct
/// sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreachMark {
    /// The source does not report the password.
    Clean,
    /// The source reports the password: it must be replaced.
    Compromised,
}

/// The password a [`BreachMark`] is about: one account's password at one
/// revision. A new password (set, change, reset) has a new revision, so its
/// marks start empty; a rehash keeps the revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BreachMarkKey {
    /// Realm of the account.
    pub realm_id: RealmId,
    /// The account.
    pub user_id: UserId,
    /// [`StoredPasswordUser::revision`] of the password that was looked up.
    pub revision: u64,
}

/// Where the login stage keeps what it learned about each password, so a
/// password is looked up once per revision and recheck period, not at every
/// sign-in. Never holds a password or a hash.
#[async_trait]
pub trait BreachMarks: Send + Sync {
    /// The mark of `key`, if one is kept and has not expired at `now`.
    async fn get(
        &self,
        key: BreachMarkKey,
        now: DateTime<Utc>,
    ) -> Result<Option<BreachMark>, AuthError>;

    /// Keeps `mark` for `key` until `now + ttl`.
    async fn put(
        &self,
        key: BreachMarkKey,
        mark: BreachMark,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<(), AuthError>;
}

/// Authentication attempt throttling operations.
#[async_trait]
pub trait RateLimitStore: Send + Sync {
    /// Records a password attempt and returns the current decision atomically.
    async fn record_login_attempt(
        &self,
        realm_id: RealmId,
        subject: &str,
        network_hash: Option<&str>,
        now: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<AttemptDecision, AuthError>;
    /// Clears account-scoped password attempt state after success.
    async fn clear_login_attempts(&self, realm_id: RealmId, subject: &str)
    -> Result<(), AuthError>;
    /// Drops the network observation recorded for one successful proof.
    ///
    /// A correct password is not a failure. An active network block is left
    /// in place.
    async fn release_network_attempt(
        &self,
        realm_id: RealmId,
        network_hash: &str,
        attempted_at: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<(), AuthError>;

    /// Records one attempt on every key and returns the latest block.
    ///
    /// When any key is already blocked, nothing is recorded: a refused
    /// request must not spend the budget of the other keys. Native adapters
    /// do this atomically; the default records the keys one by one.
    async fn record_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let mut decision = AttemptDecision::Allowed;
        for key in keys {
            let recorded = self
                .record_login_attempt(realm_id, key.subject, None, now, key.policy)
                .await?;
            decision = decision.later(recorded);
        }
        Ok(decision)
    }

    /// Removes the attempt recorded at `attempted_at` from each key that is
    /// not blocked, because a correct proof is not a failure.
    ///
    /// The default keeps the observation, which is stricter but safe.
    async fn release_attempts(
        &self,
        _realm_id: RealmId,
        _keys: &[AttemptKey<'_>],
        _attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        Ok(())
    }

    /// After a correct password: releases `release` like
    /// [`Self::release_attempts`] and deletes the `clear` subjects. A subject
    /// in both lists is only cleared. Native adapters do it in one round trip.
    async fn settle_attempts(
        &self,
        realm_id: RealmId,
        release: &[AttemptKey<'_>],
        clear: &[&str],
        attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let release: Vec<AttemptKey<'_>> = release
            .iter()
            .filter(|key| !clear.contains(&key.subject))
            .copied()
            .collect();
        if !release.is_empty() {
            self.release_attempts(realm_id, &release, attempted_at)
                .await?;
        }
        for subject in clear {
            self.clear_login_attempts(realm_id, subject).await?;
        }
        Ok(())
    }
}

/// Durable secret-free event operations.
#[async_trait]
pub trait EventStore: Send + Sync {
    /// Returns undelivered events in creation order.
    async fn pending_events(&self, limit: u32) -> Result<Vec<AuthEvent>, AuthError>;
    /// Marks one event delivered idempotently.
    async fn acknowledge_event(
        &self,
        event_id: EventId,
        delivered_at: DateTime<Utc>,
    ) -> Result<bool, AuthError>;
}

/// Request for atomically leasing a bounded batch of outbox events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimEventsRequest {
    /// Stable identifier of the trusted dispatcher instance.
    pub consumer_id: String,
    /// Maximum number of events to claim.
    pub limit: u32,
    /// Time after which unacknowledged events become claimable again.
    pub lease_duration: Duration,
}

/// Outbox event protected by a time-bounded delivery lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedEvent {
    /// Secret-free domain event to deliver.
    pub event: AuthEvent,
    /// Claim required to acknowledge this event.
    pub claim_id: OutboxClaimId,
    /// Instant after which another consumer may reclaim the event.
    pub lease_expires_at: DateTime<Utc>,
}

/// Concurrent outbox delivery operations with at-least-once semantics.
#[async_trait]
pub trait LeasedEventStore: EventStore + Send + Sync {
    /// Atomically claims currently available events in creation order.
    async fn claim_events(
        &self,
        request: ClaimEventsRequest,
        claim_id: OutboxClaimId,
        now: DateTime<Utc>,
    ) -> Result<Vec<ClaimedEvent>, AuthError>;

    /// Acknowledges one event only when the supplied claim is active.
    async fn acknowledge_claim(
        &self,
        event_id: EventId,
        claim_id: OutboxClaimId,
        delivered_at: DateTime<Utc>,
    ) -> Result<bool, AuthError>;

    /// Releases every undelivered event owned by one claim.
    async fn release_claim(&self, claim_id: OutboxClaimId) -> Result<u64, AuthError>;
}

/// Append-only security-audit persistence operations.
#[async_trait]
pub trait AuditStore: Send + Sync {
    /// Lists one realm's records in reverse chronological order.
    async fn list_audit_records(
        &self,
        realm_id: RealmId,
        before: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError>;

    /// Lists the records about one user, as subject or as actor, newest
    /// first. Used by the account data export; a store without it refuses.
    async fn list_user_audit_records(
        &self,
        _realm_id: RealmId,
        _user_id: UserId,
        _before: Option<DateTime<Utc>>,
        _limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        Err(AuthError::storage_unavailable())
    }

    /// Writes one record and, for a [published](AuditRecord::published) one,
    /// its outbox event, in one transaction of its own. For what the SDK
    /// learns after the request that caused it, such as a breached password
    /// found after a sign-in. A store without it refuses with
    /// `MISCONFIGURED`, and the SDK only logs, once per process, that such
    /// findings go unrecorded.
    async fn append_audit(&self, _audit: AuditRecord) -> Result<(), AuthError> {
        Err(append_audit_unsupported())
    }
}

/// Atomicity guarantees required from a composed persistence adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitOfWorkCapabilities {
    /// State, audit and outbox are committed or rolled back together for
    /// every journaled mutation command.
    pub atomic_journal: bool,
    /// A failed journal write rolls back the associated state transition.
    pub rollback_on_journal_failure: bool,
}

impl UnitOfWorkCapabilities {
    /// Capabilities required by the SDK composition root.
    pub const REQUIRED: Self = Self {
        atomic_journal: true,
        rollback_on_journal_failure: true,
    };
}

/// Explicit unit-of-work contract acknowledged by persistence adapters.
///
/// Every journaled mutation must commit domain state and its [`AuditRecord`]
/// and optional [`AuthEvent`] in one atomic section. Implementations must
/// return only after commit or full rollback.
pub trait UnitOfWorkStore: Send + Sync {
    /// Declares the adapter's transaction guarantees for composition checks.
    fn unit_of_work_capabilities(&self) -> UnitOfWorkCapabilities;
}

/// Check value of one generation of the root key, as the store recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyCheck {
    /// Generation of the root key.
    pub generation: Generation,
    /// Check value ([`sdk_auth_crypto::RootKeyring::kcv`]). It recognizes the
    /// key and tells nothing about it.
    pub kcv: [u8; 16],
    /// When the operator last showed that a backup holds this generation.
    pub backup_verified_at: Option<DateTime<Utc>>,
}

/// Check values of the root key generations that have served this database.
///
/// They tell at start-up that the keyring belongs to another deployment or
/// that a generation number was used twice, before anything is sealed or
/// refused under the wrong key. See [`crate::check_root_keys`].
#[async_trait]
pub trait RootKeyStore: Send + Sync {
    /// Every recorded check value, by generation.
    async fn key_checks(&self) -> Result<Vec<KeyCheck>, AuthError>;

    /// Records the check value of a generation that starts to serve. One
    /// already recorded must stay as it is, also under concurrent calls.
    async fn record_key_check(
        &self,
        generation: Generation,
        kcv: [u8; 16],
        now: DateTime<Utc>,
    ) -> Result<(), AuthError>;

    /// Whether any account of any realm has a stored password hash that
    /// starts with `prefix`.
    async fn has_password_prefix(&self, prefix: &str) -> Result<bool, AuthError>;

    /// Sets [`KeyCheck::backup_verified_at`] of a recorded generation.
    async fn mark_key_backup(
        &self,
        generation: Generation,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError>;
}

/// MFA enrollment, proof-consumption, and trusted-device operations.
#[async_trait]
pub trait MfaStore: Send + Sync {
    /// Returns the active factor for a user.
    async fn find_totp_factor(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredTotpFactor>, AuthError>;
    /// Replaces the user's pending enrollment.
    async fn replace_totp_enrollment(
        &self,
        enrollment: PendingTotpEnrollment,
    ) -> Result<(), AuthError>;
    /// Returns a pending enrollment owned by the user.
    async fn find_totp_enrollment(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        enrollment_id: MfaEnrollmentId,
    ) -> Result<Option<PendingTotpEnrollment>, AuthError>;
    /// Records an invalid enrollment code and returns the new decision.
    async fn record_totp_enrollment_failure(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        enrollment_id: MfaEnrollmentId,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError>;
    /// Activates or replaces TOTP atomically.
    async fn activate_totp(&self, command: ActivateTotp)
    -> Result<MfaEnrollmentOutcome, AuthError>;
    /// Persists a post-password login challenge.
    async fn create_mfa_login_challenge(
        &self,
        challenge: StoredMfaLoginChallenge,
    ) -> Result<(), AuthError>;
    /// Loads a challenge and current factor without creating a session.
    async fn load_mfa_login_challenge(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<MfaChallengeLookup, AuthError>;
    /// Records an invalid second-factor proof.
    async fn record_mfa_login_failure(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError>;
    /// Consumes a proof and creates the resulting session atomically.
    async fn complete_mfa_login(
        &self,
        command: CompleteMfaLogin,
    ) -> Result<MfaCompletionOutcome, AuthError>;
    /// Completes a Flow-bound MFA proof and session under one transaction.
    /// Adapters without this capability fail closed.
    async fn complete_flow_mfa_login(
        &self,
        _command: FlowBoundMfaCompletion,
    ) -> Result<MfaCompletionOutcome, AuthError> {
        Err(AuthError::storage_unavailable())
    }
    /// Rotates a trusted token and creates a session atomically.
    async fn rotate_trusted_and_create_session(
        &self,
        command: RotateTrustedLogin,
    ) -> Result<TrustedLoginOutcome, AuthError>;
    /// Atomically accepts a fresh TOTP counter for factor management.
    async fn accept_management_totp(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        factor_id: MfaFactorId,
        counter: u64,
    ) -> Result<bool, AuthError>;
    /// Atomically consumes a recovery code for factor management.
    async fn consume_management_recovery(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        digest: TokenDigest,
        event: AuthEvent,
    ) -> Result<bool, AuthError>;
    /// Replaces all recovery-code digests atomically.
    async fn replace_recovery_codes(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        proof: VerifiedManagementProof,
        digests: Vec<TokenDigest>,
        event: AuthEvent,
    ) -> Result<(), AuthError>;
    /// Disables MFA and revokes all authentication state atomically.
    async fn disable_mfa(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        proof: VerifiedManagementProof,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError>;
    /// Returns the owner of an active, unconsumed trusted-device token
    /// without consuming it.
    ///
    /// Used only to decide which throttling keys apply before the password is
    /// checked. The default reports no owner, which keeps every key active.
    async fn trusted_device_owner(
        &self,
        _realm_id: RealmId,
        _digest: TokenDigest,
        _now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        Ok(None)
    }
    /// Lists trusted-device grants owned by a user.
    async fn list_trusted_devices(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<TrustedDevice>, AuthError>;
    /// Revokes one owned trusted-device grant.
    async fn revoke_trusted_device(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        trusted_device_id: TrustedDeviceId,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError>;
    /// Returns factors encrypted with a non-active vault key, in the order of
    /// their identifiers, starting after `after`.
    async fn factors_needing_rewrap(
        &self,
        realm_id: RealmId,
        active_key_id: &str,
        after: Option<MfaFactorId>,
        limit: u32,
    ) -> Result<Vec<StoredTotpFactor>, AuthError>;
    /// Replaces one factor ciphertext if its expected key still matches.
    ///
    /// Only the sealed seed and `updated_at` are written. The stored
    /// `last_accepted_counter` stays: a sign-in may have moved it since the
    /// factor was read, and taking it back would accept a used code again.
    async fn update_rewrapped_factor(
        &self,
        factor: StoredTotpFactor,
        expected_key_id: &str,
    ) -> Result<bool, AuthError>;
}

/// Composite object-safe port used by [`crate::AuthService`].
pub trait AuthStore:
    IdentityStore + SessionStore + ChallengeStore + RateLimitStore + EventStore + MfaStore
{
}

impl<T> AuthStore for T where
    T: IdentityStore + SessionStore + ChallengeStore + RateLimitStore + EventStore + MfaStore
{
}

/// Creates a bounded device context suitable for persistence.
pub(crate) fn validate_device(
    mut device: DeviceContext,
    max_name_chars: usize,
    max_metadata_bytes: usize,
) -> Result<DeviceContext, AuthError> {
    if device
        .name
        .as_ref()
        .is_some_and(|value| value.chars().count() > max_name_chars)
        || device
            .network_hash
            .as_ref()
            .is_some_and(|value| value.len() > max_metadata_bytes)
        || device
            .user_agent
            .as_ref()
            .is_some_and(|value| value.len() > max_metadata_bytes)
    {
        return Err(AuthError::invalid_input());
    }
    device.name = device
        .name
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    Ok(device)
}
