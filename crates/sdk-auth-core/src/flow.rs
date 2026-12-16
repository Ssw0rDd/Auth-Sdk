//! Secret-free state machine shared by interactive authentication flows.

use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicI64, AtomicU64, Ordering},
};
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{AuthFlowId, RealmId};
use serde::{Deserialize, Serialize};

use crate::{
    SecondFactorMethod,
    ports::{AuthFlowMutation, AuthFlowStore, Clock, MAX_CLOCK_SKEW, MutateAuthFlow},
};

const MAX_FLOW_STEPS: usize = 16;
const MAX_PRIMARY_METHODS: usize = 8;
const MAX_PROVIDER_ID_BYTES: usize = 32;
const MAX_POLICY_VERSION_BYTES: usize = 64;

/// User-visible intent that owns one authentication flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthFlowIntent {
    /// Authenticate an existing account.
    SignIn,
    /// Create and verify a new account.
    SignUp,
    /// Recover access to an existing account.
    Recover,
    /// Attach an external identity to an authenticated account.
    LinkIdentity,
    /// Establish fresh proof for account management.
    Reauthenticate,
    /// Increase assurance before a protected operation.
    StepUp,
}

/// Primary strategies that a presentation layer may offer for one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
#[non_exhaustive]
pub enum PrimaryAuthMethod {
    /// Locally verified password.
    Password,
    /// Single-use code delivered to a verified email channel.
    EmailOtp,
    /// WebAuthn passkey ceremony.
    Passkey,
    /// External OAuth or OpenID Connect provider.
    Federated {
        /// Stable provider registry identifier.
        provider_id: String,
    },
}

/// Stable discriminant for ordering and completing flow steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthFlowStepKind {
    /// Collect the account identifier without asserting existence.
    Identify,
    /// Verify one configured primary method.
    VerifyPrimary,
    /// Verify control of an email address.
    VerifyEmail,
    /// Verify a configured second factor.
    VerifySecondFactor,
    /// Prove and attach one external identity.
    LinkIdentity,
    /// Collect application-required profile fields.
    CompleteProfile,
    /// Select an active organization context.
    SelectOrganization,
    /// Accept a versioned policy or terms document.
    AcceptTerms,
}

/// One ordered, secret-free requirement in an authentication flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
#[non_exhaustive]
pub enum AuthFlowStep {
    /// Collect the account identifier.
    Identify,
    /// Verify exactly one of the offered primary methods.
    VerifyPrimary {
        /// Allowed methods for this flow and account policy.
        methods: Vec<PrimaryAuthMethod>,
    },
    /// Verify control of the primary email channel.
    VerifyEmail,
    /// Verify exactly one configured second factor.
    VerifySecondFactor {
        /// Allowed second-factor methods.
        methods: Vec<SecondFactorMethod>,
    },
    /// Attach a specific provider identity after fresh proof.
    LinkIdentity {
        /// Stable provider registry identifier.
        provider_id: String,
    },
    /// Collect application-required profile information.
    CompleteProfile,
    /// Select the active organization for the new session.
    SelectOrganization,
    /// Accept an immutable policy version.
    AcceptTerms {
        /// Host-defined immutable policy version.
        policy_version: String,
    },
}

impl AuthFlowStep {
    /// Returns the stable discriminant used by compare-and-advance operations.
    #[must_use]
    pub const fn kind(&self) -> AuthFlowStepKind {
        match self {
            Self::Identify => AuthFlowStepKind::Identify,
            Self::VerifyPrimary { .. } => AuthFlowStepKind::VerifyPrimary,
            Self::VerifyEmail => AuthFlowStepKind::VerifyEmail,
            Self::VerifySecondFactor { .. } => AuthFlowStepKind::VerifySecondFactor,
            Self::LinkIdentity { .. } => AuthFlowStepKind::LinkIdentity,
            Self::CompleteProfile => AuthFlowStepKind::CompleteProfile,
            Self::SelectOrganization => AuthFlowStepKind::SelectOrganization,
            Self::AcceptTerms { .. } => AuthFlowStepKind::AcceptTerms,
        }
    }

    fn validate(&self) -> Result<(), AuthError> {
        match self {
            Self::VerifyPrimary { methods } => validate_primary_methods(methods),
            Self::VerifySecondFactor { methods } => {
                if methods.is_empty()
                    || methods.len() > 2
                    || (methods.len() == 2 && methods[0] == methods[1])
                {
                    return Err(AuthError::invalid_input());
                }
                Ok(())
            }
            Self::LinkIdentity { provider_id } => validate_provider_id(provider_id),
            Self::AcceptTerms { policy_version } => {
                validate_bounded_key(policy_version, MAX_POLICY_VERSION_BYTES)
            }
            Self::Identify
            | Self::VerifyEmail
            | Self::CompleteProfile
            | Self::SelectOrganization => Ok(()),
        }
    }
}

/// Lifecycle of a flow whose secrets remain in mechanism-specific stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthFlowStatus {
    /// A current step remains to be completed.
    Pending,
    /// Every required step completed exactly once.
    Completed,
    /// The caller explicitly abandoned the flow.
    Cancelled,
}

/// Ordered authentication state with optimistic concurrency and terminal replay protection.
#[derive(Debug, Clone)]
pub struct AuthFlow {
    id: AuthFlowId,
    realm_id: RealmId,
    intent: AuthFlowIntent,
    steps: Vec<AuthFlowStep>,
    completed_steps: usize,
    revision: u64,
    status: AuthFlowStatus,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

/// Persistence-safe representation validated by [`AuthFlow::restore`].
///
/// Adapters may serialize this structure, but must reconstruct the domain value
/// through [`AuthFlow::restore`] so corrupt or manually edited rows fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFlowSnapshot {
    /// Stable flow identifier.
    pub id: AuthFlowId,
    /// Owning realm.
    pub realm_id: RealmId,
    /// User-visible intent.
    pub intent: AuthFlowIntent,
    /// Immutable ordered plan.
    pub steps: Vec<AuthFlowStep>,
    /// Number of ordered steps already completed.
    pub completed_steps: usize,
    /// Optimistic concurrency revision.
    pub revision: u64,
    /// Pending or terminal lifecycle state.
    pub status: AuthFlowStatus,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Last successful transition time.
    pub updated_at: DateTime<Utc>,
    /// Absolute expiration.
    pub expires_at: DateTime<Utc>,
}

/// Starts one server-owned authentication flow.
#[derive(Debug, Clone)]
pub struct StartAuthFlow {
    /// Realm that owns the flow.
    pub realm_id: RealmId,
    /// User-visible intent.
    pub intent: AuthFlowIntent,
    /// Immutable ordered requirements selected by host policy.
    pub steps: Vec<AuthFlowStep>,
}

/// Completes the current step after its dedicated mechanism verifies proof.
#[derive(Debug, Clone, Copy)]
pub struct AdvanceAuthFlow {
    /// Realm that owns the flow.
    pub realm_id: RealmId,
    /// Flow being advanced.
    pub flow_id: AuthFlowId,
    /// Revision returned by the most recent read or transition.
    pub expected_revision: u64,
    /// Step that the caller just proved.
    pub expected_step: AuthFlowStepKind,
}

/// Cancels one pending flow with compare-and-swap semantics.
#[derive(Debug, Clone, Copy)]
pub struct CancelAuthFlow {
    /// Realm that owns the flow.
    pub realm_id: RealmId,
    /// Flow being cancelled.
    pub flow_id: AuthFlowId,
    /// Revision returned by the most recent read or transition.
    pub expected_revision: u64,
}

/// Application service for resumable, mechanism-neutral authentication state.
#[derive(Clone)]
pub struct AuthFlowService {
    store: Arc<dyn AuthFlowStore>,
    clock: Arc<dyn Clock>,
    ttl: Duration,
}

impl AuthFlowService {
    /// Creates a flow service with a positive, bounded lifetime.
    pub fn new(
        store: Arc<dyn AuthFlowStore>,
        clock: Arc<dyn Clock>,
        ttl: Duration,
    ) -> Result<Self, AuthError> {
        if ttl <= Duration::zero() || ttl > Duration::minutes(30) {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "authentication flow lifetime is outside supported bounds",
                false,
            ));
        }
        Ok(Self { store, clock, ttl })
    }

    /// Persists a new flow and returns its first safe presentation state.
    pub async fn start(&self, request: StartAuthFlow) -> Result<AuthFlow, AuthError> {
        let now = self.clock.now();
        let flow = AuthFlow::new(
            request.realm_id,
            request.intent,
            request.steps,
            now,
            now + self.ttl,
        )?;
        self.store.create_auth_flow(flow.clone()).await?;
        Ok(flow)
    }

    /// Loads a flow only from its owning realm.
    pub async fn find(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
    ) -> Result<Option<AuthFlow>, AuthError> {
        self.store.find_auth_flow(realm_id, flow_id).await
    }

    /// Advances the current step using one atomic compare-and-swap mutation.
    pub async fn advance(&self, request: AdvanceAuthFlow) -> Result<AuthFlow, AuthError> {
        let result = self
            .store
            .mutate_auth_flow(MutateAuthFlow {
                realm_id: request.realm_id,
                flow_id: request.flow_id,
                expected_revision: request.expected_revision,
                mutation: AuthFlowMutation::Advance(request.expected_step),
                now: self.clock.now(),
            })
            .await;
        warn_if_clock_behind(&result, FlowOperation::Advance, request.realm_id);
        result
    }

    /// Cancels one pending flow exactly once.
    pub async fn cancel(&self, request: CancelAuthFlow) -> Result<AuthFlow, AuthError> {
        let result = self
            .store
            .mutate_auth_flow(MutateAuthFlow {
                realm_id: request.realm_id,
                flow_id: request.flow_id,
                expected_revision: request.expected_revision,
                mutation: AuthFlowMutation::Cancel,
                now: self.clock.now(),
            })
            .await;
        warn_if_clock_behind(&result, FlowOperation::Cancel, request.realm_id);
        result
    }
}

impl AuthFlow {
    /// Creates a bounded immutable plan. Mechanism-specific proof is never stored here.
    pub fn new(
        realm_id: RealmId,
        intent: AuthFlowIntent,
        steps: Vec<AuthFlowStep>,
        created_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<Self, AuthError> {
        validate_plan(&steps, created_at, expires_at)?;
        Ok(Self {
            id: AuthFlowId::new(),
            realm_id,
            intent,
            steps,
            completed_steps: 0,
            revision: 0,
            status: AuthFlowStatus::Pending,
            created_at,
            updated_at: created_at,
            expires_at,
        })
    }

    /// Restores persisted state after revalidating every domain invariant.
    pub fn restore(snapshot: AuthFlowSnapshot) -> Result<Self, AuthError> {
        validate_plan(&snapshot.steps, snapshot.created_at, snapshot.expires_at)
            .map_err(|_| AuthError::schema_incompatible())?;
        if snapshot.completed_steps > snapshot.steps.len()
            || snapshot.updated_at < snapshot.created_at
            || snapshot.updated_at >= snapshot.expires_at
            || !valid_lifecycle(
                snapshot.status,
                snapshot.completed_steps,
                snapshot.steps.len(),
                snapshot.revision,
            )
        {
            return Err(AuthError::schema_incompatible());
        }
        Ok(Self {
            id: snapshot.id,
            realm_id: snapshot.realm_id,
            intent: snapshot.intent,
            steps: snapshot.steps,
            completed_steps: snapshot.completed_steps,
            revision: snapshot.revision,
            status: snapshot.status,
            created_at: snapshot.created_at,
            updated_at: snapshot.updated_at,
            expires_at: snapshot.expires_at,
        })
    }

    /// Returns a secret-free snapshot for persistence or trusted inspection.
    #[must_use]
    pub fn snapshot(&self) -> AuthFlowSnapshot {
        AuthFlowSnapshot {
            id: self.id,
            realm_id: self.realm_id,
            intent: self.intent,
            steps: self.steps.clone(),
            completed_steps: self.completed_steps,
            revision: self.revision,
            status: self.status,
            created_at: self.created_at,
            updated_at: self.updated_at,
            expires_at: self.expires_at,
        }
    }

    /// Returns the stable flow identifier.
    #[must_use]
    pub const fn id(&self) -> AuthFlowId {
        self.id
    }

    /// Returns the realm that owns every transition.
    #[must_use]
    pub const fn realm_id(&self) -> RealmId {
        self.realm_id
    }

    /// Returns the flow intent.
    #[must_use]
    pub const fn intent(&self) -> AuthFlowIntent {
        self.intent
    }

    /// Returns the optimistic concurrency revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the terminal or pending status.
    #[must_use]
    pub const fn status(&self) -> AuthFlowStatus {
        self.status
    }

    /// Returns the current step without exposing mechanism-specific secrets.
    #[must_use]
    pub fn current_step(&self) -> Option<&AuthFlowStep> {
        if self.status != AuthFlowStatus::Pending {
            return None;
        }
        self.steps.get(self.completed_steps)
    }

    /// Returns the number of successfully completed ordered steps.
    #[must_use]
    pub const fn completed_steps(&self) -> usize {
        self.completed_steps
    }

    /// Returns all remaining steps, including the current one.
    #[must_use]
    pub fn remaining_steps(&self) -> &[AuthFlowStep] {
        if self.status != AuthFlowStatus::Pending {
            return &[];
        }
        &self.steps[self.completed_steps..]
    }

    /// Returns the creation time.
    #[must_use]
    pub const fn created_at(&self) -> DateTime<Utc> {
        self.created_at
    }

    /// Returns the last successful transition time.
    #[must_use]
    pub const fn updated_at(&self) -> DateTime<Utc> {
        self.updated_at
    }

    /// Returns the absolute expiration time.
    #[must_use]
    pub const fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Advances the current step after its owning use case validates proof.
    ///
    /// `expected_revision` and `expected_step` are both required so a store can
    /// apply the same transition with compare-and-swap semantics.
    ///
    /// `now` comes from the clock of the node handling the request. Up to
    /// [`MAX_CLOCK_SKEW`] before the last transition, the flow keeps the later
    /// time; further behind, the transition fails with a retryable
    /// `DEPENDENCY_UNAVAILABLE` and the flow is unchanged.
    pub fn advance(
        &mut self,
        expected_revision: u64,
        expected_step: AuthFlowStepKind,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let at = self.validate_transition(expected_revision, now)?;
        if self.current_step().map(AuthFlowStep::kind) != Some(expected_step) {
            return Err(AuthError::invalid_input());
        }
        self.completed_steps = self
            .completed_steps
            .checked_add(1)
            .ok_or_else(AuthError::invalid_input)?;
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(AuthError::invalid_input)?;
        self.updated_at = at;
        if self.completed_steps == self.steps.len() {
            self.status = AuthFlowStatus::Completed;
        }
        Ok(())
    }

    /// Completes password proof, appending a secret-free second factor when the plan has only the primary step.
    ///
    /// A pre-planned second-factor step is left unchanged. The append and the
    /// primary advance share one revision so a store can persist both with one CAS.
    pub fn complete_password_primary(
        &mut self,
        expected_revision: u64,
        appended_methods: Option<&[SecondFactorMethod]>,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        self.validate_transition(expected_revision, now)?;
        let current_is_password = self.current_step().is_some_and(|step| {
            matches!(step, AuthFlowStep::VerifyPrimary { methods }
                if methods.contains(&PrimaryAuthMethod::Password))
        });
        if !current_is_password {
            return Err(AuthError::invalid_input());
        }
        let existing = self.steps.iter().find_map(|step| match step {
            AuthFlowStep::VerifySecondFactor { methods } => Some(methods.clone()),
            _ => None,
        });
        if let Some(methods) = appended_methods {
            let proposed = AuthFlowStep::VerifySecondFactor {
                methods: methods.to_vec(),
            };
            proposed.validate()?;
            match existing {
                Some(current) if current == methods => {}
                Some(_) => return Err(AuthError::invalid_input()),
                None => {
                    if self.completed_steps.saturating_add(1) != self.steps.len() {
                        return Err(AuthError::invalid_input());
                    }
                    self.steps.push(proposed);
                }
            }
        } else if existing.is_none() {
            return Err(AuthError::invalid_input());
        }
        self.advance(expected_revision, AuthFlowStepKind::VerifyPrimary, now)
    }

    /// Cancels a pending flow exactly once. `now` is judged as in [`Self::advance`].
    pub fn cancel(&mut self, expected_revision: u64, now: DateTime<Utc>) -> Result<(), AuthError> {
        let at = self.validate_transition(expected_revision, now)?;
        self.status = AuthFlowStatus::Cancelled;
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(AuthError::invalid_input)?;
        self.updated_at = at;
        Ok(())
    }

    /// Checks revision, status, expiry, then clock skew, in that order, and
    /// returns the time to record. Expiry is judged on the node's own `now`,
    /// with no tolerance. A node at most [`MAX_CLOCK_SKEW`] behind the last
    /// writer records the writer's time, so `updated_at` never goes back and,
    /// being before `expires_at`, never reaches it.
    fn validate_transition(
        &self,
        expected_revision: u64,
        now: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, AuthError> {
        if expected_revision != self.revision {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "authentication flow changed",
                true,
            ));
        }
        if self.status != AuthFlowStatus::Pending {
            return Err(AuthError::new(
                ErrorCode::TokenReused,
                "authentication flow is already complete",
                false,
            ));
        }
        if now >= self.expires_at {
            return Err(AuthError::new(
                ErrorCode::TokenExpired,
                "authentication flow expired",
                false,
            ));
        }
        let behind = self.updated_at - now;
        if behind > MAX_CLOCK_SKEW {
            CLOCK_BEHIND_WARNING
                .latest_skew_ms
                .store(behind.num_milliseconds(), Ordering::Relaxed);
            return Err(AuthError::new(
                ErrorCode::DependencyUnavailable,
                CLOCK_BEHIND,
                true,
            ));
        }
        Ok(now.max(self.updated_at))
    }
}

/// Message of the retryable error for a node too far behind the last writer.
/// Not `CONFLICT`: the HTTP adapters answer that with 401 and count it as a
/// rejected login, while `DEPENDENCY_UNAVAILABLE` is a 503.
const CLOCK_BEHIND: &str = "authentication flow clock is behind";

/// A flow transition named in the clock-behind warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowOperation {
    Advance,
    Cancel,
    Password,
    SecondFactor,
}

impl FlowOperation {
    const fn name(self) -> &'static str {
        match self {
            Self::Advance => "advance",
            Self::Cancel => "cancel",
            Self::Password => "password",
            Self::SecondFactor => "second_factor",
        }
    }
}

/// At most one clock-behind line per process per interval: anyone who reaches
/// a lagging node can trigger the refusal at will.
const CLOCK_BEHIND_WARN_INTERVAL_MS: i64 = 60_000;
const NEVER: i64 = i64::MIN;

/// One per process, shared by every realm: a line names the realm of the
/// refusal that got it out, while `skew_ms` is the latest refusal's in any
/// realm and `suppressed` counts the refusals of every realm since the last
/// line.
struct ClockBehindWarning {
    /// How far behind the latest refused transition was, in ms.
    latest_skew_ms: AtomicI64,
    /// When the last line went out, on [`process_millis`].
    last_emit_ms: AtomicI64,
    /// Refusals since then that got no line.
    suppressed: AtomicU64,
}

static CLOCK_BEHIND_WARNING: ClockBehindWarning = ClockBehindWarning::new();

impl ClockBehindWarning {
    const fn new() -> Self {
        Self {
            latest_skew_ms: AtomicI64::new(0),
            last_emit_ms: AtomicI64::new(NEVER),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Returns the refusals suppressed since the last line when one may go
    /// out at `now_ms`, and counts this one as suppressed otherwise.
    fn admit(&self, now_ms: i64) -> Option<u64> {
        let last = self.last_emit_ms.load(Ordering::Acquire);
        let due = last == NEVER || now_ms.saturating_sub(last) >= CLOCK_BEHIND_WARN_INTERVAL_MS;
        if due
            && self
                .last_emit_ms
                .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            Some(self.suppressed.swap(0, Ordering::AcqRel))
        } else {
            self.suppressed.fetch_add(1, Ordering::AcqRel);
            None
        }
    }
}

/// Milliseconds on a monotonic clock local to this process, so a wall clock
/// stepped back does not mute the warning.
fn process_millis() -> i64 {
    static START: OnceLock<Instant> = OnceLock::new();
    i64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(i64::MAX)
}

/// Logs that a flow transition met a clock too far behind the last writer.
///
/// Either node may be wrong: when one node runs fast, the flows it touched
/// are refused on every correct node, and the line goes out there. So it says
/// the clocks differ, not which one is off.
///
/// Called once the store has returned, so the line is never written under a
/// store lock. It carries time figures, the operation and the realm only:
/// never the flow, the user, the request or the error.
pub(crate) fn warn_if_clock_behind<T>(
    result: &Result<T, AuthError>,
    operation: FlowOperation,
    realm_id: RealmId,
) {
    let Err(error) = result else {
        return;
    };
    if error.code() != ErrorCode::DependencyUnavailable || error.message() != CLOCK_BEHIND {
        return;
    }
    let Some(suppressed) = CLOCK_BEHIND_WARNING.admit(process_millis()) else {
        return;
    };
    tracing::warn!(
        skew_ms = CLOCK_BEHIND_WARNING.latest_skew_ms.load(Ordering::Relaxed),
        tolerance_ms = MAX_CLOCK_SKEW.num_milliseconds(),
        operation = operation.name(),
        realm_id = %realm_id,
        suppressed,
        "authentication flow clock differs from the last writer"
    );
}

fn validate_plan(
    steps: &[AuthFlowStep],
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Result<(), AuthError> {
    if steps.is_empty() || steps.len() > MAX_FLOW_STEPS || expires_at <= created_at {
        return Err(AuthError::invalid_input());
    }
    for step in steps {
        step.validate()?;
    }
    for (index, step) in steps.iter().enumerate() {
        if steps[..index]
            .iter()
            .any(|existing| existing.kind() == step.kind())
        {
            return Err(AuthError::invalid_input());
        }
    }
    Ok(())
}

fn valid_lifecycle(
    status: AuthFlowStatus,
    completed_steps: usize,
    total_steps: usize,
    revision: u64,
) -> bool {
    let Ok(completed_revision) = u64::try_from(completed_steps) else {
        return false;
    };
    match status {
        AuthFlowStatus::Pending => completed_steps < total_steps && revision == completed_revision,
        AuthFlowStatus::Completed => {
            completed_steps == total_steps && revision == completed_revision
        }
        AuthFlowStatus::Cancelled => {
            completed_steps < total_steps && revision == completed_revision.saturating_add(1)
        }
    }
}

fn validate_primary_methods(methods: &[PrimaryAuthMethod]) -> Result<(), AuthError> {
    if methods.is_empty() || methods.len() > MAX_PRIMARY_METHODS {
        return Err(AuthError::invalid_input());
    }
    for (index, method) in methods.iter().enumerate() {
        if let PrimaryAuthMethod::Federated { provider_id } = method {
            validate_provider_id(provider_id)?;
        }
        if methods[..index].contains(method) {
            return Err(AuthError::invalid_input());
        }
    }
    Ok(())
}

fn validate_provider_id(value: &str) -> Result<(), AuthError> {
    if value.is_empty()
        || value.len() > MAX_PROVIDER_ID_BYTES
        || !value.as_bytes()[0].is_ascii_lowercase()
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
    {
        return Err(AuthError::invalid_input());
    }
    Ok(())
}

fn validate_bounded_key(value: &str, max_bytes: usize) -> Result<(), AuthError> {
    if value.is_empty()
        || value.len() > max_bytes
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(AuthError::invalid_input());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_in_flow() -> Result<AuthFlow, AuthError> {
        let created = DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_000);
        AuthFlow::new(
            RealmId::new(),
            AuthFlowIntent::SignIn,
            vec![AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            }],
            created,
            created + Duration::minutes(10),
        )
    }

    /// A flow of 1 to 4 steps that need no proof data.
    fn plain_flow(steps: usize) -> Result<AuthFlow, AuthError> {
        let created = DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_000);
        let plain = [
            AuthFlowStep::Identify,
            AuthFlowStep::VerifyEmail,
            AuthFlowStep::CompleteProfile,
            AuthFlowStep::SelectOrganization,
        ];
        AuthFlow::new(
            RealmId::new(),
            AuthFlowIntent::SignIn,
            plain
                .get(..steps)
                .ok_or_else(AuthError::invalid_input)?
                .to_vec(),
            created,
            created + Duration::minutes(10),
        )
    }

    fn refusal(result: &Result<(), AuthError>) -> Option<(ErrorCode, &str, bool)> {
        result
            .as_ref()
            .err()
            .map(|error| (error.code(), error.message(), error.retryable()))
    }

    const BEHIND: Option<(ErrorCode, &str, bool)> = Some((
        ErrorCode::DependencyUnavailable,
        "authentication flow clock is behind",
        true,
    ));

    #[test]
    fn a_node_within_the_skew_tolerance_keeps_the_later_time() -> Result<(), AuthError> {
        let mut flow = plain_flow(4)?;
        let created = flow.created_at();
        flow.advance(0, AuthFlowStepKind::Identify, created)?;
        assert_eq!((flow.revision(), flow.updated_at()), (1, created));

        let ahead = created + Duration::seconds(5);
        flow.advance(1, AuthFlowStepKind::VerifyEmail, ahead)?;
        flow.advance(
            2,
            AuthFlowStepKind::CompleteProfile,
            ahead - Duration::seconds(1),
        )?;
        assert_eq!(
            (flow.revision(), flow.completed_steps(), flow.updated_at()),
            (3, 3, ahead)
        );
        flow.advance(
            3,
            AuthFlowStepKind::SelectOrganization,
            ahead - MAX_CLOCK_SKEW,
        )?;
        assert_eq!(
            (flow.status(), flow.updated_at()),
            (AuthFlowStatus::Completed, ahead)
        );
        assert_eq!(
            AuthFlow::restore(flow.snapshot())?.snapshot(),
            flow.snapshot()
        );
        Ok(())
    }

    #[test]
    fn a_node_further_behind_fails_retryably_and_changes_nothing() -> Result<(), AuthError> {
        let mut flow = plain_flow(2)?;
        let ahead = flow.created_at() + Duration::seconds(30);
        flow.advance(0, AuthFlowStepKind::Identify, ahead)?;
        let before = flow.snapshot();
        for behind in [
            MAX_CLOCK_SKEW + Duration::milliseconds(1),
            Duration::seconds(3),
        ] {
            assert_eq!(
                refusal(&flow.advance(1, AuthFlowStepKind::VerifyEmail, ahead - behind)),
                BEHIND
            );
            assert_eq!(refusal(&flow.cancel(1, ahead - behind)), BEHIND);
            assert_eq!(flow.snapshot(), before);
        }
        Ok(())
    }

    #[test]
    fn revision_status_and_expiry_are_judged_before_the_skew() -> Result<(), AuthError> {
        let mut flow = plain_flow(2)?;
        let ahead = flow.created_at() + Duration::seconds(30);
        flow.advance(0, AuthFlowStepKind::Identify, ahead)?;
        let behind = ahead - Duration::seconds(3);
        assert_eq!(
            refusal(
                &flow
                    .clone()
                    .advance(0, AuthFlowStepKind::VerifyEmail, behind)
            )
            .map(|(code, _, _)| code),
            Some(ErrorCode::Conflict)
        );
        let mut cancelled = flow.clone();
        cancelled.cancel(1, ahead)?;
        assert_eq!(
            refusal(&cancelled.advance(2, AuthFlowStepKind::VerifyEmail, behind))
                .map(|(code, _, _)| code),
            Some(ErrorCode::TokenReused)
        );
        // Expiry is judged on the node's own clock, with no tolerance.
        assert_eq!(
            refusal(&flow.advance(1, AuthFlowStepKind::VerifyEmail, flow.expires_at())),
            Some((
                ErrorCode::TokenExpired,
                "authentication flow expired",
                false
            ))
        );
        Ok(())
    }

    #[test]
    fn a_clamp_near_expiry_stays_before_it() -> Result<(), AuthError> {
        let mut flow = plain_flow(2)?;
        let last = flow.expires_at() - Duration::milliseconds(1);
        flow.advance(0, AuthFlowStepKind::Identify, last)?;
        flow.advance(
            1,
            AuthFlowStepKind::VerifyEmail,
            last - Duration::seconds(1),
        )?;
        assert_eq!(flow.updated_at(), last);
        assert!(flow.updated_at() < flow.expires_at());
        assert_eq!(
            AuthFlow::restore(flow.snapshot())?.snapshot(),
            flow.snapshot()
        );
        Ok(())
    }

    #[test]
    fn cancel_on_a_node_behind_keeps_the_later_time() -> Result<(), AuthError> {
        let mut flow = plain_flow(2)?;
        let ahead = flow.created_at() + Duration::seconds(10);
        flow.advance(0, AuthFlowStepKind::Identify, ahead)?;
        flow.cancel(1, ahead - Duration::milliseconds(1_500))?;
        assert_eq!(
            (flow.status(), flow.revision(), flow.updated_at()),
            (AuthFlowStatus::Cancelled, 2, ahead)
        );
        assert_eq!(
            AuthFlow::restore(flow.snapshot())?.snapshot(),
            flow.snapshot()
        );
        Ok(())
    }

    #[test]
    fn chained_clamps_never_move_the_time_back() -> Result<(), AuthError> {
        let mut flow = plain_flow(3)?;
        let base = flow.created_at() + Duration::seconds(10);
        let node_a = base + Duration::milliseconds(1_500);
        flow.advance(0, AuthFlowStepKind::Identify, node_a)?;
        flow.advance(1, AuthFlowStepKind::VerifyEmail, base)?;
        assert_eq!(flow.updated_at(), node_a);
        flow.advance(2, AuthFlowStepKind::CompleteProfile, node_a)?;
        assert_eq!(
            (flow.status(), flow.updated_at()),
            (AuthFlowStatus::Completed, node_a)
        );
        assert_eq!(
            AuthFlow::restore(flow.snapshot())?.snapshot(),
            flow.snapshot()
        );
        Ok(())
    }

    #[test]
    fn the_clock_behind_warning_goes_out_once_an_interval() {
        let gate = ClockBehindWarning::new();
        assert_eq!(gate.admit(5), Some(0));
        for at in 6..105 {
            assert_eq!(gate.admit(at), None);
        }
        assert_eq!(gate.admit(4 + CLOCK_BEHIND_WARN_INTERVAL_MS), None);
        assert_eq!(gate.admit(5 + CLOCK_BEHIND_WARN_INTERVAL_MS), Some(100));
        assert_eq!(gate.admit(6 + CLOCK_BEHIND_WARN_INTERVAL_MS), None);
    }

    #[test]
    fn restore_rejects_corrupt_snapshots_and_mutated_json() -> Result<(), AuthError> {
        let flow = sign_in_flow()?;
        let snapshot = flow.snapshot();
        assert_eq!(AuthFlow::restore(snapshot.clone())?.snapshot(), snapshot);

        let mut completed = snapshot.clone();
        completed.completed_steps = snapshot.steps.len() + 1;
        assert!(AuthFlow::restore(completed).is_err());

        let mut early = snapshot.clone();
        early.updated_at = snapshot.created_at - Duration::seconds(1);
        assert!(AuthFlow::restore(early).is_err());

        let mut duplicate = snapshot.clone();
        duplicate.steps.push(AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        });
        assert!(AuthFlow::restore(duplicate).is_err());

        let raw = serde_json::to_string(&snapshot).map_err(|_| AuthError::invalid_input())?;
        let mut bytes = raw.into_bytes();
        for index in 0..bytes.len() {
            let original = bytes[index];
            bytes[index] ^= 0x20;
            if let Ok(text) = std::str::from_utf8(&bytes)
                && let Ok(parsed) = serde_json::from_str::<AuthFlowSnapshot>(text)
            {
                let _ = AuthFlow::restore(parsed);
            }
            bytes[index] = original;
        }
        Ok(())
    }
}
