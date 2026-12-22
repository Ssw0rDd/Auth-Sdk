//! Deterministic in-memory implementation of the authentication storage port.
//!
//! This adapter is process-local and intentionally non-durable. It implements
//! the same atomic contract as persistent adapters and is suitable for tests.
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth_authorization::{
    ApiKey, MAX_PERMISSIONS_PER_ROLE, MAX_ROLES_PER_PRINCIPAL, PermissionDefinition, PermissionKey,
    PrincipalId, Role, ServiceAccount,
};
use sdk_auth_core::{
    AccessValidation, AccountStatus, ActivateTotp, ApiKeyAuthentication, AttemptDecision,
    AttemptKey, AuditStore, AuthFlow, AuthFlowMutation, AuthFlowStore, BootstrapIam,
    ChallengeStore, ClaimEventsRequest, ClaimedEvent, CompleteEmailChange, CompleteEmailOtp,
    CompleteFederatedLink, CompleteMfaLogin, CompletePasskeyAuthentication,
    CompletePasskeyRegistration, CreateApiKey, CreatePermission, CreateRole, CreateServiceAccount,
    CreateSession, CreateTrustedDevice, CreateUser, DeleteAccount, DisableAccount,
    EmailChangeChallenge, EmailChangeKind, EmailChangeOutcome, EmailOtpCompletionOutcome,
    EmailOtpLookup, EmailOtpStore, EnableAccount, EventStore, FederatedIdentity,
    FederatedIdentityKey, FederatedLinkResolution, FederatedRegistrationResolution,
    FederatedResolution, FederationStore, FlowBoundMfaCompletion, FlowBoundPasswordChallenge,
    FlowBoundPasswordLogin, FlowReceiptOperation, IamStore, IdentityStore, KeyCheck,
    LeasedEventStore, LoginAttemptPolicy, MfaChallengeLookup, MfaCompletionOutcome,
    MfaEnrollmentOutcome, MfaStore, MutateAuthFlow, OneTimeChallenge, OneTimeOutcome,
    PasskeyAuthenticationOutcome, PasskeyCeremonyKind, PasskeyCeremonyLookup,
    PasskeyRegistrationOutcome, PasskeyStore, PendingFederatedLink, PendingPasskeyCeremony,
    PendingTotpEnrollment, PurgeExpired, PurgeReport, RateLimitStore, RefreshRotation,
    RegisterFederatedUser, RevokeCompromisedPasswordAccess, RevokedAccess, RootKeyStore,
    RotateApiKey, RotateRefresh, RotateTrustedLogin, SessionCheck, SessionStore,
    SetInitialPassword, StoredApiKey, StoredEmailOtpChallenge, StoredFlowReceipt,
    StoredMfaLoginChallenge, StoredPasskey, StoredTotpFactor, StoredUser, TrustedLoginOutcome,
    UnitOfWorkCapabilities, UnitOfWorkStore, UnlinkFederatedIdentity,
    UnlinkFederatedIdentityResolution, VerifiedManagementProof, VerifiedMfaProof,
    refreshed_last_seen_at, within_refresh_reuse_grace,
};
use sdk_auth_crypto::{Generation, TokenDigest};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{
    ApiKeyId, AuditActor, AuditRecord, AuthEvent, AuthFlowId, AuthenticationMethod, EventId,
    MfaEnrollmentId, MfaFactorId, OutboxClaimId, Passkey, PasskeyId, PermissionId, RealmId, RoleId,
    ServiceAccountId, Session, SessionId, TokenFamilyId, TrustedDevice, TrustedDeviceId, UserId,
};
use tokio::sync::Mutex;

/// Process-local authentication store with serialized atomic transitions.
#[derive(Default)]
pub struct MemoryAuthStore {
    state: Mutex<State>,
}

impl MemoryAuthStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl UnitOfWorkStore for MemoryAuthStore {
    fn unit_of_work_capabilities(&self) -> UnitOfWorkCapabilities {
        UnitOfWorkCapabilities::REQUIRED
    }
}

#[async_trait]
impl RootKeyStore for MemoryAuthStore {
    async fn key_checks(&self) -> Result<Vec<KeyCheck>, AuthError> {
        Ok(self
            .state
            .lock()
            .await
            .key_checks
            .values()
            .copied()
            .collect())
    }

    async fn record_key_check(
        &self,
        generation: Generation,
        kcv: [u8; 16],
        _now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        state.key_checks.entry(generation).or_insert(KeyCheck {
            generation,
            kcv,
            backup_verified_at: None,
        });
        Ok(())
    }

    async fn has_password_prefix(&self, prefix: &str) -> Result<bool, AuthError> {
        let state = self.state.lock().await;
        Ok(state
            .users
            .values()
            .filter_map(|stored| stored.password_hash.as_deref())
            .any(|hash| hash.starts_with(prefix)))
    }

    async fn mark_key_backup(
        &self,
        generation: Generation,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let check = state
            .key_checks
            .get_mut(&generation)
            .ok_or_else(AuthError::invalid_input)?;
        check.backup_verified_at = Some(now);
        Ok(())
    }
}

#[derive(Default)]
struct State {
    key_checks: BTreeMap<Generation, KeyCheck>,
    password_revisions: HashMap<(RealmId, UserId), u64>,
    auth_flows: HashMap<(RealmId, AuthFlowId), AuthFlow>,
    flow_receipts: HashMap<(RealmId, AuthFlowId, FlowReceiptOperation), StoredFlowReceipt>,
    flow_receipt_tombstones: HashSet<(RealmId, AuthFlowId, FlowReceiptOperation)>,
    users: HashMap<(RealmId, String), StoredUser>,
    user_emails: HashMap<(RealmId, UserId), String>,
    sessions: HashMap<(RealmId, SessionId), SessionRecord>,
    access: HashMap<(RealmId, TokenDigest), AccessLink>,
    refresh: HashMap<(RealmId, TokenDigest), RefreshLink>,
    challenges: HashMap<(RealmId, TokenDigest, sdk_auth_core::ChallengeKind), ChallengeRecord>,
    attempts: HashMap<(RealmId, String, String), AttemptRecord>,
    events: Vec<EventRecord>,
    audit_records: Vec<AuditRecord>,
    totp_factors: HashMap<(RealmId, UserId), StoredTotpFactor>,
    totp_enrollments: HashMap<(RealmId, UserId), PendingTotpEnrollment>,
    mfa_login_challenges: HashMap<(RealmId, TokenDigest), MfaChallengeRecord>,
    recovery_codes: HashMap<(RealmId, UserId, TokenDigest), Option<DateTime<Utc>>>,
    trusted_devices: HashMap<(RealmId, TrustedDeviceId), TrustedDevice>,
    trusted_tokens: HashMap<(RealmId, TokenDigest), TrustedTokenRecord>,
    iam_realms: HashSet<RealmId>,
    permissions: HashMap<(RealmId, PermissionId), PermissionDefinition>,
    permission_keys: HashMap<(RealmId, String), PermissionId>,
    roles: HashMap<(RealmId, RoleId), Role>,
    role_keys: HashMap<(RealmId, String), RoleId>,
    role_permissions: HashSet<(RealmId, RoleId, PermissionId)>,
    principal_roles: HashSet<(RealmId, PrincipalId, RoleId)>,
    service_accounts: HashMap<(RealmId, ServiceAccountId), ServiceAccount>,
    api_keys: HashMap<(RealmId, ApiKeyId), StoredApiKey>,
    passkeys: HashMap<(RealmId, PasskeyId), StoredPasskey>,
    passkey_credential_ids: HashMap<(RealmId, Vec<u8>), (RealmId, PasskeyId)>,
    passkey_ceremonies: HashMap<(RealmId, TokenDigest), PasskeyCeremonyRecord>,
    federated_identities: HashMap<(RealmId, String, String), FederatedIdentity>,
    federated_links: HashMap<(RealmId, TokenDigest), FederatedLinkRecord>,
    email_otp_challenges: HashMap<(RealmId, String), EmailOtpRecord>,
    account_states: HashMap<(RealmId, UserId), AccountStatus>,
    email_changes: HashMap<(RealmId, TokenDigest), EmailChangeRecord>,
}

struct EmailChangeRecord {
    challenge: EmailChangeChallenge,
    consumed_at: Option<DateTime<Utc>>,
}

/// Whether the session that asked still stands.
fn session_is_live(
    state: &State,
    realm_id: RealmId,
    user_id: UserId,
    session_id: SessionId,
    now: DateTime<Utc>,
) -> bool {
    state
        .sessions
        .get(&(realm_id, session_id))
        .is_some_and(|record| {
            record.session.user_id == user_id
                && record.session.revoked_at.is_none()
                && record.session.expires_at > now
        })
}

fn is_disabled(state: &State, realm_id: RealmId, user_id: UserId) -> bool {
    state
        .account_states
        .get(&(realm_id, user_id))
        .is_some_and(|status| status.disabled_at.is_some())
}

/// Ends every way the account could still sign in or recover: sessions,
/// trusted devices and pending one-time challenges.
fn end_account_access(state: &mut State, realm_id: RealmId, user_id: UserId, now: DateTime<Utc>) {
    for ((realm, _), record) in &mut state.sessions {
        if *realm == realm_id && record.session.user_id == user_id {
            record.session.revoked_at.get_or_insert(now);
        }
    }
    for ((realm, _), device) in &mut state.trusted_devices {
        if *realm == realm_id && device.user_id == user_id {
            device.revoked_at.get_or_insert(now);
        }
    }
    for ((realm, _, _), record) in &mut state.challenges {
        if *realm == realm_id && record.challenge.user_id == user_id {
            record.consumed_at.get_or_insert(now);
        }
    }
    for ((realm, _), record) in &mut state.mfa_login_challenges {
        if *realm == realm_id && record.challenge.user_id == user_id {
            record.consumed_at.get_or_insert(now);
        }
    }
    for ((realm, _), record) in &mut state.passkey_ceremonies {
        if *realm == realm_id && record.ceremony.user_id == user_id {
            record.consumed_at.get_or_insert(now);
        }
    }
    for ((realm, _), record) in &mut state.federated_links {
        if *realm == realm_id && record.pending.user_id == user_id {
            record.consumed_at.get_or_insert(now);
        }
    }
    for ((realm, _), record) in &mut state.email_changes {
        if *realm == realm_id && record.challenge.user_id == user_id {
            record.consumed_at.get_or_insert(now);
        }
    }
    state.totp_enrollments.remove(&(realm_id, user_id));
    consume_email_otp(state, realm_id, user_id, now);
}

#[async_trait]
impl AuthFlowStore for MemoryAuthStore {
    async fn create_auth_flow(&self, flow: AuthFlow) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let key = (flow.realm_id(), flow.id());
        if state.auth_flows.contains_key(&key) {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "authentication flow already exists",
                false,
            ));
        }
        state.auth_flows.insert(key, flow);
        Ok(())
    }

    async fn find_auth_flow(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
    ) -> Result<Option<AuthFlow>, AuthError> {
        Ok(self
            .state
            .lock()
            .await
            .auth_flows
            .get(&(realm_id, flow_id))
            .cloned())
    }

    async fn mutate_auth_flow(&self, command: MutateAuthFlow) -> Result<AuthFlow, AuthError> {
        let mut state = self.state.lock().await;
        let flow = state
            .auth_flows
            .get_mut(&(command.realm_id, command.flow_id))
            .ok_or_else(|| {
                AuthError::new(
                    ErrorCode::TokenInvalid,
                    "authentication flow is invalid",
                    false,
                )
            })?;
        #[allow(unreachable_patterns)]
        match command.mutation {
            AuthFlowMutation::Advance(step) => {
                flow.advance(command.expected_revision, step, command.now)?;
            }
            AuthFlowMutation::Cancel => {
                flow.cancel(command.expected_revision, command.now)?;
            }
            _ => return Err(AuthError::invalid_input()),
        }
        Ok(flow.clone())
    }
}

struct SessionRecord {
    session: Session,
    family_id: TokenFamilyId,
}

fn stored_user_by_id(state: &State, realm_id: RealmId, user_id: UserId) -> Option<StoredUser> {
    let email = state.user_emails.get(&(realm_id, user_id))?;
    state.users.get(&(realm_id, email.clone())).cloned()
}

#[derive(Clone, Copy)]
struct AccessLink {
    session_id: SessionId,
    expires_at: DateTime<Utc>,
}

#[derive(Clone, Copy)]
struct RefreshLink {
    session_id: SessionId,
    family_id: TokenFamilyId,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
    /// Token issued when this one was consumed.
    replaced_by: Option<TokenDigest>,
}

struct ChallengeRecord {
    challenge: OneTimeChallenge,
    consumed_at: Option<DateTime<Utc>>,
}

struct AttemptRecord {
    timestamps: VecDeque<DateTime<Utc>>,
    blocked_until: Option<DateTime<Utc>>,
}

struct EventRecord {
    event: AuthEvent,
    delivered_at: Option<DateTime<Utc>>,
    claim_id: Option<OutboxClaimId>,
    _consumer_id: Option<String>,
    lease_expires_at: Option<DateTime<Utc>>,
}

struct MfaChallengeRecord {
    challenge: StoredMfaLoginChallenge,
    password_revision: u64,
    consumed_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy)]
struct TrustedTokenRecord {
    trusted_device_id: TrustedDeviceId,
    consumed_at: Option<DateTime<Utc>>,
}

struct PasskeyCeremonyRecord {
    ceremony: PendingPasskeyCeremony,
    consumed_at: Option<DateTime<Utc>>,
}

struct FederatedLinkRecord {
    pending: PendingFederatedLink,
    consumed_at: Option<DateTime<Utc>>,
}

struct EmailOtpRecord {
    challenge: StoredEmailOtpChallenge,
    consumed_at: Option<DateTime<Utc>>,
}

#[async_trait]
impl IdentityStore for MemoryAuthStore {
    async fn find_flow_receipt(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
        operation: FlowReceiptOperation,
    ) -> Result<Option<StoredFlowReceipt>, AuthError> {
        let state = self.state.lock().await;
        if state
            .flow_receipt_tombstones
            .contains(&(realm_id, flow_id, operation))
        {
            return Err(AuthError::new(
                ErrorCode::TokenReused,
                "authentication flow result is unavailable",
                false,
            ));
        }
        Ok(state
            .flow_receipts
            .get(&(realm_id, flow_id, operation))
            .cloned())
    }

    async fn redact_expired_flow_receipts(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u32, AuthError> {
        if !(1..=1000).contains(&limit) {
            return Err(AuthError::invalid_input());
        }
        let mut state = self.state.lock().await;
        let expired: Vec<_> = state
            .flow_receipts
            .iter()
            .filter(|(_, receipt)| receipt.expires_at <= now)
            .take(limit as usize)
            .map(|(key, _)| *key)
            .collect();
        let redacted =
            u32::try_from(expired.len()).map_err(|_| AuthError::storage_unavailable())?;
        for key in expired {
            state.flow_receipts.remove(&key);
            state.flow_receipt_tombstones.insert(key);
        }
        Ok(redacted)
    }

    async fn find_receipt_auth_flow(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
    ) -> Result<Option<AuthFlow>, AuthError> {
        let state = self.state.lock().await;
        Ok(state.auth_flows.get(&(realm_id, flow_id)).cloned())
    }

    async fn find_password_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<sdk_auth_core::StoredPasswordUser>, AuthError> {
        let state = self.state.lock().await;
        Ok(state
            .users
            .get(&(realm_id, normalized_email.to_owned()))
            .map(|stored| sdk_auth_core::StoredPasswordUser {
                revision: password_revision(&state, realm_id, stored.user.id),
                stored: stored.clone(),
            }))
    }

    async fn commit_password_login(
        &self,
        guard: sdk_auth_core::PasswordLoginGuard,
        grant: sdk_auth_core::PasswordLoginGrant,
    ) -> Result<sdk_auth_core::PasswordLoginCommit, AuthError> {
        use sdk_auth_core::{PasswordLoginCommit, PasswordLoginGrant};
        guard.validate_grant(&grant)?;
        let mut state = self.state.lock().await;
        let current_factor = state
            .totp_factors
            .get(&(guard.realm_id, guard.user_id))
            .map(|f| f.id);
        if !state
            .user_emails
            .contains_key(&(guard.realm_id, guard.user_id))
            || password_revision(&state, guard.realm_id, guard.user_id) != guard.revision
            || current_factor != guard.expected_factor_id
        {
            return Err(AuthError::invalid_credentials());
        }
        match grant {
            PasswordLoginGrant::Session(command) => insert_session(&mut state, *command)?,
            PasswordLoginGrant::Challenge(challenge) => {
                insert_mfa_challenge(&mut state, *challenge)
            }
            PasswordLoginGrant::Trusted(command) => {
                return rotate_trusted_login(&mut state, *command)
                    .map(PasswordLoginCommit::Trusted);
            }
        }
        Ok(PasswordLoginCommit::Persisted)
    }

    async fn commit_flow_password_login(
        &self,
        command: FlowBoundPasswordLogin,
    ) -> Result<AuthFlow, AuthError> {
        command.validate()?;
        let mut state = self.state.lock().await;
        let guard = command.guard;
        if !state
            .user_emails
            .contains_key(&(guard.realm_id, guard.user_id))
            || password_revision(&state, guard.realm_id, guard.user_id) != guard.revision
            || state
                .totp_factors
                .contains_key(&(guard.realm_id, guard.user_id))
        {
            return Err(AuthError::invalid_credentials());
        }
        let key = (command.flow.realm_id, command.flow.flow_id);
        let mut flow = state.auth_flows.get(&key).cloned().ok_or_else(|| {
            AuthError::new(
                ErrorCode::TokenInvalid,
                "authentication flow is invalid",
                false,
            )
        })?;
        command.validate_flow(&flow)?;
        flow.advance(
            command.flow.expected_revision,
            sdk_auth_core::AuthFlowStepKind::VerifyPrimary,
            command.flow.now,
        )?;
        if state
            .sessions
            .contains_key(&(command.session.session.realm_id, command.session.session.id))
        {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "session identifier already exists",
                false,
            ));
        }
        if let Some(receipt) = &command.receipt
            && state.flow_receipts.contains_key(&(
                receipt.realm_id,
                receipt.flow_id,
                receipt.operation,
            ))
        {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "authentication flow result exists",
                false,
            ));
        }
        let receipt = command.receipt.clone();
        insert_session(&mut state, command.session)?;
        state.auth_flows.insert(key, flow.clone());
        if let Some(receipt) = receipt {
            state.flow_receipts.insert(
                (receipt.realm_id, receipt.flow_id, receipt.operation),
                receipt,
            );
        }
        Ok(flow)
    }

    async fn commit_flow_password_challenge(
        &self,
        command: FlowBoundPasswordChallenge,
    ) -> Result<AuthFlow, AuthError> {
        command.validate()?;
        let mut state = self.state.lock().await;
        let guard = command.guard;
        if !state
            .user_emails
            .contains_key(&(guard.realm_id, guard.user_id))
            || password_revision(&state, guard.realm_id, guard.user_id) != guard.revision
            || state
                .totp_factors
                .get(&(guard.realm_id, guard.user_id))
                .map(|factor| factor.id)
                != guard.expected_factor_id
        {
            return Err(AuthError::invalid_credentials());
        }
        let key = (command.flow.realm_id, command.flow.flow_id);
        let mut flow = state.auth_flows.get(&key).cloned().ok_or_else(|| {
            AuthError::new(
                ErrorCode::TokenInvalid,
                "authentication flow is invalid",
                false,
            )
        })?;
        command.validate_flow(&flow)?;
        flow.complete_password_primary(
            command.flow.expected_revision,
            command.appended_second_factor.as_deref(),
            command.flow.now,
        )?;
        if let Some(receipt) = &command.receipt
            && state.flow_receipts.contains_key(&(
                receipt.realm_id,
                receipt.flow_id,
                receipt.operation,
            ))
        {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "authentication flow result exists",
                false,
            ));
        }
        let receipt = command.receipt.clone();
        insert_mfa_challenge(&mut state, command.challenge);
        state.auth_flows.insert(key, flow.clone());
        if let Some(receipt) = receipt {
            state.flow_receipts.insert(
                (receipt.realm_id, receipt.flow_id, receipt.operation),
                receipt,
            );
        }
        Ok(flow)
    }

    async fn change_password(&self, c: sdk_auth_core::ChangePassword) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(email) = state.user_emails.get(&(c.realm_id, c.user_id)).cloned() else {
            return Ok(false);
        };
        let has_password = state
            .users
            .get(&(c.realm_id, email.clone()))
            .is_some_and(|user| user.password_hash.is_some());
        let verified = password_revision(&state, c.realm_id, c.user_id) == c.expected_revision;
        let session_active = state
            .sessions
            .get(&(c.realm_id, c.session_id))
            .is_some_and(|s| {
                s.session.user_id == c.user_id
                    && s.session.revoked_at.is_none()
                    && s.session.expires_at > c.now
            });
        let factor = state
            .totp_factors
            .get(&(c.realm_id, c.user_id))
            .map(|f| f.id);
        if !has_password || !verified || !session_active || factor != c.expected_factor_id {
            return Ok(false);
        }
        let revision = next_password_revision(&state, c.realm_id, c.user_id)?;
        let stored = state
            .users
            .get_mut(&(c.realm_id, email))
            .ok_or_else(AuthError::storage_unavailable)?;
        stored.password_hash = Some(c.new_password_hash);
        stored.user.updated_at = c.now;
        state
            .password_revisions
            .insert((c.realm_id, c.user_id), revision);
        for ((realm, _), challenge) in &mut state.mfa_login_challenges {
            if *realm == c.realm_id
                && challenge.challenge.user_id == c.user_id
                && challenge.consumed_at.is_none()
            {
                challenge.consumed_at = Some(c.now);
            }
        }
        state.totp_enrollments.remove(&(c.realm_id, c.user_id));
        for ((realm, _), session) in &mut state.sessions {
            if *realm == c.realm_id
                && session.session.user_id == c.user_id
                && session.session.revoked_at.is_none()
            {
                session.session.revoked_at = Some(c.now);
            }
        }
        for ((realm, _), device) in &mut state.trusted_devices {
            if *realm == c.realm_id && device.user_id == c.user_id && device.revoked_at.is_none() {
                device.revoked_at = Some(c.now);
            }
        }
        for ((realm, _, kind), challenge) in &mut state.challenges {
            if *realm == c.realm_id
                && challenge.challenge.user_id == c.user_id
                && *kind == sdk_auth_core::ChallengeKind::PasswordReset
                && challenge.consumed_at.is_none()
            {
                challenge.consumed_at = Some(c.now);
            }
        }
        consume_email_otp(&mut state, c.realm_id, c.user_id, c.now);
        close_email_change(&mut state, c.realm_id, c.user_id, c.now);
        push_events(&mut state, vec![c.event]);
        Ok(true)
    }

    async fn account_status(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<AccountStatus>, AuthError> {
        let state = self.state.lock().await;
        if !state.user_emails.contains_key(&(realm_id, user_id)) {
            return Ok(None);
        }
        Ok(Some(
            state
                .account_states
                .get(&(realm_id, user_id))
                .copied()
                .unwrap_or_default(),
        ))
    }

    async fn disable_account(&self, command: DisableAccount) -> Result<bool, AuthError> {
        let DisableAccount {
            realm_id,
            user_id,
            session_id,
            at,
            delete_after,
            restore,
            event,
        } = command;
        let mut state = self.state.lock().await;
        if !state.user_emails.contains_key(&(realm_id, user_id)) {
            return Ok(false);
        }
        if session_id.is_some_and(|id| !session_is_live(&state, realm_id, user_id, id, at)) {
            return Err(AuthError::invalid_credentials());
        }
        if delete_after.is_some() && is_last_owner(&state, realm_id, PrincipalId::User(user_id)) {
            return Err(conflict(LAST_OWNER));
        }
        let status = state.account_states.entry((realm_id, user_id)).or_default();
        status.disabled_at.get_or_insert(at);
        status.deletion_scheduled_at = delete_after;
        end_account_access(&mut state, realm_id, user_id, at);
        if let (Some(_), Some((digest, expires_at))) = (delete_after, restore) {
            let kind = sdk_auth_core::ChallengeKind::AccountRestore;
            state.challenges.insert(
                (realm_id, digest, kind),
                ChallengeRecord {
                    challenge: OneTimeChallenge {
                        digest,
                        kind,
                        user_id,
                        expires_at,
                    },
                    consumed_at: None,
                },
            );
        }
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn restore_account(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
        mut event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError> {
        let mut state = self.state.lock().await;
        let key = (
            realm_id,
            digest,
            sdk_auth_core::ChallengeKind::AccountRestore,
        );
        let Some(record) = state.challenges.get(&key) else {
            return Ok(OneTimeOutcome::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(OneTimeOutcome::Reused);
        }
        if record.challenge.expires_at <= now {
            return Ok(OneTimeOutcome::Expired);
        }
        let user_id = record.challenge.user_id;
        let scheduled = state
            .account_states
            .get(&(realm_id, user_id))
            .is_some_and(|status| {
                status.disabled_at.is_some() && status.deletion_scheduled_at.is_some()
            });
        if !scheduled {
            return Ok(OneTimeOutcome::Invalid);
        }
        if let Some(record) = state.challenges.get_mut(&key) {
            record.consumed_at = Some(now);
        }
        state.account_states.remove(&(realm_id, user_id));
        event.user_id = user_id;
        push_events(&mut state, vec![event]);
        Ok(OneTimeOutcome::Consumed(user_id))
    }

    async fn enable_account(&self, command: EnableAccount) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(status) = state
            .account_states
            .get_mut(&(command.realm_id, command.user_id))
        else {
            return Ok(false);
        };
        if status.disabled_at.is_none() {
            return Ok(false);
        }
        *status = AccountStatus::default();
        push_events(&mut state, vec![command.event]);
        Ok(true)
    }

    async fn due_account_deletions(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<(RealmId, UserId)>, AuthError> {
        let limit = usize::try_from(limit).map_err(|_| AuthError::invalid_input())?;
        let state = self.state.lock().await;
        Ok(state
            .account_states
            .iter()
            .filter(|(_, status)| {
                status.disabled_at.is_some()
                    && status.deletion_scheduled_at.is_some_and(|due| due <= now)
            })
            .map(|(key, _)| *key)
            .take(limit)
            .collect())
    }

    async fn delete_account(&self, command: DeleteAccount) -> Result<bool, AuthError> {
        let DeleteAccount {
            realm_id,
            user_id,
            now,
            event,
        } = command;
        let mut state = self.state.lock().await;
        let due = state
            .account_states
            .get(&(realm_id, user_id))
            .is_some_and(|status| {
                status.disabled_at.is_some()
                    && status.deletion_scheduled_at.is_some_and(|due| due <= now)
            });
        if !due {
            return Ok(false);
        }
        let Some(email) = state.user_emails.remove(&(realm_id, user_id)) else {
            return Ok(false);
        };
        state.users.remove(&(realm_id, email));
        state.account_states.remove(&(realm_id, user_id));
        state.password_revisions.remove(&(realm_id, user_id));
        let owned = |realm: &RealmId, owner: UserId| *realm == realm_id && owner == user_id;
        let ended: HashSet<SessionId> = state
            .sessions
            .iter()
            .filter(|((realm, _), record)| owned(realm, record.session.user_id))
            .map(|((_, id), _)| *id)
            .collect();
        state
            .sessions
            .retain(|(realm, id), _| *realm != realm_id || !ended.contains(id));
        state
            .access
            .retain(|(realm, _), link| *realm != realm_id || !ended.contains(&link.session_id));
        state
            .refresh
            .retain(|(realm, _), link| *realm != realm_id || !ended.contains(&link.session_id));
        state
            .challenges
            .retain(|(realm, _, _), record| !owned(realm, record.challenge.user_id));
        state.totp_factors.remove(&(realm_id, user_id));
        state.totp_enrollments.remove(&(realm_id, user_id));
        state
            .mfa_login_challenges
            .retain(|(realm, _), record| !owned(realm, record.challenge.user_id));
        state
            .recovery_codes
            .retain(|(realm, owner, _), _| !owned(realm, *owner));
        let devices: HashSet<TrustedDeviceId> = state
            .trusted_devices
            .iter()
            .filter(|((realm, _), device)| owned(realm, device.user_id))
            .map(|((_, id), _)| *id)
            .collect();
        state
            .trusted_devices
            .retain(|(realm, id), _| *realm != realm_id || !devices.contains(id));
        state.trusted_tokens.retain(|(realm, _), record| {
            *realm != realm_id || !devices.contains(&record.trusted_device_id)
        });
        let passkeys: HashSet<PasskeyId> = state
            .passkeys
            .iter()
            .filter(|((realm, _), stored)| owned(realm, stored.passkey.user_id))
            .map(|((_, id), _)| *id)
            .collect();
        state
            .passkeys
            .retain(|(realm, id), _| *realm != realm_id || !passkeys.contains(id));
        state
            .passkey_credential_ids
            .retain(|_, (realm, id)| *realm != realm_id || !passkeys.contains(id));
        state
            .passkey_ceremonies
            .retain(|(realm, _), record| !owned(realm, record.ceremony.user_id));
        state
            .federated_identities
            .retain(|(realm, _, _), identity| !owned(realm, identity.user_id));
        state
            .federated_links
            .retain(|(realm, _), record| !owned(realm, record.pending.user_id));
        state
            .email_otp_challenges
            .retain(|(realm, _), record| !owned(realm, record.challenge.user_id));
        state
            .email_changes
            .retain(|(realm, _), record| !owned(realm, record.challenge.user_id));
        state.principal_roles.retain(|(realm, principal, _)| {
            *realm != realm_id || *principal != PrincipalId::User(user_id)
        });
        // Keep the security history, without the personal data in it.
        for record in &mut state.audit_records {
            let actor = matches!(record.actor, AuditActor::User(actor) if actor == user_id);
            if record.realm_id == realm_id && (actor || record.subject_user_id == Some(user_id)) {
                "{}".clone_into(&mut record.metadata_json);
            }
        }
        for record in &mut state.events {
            if record.event.realm_id == realm_id && record.event.user_id == user_id {
                "{}".clone_into(&mut record.event.payload);
            }
        }
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn replace_email_change(
        &self,
        realm_id: RealmId,
        session_id: SessionId,
        challenge: EmailChangeChallenge,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        if !state
            .user_emails
            .contains_key(&(realm_id, challenge.user_id))
            || is_disabled(&state, realm_id, challenge.user_id)
        {
            return Err(AuthError::account_disabled());
        }
        let now = event.created_at;
        if !session_is_live(&state, realm_id, challenge.user_id, session_id, now) {
            return Err(AuthError::invalid_credentials());
        }
        close_email_change(&mut state, realm_id, challenge.user_id, now);
        state.email_changes.insert(
            (realm_id, challenge.digest),
            EmailChangeRecord {
                challenge,
                consumed_at: None,
            },
        );
        push_events(&mut state, vec![event]);
        Ok(())
    }

    async fn complete_email_change(
        &self,
        command: CompleteEmailChange,
    ) -> Result<EmailChangeOutcome, AuthError> {
        let CompleteEmailChange {
            realm_id,
            digest,
            kind,
            now,
            revert,
            mut event,
        } = command;
        let mut state = self.state.lock().await;
        let Some(record) = state.email_changes.get(&(realm_id, digest)) else {
            return Ok(EmailChangeOutcome::Invalid);
        };
        if record.challenge.kind != kind
            || record.consumed_at.is_some()
            || record.challenge.expires_at <= now
        {
            return Ok(EmailChangeOutcome::Invalid);
        }
        let challenge = record.challenge.clone();
        let user_id = challenge.user_id;
        let (from, to) = match kind {
            EmailChangeKind::Confirm => (&challenge.old_email, &challenge.new_email),
            EmailChangeKind::Revert => (&challenge.new_email, &challenge.old_email),
        };
        let Some(current) = state.user_emails.get(&(realm_id, user_id)).cloned() else {
            return Ok(EmailChangeOutcome::Invalid);
        };
        if current != from.normalized() || is_disabled(&state, realm_id, user_id) {
            return Ok(EmailChangeOutcome::Invalid);
        }
        let target = (realm_id, to.normalized().to_owned());
        if state.users.contains_key(&target) {
            return Ok(EmailChangeOutcome::AddressTaken);
        }
        let mut stored = state
            .users
            .remove(&(realm_id, current))
            .ok_or_else(AuthError::storage_unavailable)?;
        stored.user.email = to.clone();
        stored.user.email_verified = true;
        stored.user.updated_at = now;
        let user = stored.user.clone();
        state.users.insert(target.clone(), stored);
        state.user_emails.insert((realm_id, user_id), target.1);
        for ((realm, _), session) in &mut state.sessions {
            if *realm == realm_id && session.session.user_id == user_id {
                session.session.revoked_at.get_or_insert(now);
            }
        }
        for ((realm, _, _), record) in &mut state.challenges {
            if *realm == realm_id && record.challenge.user_id == user_id {
                record.consumed_at.get_or_insert(now);
            }
        }
        for ((realm, _), record) in &mut state.mfa_login_challenges {
            if *realm == realm_id && record.challenge.user_id == user_id {
                record.consumed_at.get_or_insert(now);
            }
        }
        consume_email_otp(&mut state, realm_id, user_id, now);
        for ((realm, key), record) in &mut state.email_changes {
            let this = *key == digest;
            let drop = match kind {
                EmailChangeKind::Confirm => record.challenge.kind == EmailChangeKind::Confirm,
                EmailChangeKind::Revert => true,
            };
            if *realm == realm_id && record.challenge.user_id == user_id && (this || drop) {
                record.consumed_at.get_or_insert(now);
            }
        }
        if kind == EmailChangeKind::Revert {
            for ((realm, _), device) in &mut state.trusted_devices {
                if *realm == realm_id && device.user_id == user_id {
                    device.revoked_at.get_or_insert(now);
                }
            }
        }
        if let (EmailChangeKind::Confirm, Some((revert_digest, expires_at))) = (kind, revert) {
            state.email_changes.insert(
                (realm_id, revert_digest),
                EmailChangeRecord {
                    challenge: EmailChangeChallenge {
                        digest: revert_digest,
                        user_id,
                        kind: EmailChangeKind::Revert,
                        old_email: challenge.old_email.clone(),
                        new_email: challenge.new_email.clone(),
                        expires_at,
                    },
                    consumed_at: None,
                },
            );
        }
        event.user_id = user_id;
        push_events(&mut state, vec![event]);
        Ok(EmailChangeOutcome::Changed {
            user,
            previous_email: from.clone(),
        })
    }

    async fn set_initial_password(&self, command: SetInitialPassword) -> Result<bool, AuthError> {
        let SetInitialPassword {
            realm_id,
            user_id,
            session_id,
            password_hash,
            at,
            event,
        } = command;
        let mut state = self.state.lock().await;
        let Some(email) = state.user_emails.get(&(realm_id, user_id)).cloned() else {
            return Ok(false);
        };
        if !session_is_live(&state, realm_id, user_id, session_id, at) {
            return Err(AuthError::invalid_credentials());
        }
        if is_disabled(&state, realm_id, user_id)
            || state
                .users
                .get(&(realm_id, email.clone()))
                .is_none_or(|stored| stored.password_hash.is_some())
        {
            return Ok(false);
        }
        let revision = next_password_revision(&state, realm_id, user_id)?;
        let stored = state
            .users
            .get_mut(&(realm_id, email))
            .ok_or_else(AuthError::storage_unavailable)?;
        stored.password_hash = Some(password_hash);
        stored.user.updated_at = at;
        state
            .password_revisions
            .insert((realm_id, user_id), revision);
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn create_user(&self, command: CreateUser) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let key = (
            command.user.realm_id,
            command.user.email.normalized().to_owned(),
        );
        if state.users.contains_key(&key) {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "an account with this identity already exists",
                false,
            ));
        }
        state.user_emails.insert(
            (command.user.realm_id, command.user.id),
            command.user.email.normalized().to_owned(),
        );
        state.challenges.insert(
            (
                command.user.realm_id,
                command.challenge.digest,
                command.challenge.kind,
            ),
            ChallengeRecord {
                challenge: command.challenge,
                consumed_at: None,
            },
        );
        push_events(&mut state, vec![command.event]);
        state.users.insert(
            key,
            StoredUser {
                user: command.user,
                password_hash: Some(command.password_hash),
            },
        );
        Ok(())
    }

    async fn find_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<StoredUser>, AuthError> {
        let state = self.state.lock().await;
        Ok(state
            .users
            .get(&(realm_id, normalized_email.to_owned()))
            .cloned())
    }

    async fn find_user_by_id(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredUser>, AuthError> {
        let state = self.state.lock().await;
        let Some(email) = state.user_emails.get(&(realm_id, user_id)) else {
            return Ok(None);
        };
        Ok(state.users.get(&(realm_id, email.clone())).cloned())
    }

    async fn update_password_hash(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        password_hash: String,
        updated_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let Some(email) = state.user_emails.get(&(realm_id, user_id)).cloned() else {
            return Err(AuthError::storage_unavailable());
        };
        let revision = next_password_revision(&state, realm_id, user_id)?;
        let Some(stored) = state.users.get_mut(&(realm_id, email)) else {
            return Err(AuthError::storage_unavailable());
        };
        stored.password_hash = Some(password_hash);
        stored.user.updated_at = updated_at;
        state
            .password_revisions
            .insert((realm_id, user_id), revision);
        Ok(())
    }

    async fn rehash_password(&self, c: sdk_auth_core::RehashPassword) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(email) = state.user_emails.get(&(c.realm_id, c.user_id)).cloned() else {
            return Ok(false);
        };
        let Some(stored) = state.users.get_mut(&(c.realm_id, email)) else {
            return Ok(false);
        };
        if stored.password_hash.as_deref() != Some(c.expected_password_hash.as_str()) {
            return Ok(false);
        }
        stored.password_hash = Some(c.new_password_hash);
        stored.user.updated_at = c.now;
        Ok(true)
    }

    async fn password_hashes(
        &self,
        realm_id: RealmId,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<(UserId, String)>, AuthError> {
        let state = self.state.lock().await;
        let mut found: Vec<_> = state
            .users
            .iter()
            .filter(|((realm, _), stored)| {
                *realm == realm_id
                    && after.is_none_or(|after| stored.user.id.as_uuid() > after.as_uuid())
            })
            .filter_map(|(_, stored)| Some((stored.user.id, stored.password_hash.clone()?)))
            .collect();
        found.sort_unstable_by_key(|(id, _)| id.as_uuid());
        found.truncate(limit as usize);
        Ok(found)
    }
}

#[async_trait]
impl FederationStore for MemoryAuthStore {
    async fn resolve_federated_user(
        &self,
        realm_id: RealmId,
        identity: FederatedIdentityKey,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        let mut state = self.state.lock().await;
        let key = (realm_id, identity.issuer, identity.subject);
        let Some(stored) = state.federated_identities.get_mut(&key) else {
            return Ok(None);
        };
        if stored.revoked_at.is_some() {
            return Ok(None);
        }
        stored.last_used_at = Some(now);
        Ok(Some(stored.user_id))
    }

    async fn begin_federated_link(
        &self,
        mut pending: PendingFederatedLink,
    ) -> Result<FederatedResolution, AuthError> {
        let mut state = self.state.lock().await;
        let identity_key = (
            pending.realm_id,
            pending.identity.issuer.clone(),
            pending.identity.subject.clone(),
        );
        if let Some(identity) = state
            .federated_identities
            .get(&identity_key)
            .filter(|identity| identity.revoked_at.is_none())
        {
            return Ok(FederatedResolution::KnownIdentity(identity.user_id));
        }
        let user_key = (
            pending.realm_id,
            pending.verified_email.normalized().to_owned(),
        );
        let Some(user_id) = state.users.get(&user_key).map(|stored| stored.user.id) else {
            return Ok(FederatedResolution::RegistrationRequired);
        };
        pending.user_id = user_id;
        state.federated_links.retain(|_, existing| {
            existing.pending.realm_id != pending.realm_id
                || existing.pending.identity != pending.identity
                || existing.pending.user_id != user_id
                || existing.consumed_at.is_some()
        });
        state.federated_links.insert(
            (pending.realm_id, pending.digest),
            FederatedLinkRecord {
                pending,
                consumed_at: None,
            },
        );
        Ok(FederatedResolution::LinkRequired(user_id))
    }

    async fn complete_federated_link(
        &self,
        command: CompleteFederatedLink,
    ) -> Result<FederatedLinkResolution, AuthError> {
        let mut state = self.state.lock().await;
        let record_key = (command.realm_id, command.digest);
        let Some(record) = state.federated_links.get(&record_key) else {
            return Ok(FederatedLinkResolution::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(FederatedLinkResolution::Reused);
        }
        if record.pending.expires_at <= command.now {
            return Ok(FederatedLinkResolution::Expired);
        }
        if record.pending.user_id != command.user_id {
            return Ok(FederatedLinkResolution::Invalid);
        }
        let pending = record.pending.clone();
        let identity_key = (
            pending.realm_id,
            pending.identity.issuer.clone(),
            pending.identity.subject.clone(),
        );
        let reactivated = if let Some(existing) = state.federated_identities.get_mut(&identity_key)
        {
            if existing.user_id != command.user_id {
                return Ok(FederatedLinkResolution::Conflict);
            }
            if existing.revoked_at.is_none() {
                return Ok(FederatedLinkResolution::Reused);
            }
            existing.revoked_at = None;
            Some(existing.clone())
        } else {
            None
        };
        if let Some(identity) = reactivated {
            let Some(record) = state.federated_links.get_mut(&record_key) else {
                return Err(AuthError::storage_unavailable());
            };
            record.consumed_at = Some(command.now);
            state.record_audit(command.audit);
            return Ok(FederatedLinkResolution::Linked(Box::new(identity)));
        }
        let identity = FederatedIdentity {
            id: pending.identity_id,
            realm_id: pending.realm_id,
            user_id: command.user_id,
            provider_id: pending.provider_id,
            issuer: pending.identity.issuer,
            subject: pending.identity.subject,
            verified_email: pending.verified_email,
            created_at: command.now,
            last_used_at: None,
            revoked_at: None,
        };
        let Some(record) = state.federated_links.get_mut(&record_key) else {
            return Err(AuthError::storage_unavailable());
        };
        record.consumed_at = Some(command.now);
        state
            .federated_identities
            .insert(identity_key, identity.clone());
        state.record_audit(command.audit);
        Ok(FederatedLinkResolution::Linked(Box::new(identity)))
    }

    async fn register_federated_user(
        &self,
        command: RegisterFederatedUser,
    ) -> Result<FederatedRegistrationResolution, AuthError> {
        let mut state = self.state.lock().await;
        let user_key = (
            command.user.realm_id,
            command.user.email.normalized().to_owned(),
        );
        let identity_key = (
            command.identity.realm_id,
            command.identity.issuer.clone(),
            command.identity.subject.clone(),
        );
        if state.users.contains_key(&user_key)
            || state.federated_identities.contains_key(&identity_key)
        {
            return Ok(FederatedRegistrationResolution::Retry);
        }
        insert_session(&mut state, command.session)?;
        state.user_emails.insert(
            (command.user.realm_id, command.user.id),
            command.user.email.normalized().to_owned(),
        );
        state.users.insert(
            user_key,
            StoredUser {
                user: command.user,
                password_hash: None,
            },
        );
        state
            .federated_identities
            .insert(identity_key, command.identity);
        push_events(&mut state, vec![command.event]);
        Ok(FederatedRegistrationResolution::Registered)
    }

    async fn unlink_federated_identity(
        &self,
        command: UnlinkFederatedIdentity,
    ) -> Result<UnlinkFederatedIdentityResolution, AuthError> {
        let mut state = self.state.lock().await;
        let key = (
            command.realm_id,
            command.issuer.clone(),
            command.subject.clone(),
        );
        let active = state
            .federated_identities
            .get(&key)
            .is_some_and(|identity| {
                identity.user_id == command.user_id && identity.revoked_at.is_none()
            });
        if !active {
            return Ok(UnlinkFederatedIdentityResolution::Missing);
        }
        let has_password = state.users.values().any(|user| {
            user.user.realm_id == command.realm_id
                && user.user.id == command.user_id
                && user.password_hash.is_some()
        });
        let other_identity = state.federated_identities.values().any(|identity| {
            identity.realm_id == command.realm_id
                && identity.user_id == command.user_id
                && identity.revoked_at.is_none()
                && (identity.issuer != command.issuer || identity.subject != command.subject)
        });
        let passkey = state.passkeys.values().any(|passkey| {
            passkey.passkey.realm_id == command.realm_id
                && passkey.passkey.user_id == command.user_id
                && passkey.passkey.revoked_at.is_none()
        });
        if !has_password && !other_identity && !passkey {
            return Ok(UnlinkFederatedIdentityResolution::LastAccessMethod);
        }
        let Some(identity) = state.federated_identities.get_mut(&key) else {
            return Err(AuthError::storage_unavailable());
        };
        identity.revoked_at = Some(command.now);
        let revoked = identity.clone();
        state.record_audit(command.audit);
        Ok(UnlinkFederatedIdentityResolution::Revoked(Box::new(
            revoked,
        )))
    }

    async fn list_federated_identities(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<FederatedIdentity>, AuthError> {
        let state = self.state.lock().await;
        let mut identities: Vec<FederatedIdentity> = state
            .federated_identities
            .values()
            .filter(|identity| {
                identity.realm_id == realm_id
                    && identity.user_id == user_id
                    && identity.revoked_at.is_none()
            })
            .cloned()
            .collect();
        identities.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.as_uuid().cmp(&b.id.as_uuid()))
        });
        Ok(identities)
    }
}

#[async_trait]
impl SessionStore for MemoryAuthStore {
    async fn create_session(&self, command: CreateSession) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        insert_session(&mut state, command)
    }

    async fn authenticate_access(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        check: SessionCheck,
    ) -> Result<Option<AccessValidation>, AuthError> {
        let now = check.now;
        let mut state = self.state.lock().await;
        let Some(link) = state.access.get(&(realm_id, digest)).copied() else {
            return Ok(None);
        };
        if link.expires_at <= now {
            return Ok(None);
        }
        let Some(record) = state.sessions.get(&(realm_id, link.session_id)) else {
            return Ok(None);
        };
        let session = &record.session;
        if session.revoked_at.is_some()
            || session.expires_at <= now
            || check
                .idle_cutoff
                .is_some_and(|cutoff| session.last_seen_at <= cutoff)
        {
            return Ok(None);
        }
        if is_disabled(&state, realm_id, session.user_id) {
            return Ok(None);
        }
        let Some(user) = stored_user_by_id(&state, realm_id, session.user_id) else {
            return Ok(None);
        };
        let Some(record) = state.sessions.get_mut(&(realm_id, link.session_id)) else {
            return Ok(None);
        };
        if check.touches(record.session.last_seen_at) {
            record.session.last_seen_at = now;
        }
        Ok(Some(AccessValidation {
            session: record.session.clone(),
            user: user.user,
        }))
    }

    async fn find_access_session(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<(UserId, SessionId)>, AuthError> {
        let state = self.state.lock().await;
        let Some(link) = state.access.get(&(realm_id, digest)) else {
            return Ok(None);
        };
        Ok(state
            .sessions
            .get(&(realm_id, link.session_id))
            .map(|record| &record.session)
            .filter(|session| session.revoked_at.is_none() && session.expires_at > now)
            .map(|session| (session.user_id, session.id)))
    }

    async fn is_flow_receipt_refresh_active(
        &self,
        realm_id: RealmId,
        session_id: SessionId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        let state = self.state.lock().await;
        let Some(link) = state.refresh.get(&(realm_id, digest)) else {
            return Ok(false);
        };
        let Some(record) = state.sessions.get(&(realm_id, session_id)) else {
            return Ok(false);
        };
        Ok(link.session_id == session_id
            && link.family_id == record.family_id
            && link.consumed_at.is_none()
            && link.expires_at > now
            && record.session.revoked_at.is_none()
            && record.session.expires_at > now)
    }

    async fn rotate_refresh(&self, command: RotateRefresh) -> Result<RefreshRotation, AuthError> {
        let RotateRefresh {
            realm_id,
            presented,
            replacement,
            access,
            check,
            reuse_grace,
            mut reuse_event,
        } = command;
        let now = check.now;
        let mut state = self.state.lock().await;
        let Some(link) = state.refresh.get(&(realm_id, presented)).copied() else {
            return Ok(RefreshRotation::Invalid);
        };
        let Some(record) = state.sessions.get(&(realm_id, link.session_id)) else {
            return Ok(RefreshRotation::Invalid);
        };
        if record.family_id != link.family_id {
            return Err(AuthError::storage_unavailable());
        }
        let mut retired = None;
        if let Some(consumed_at) = link.consumed_at {
            let successor = link.replaced_by.filter(|successor| {
                state
                    .refresh
                    .get(&(realm_id, *successor))
                    .is_some_and(|next| next.consumed_at.is_none())
            });
            let retry = record.session.revoked_at.is_none()
                && reuse_grace
                    .is_some_and(|grace| within_refresh_reuse_grace(consumed_at, now, grace));
            match successor {
                Some(successor) if retry => retired = Some(successor),
                _ => {
                    let user_id = record.session.user_id;
                    if let Some(record) = state.sessions.get_mut(&(realm_id, link.session_id)) {
                        record.session.revoked_at.get_or_insert(now);
                    }
                    reuse_event.user_id = user_id;
                    push_events(&mut state, vec![reuse_event]);
                    return Ok(RefreshRotation::Reused);
                }
            }
        }
        if record.session.revoked_at.is_some()
            || is_disabled(&state, realm_id, record.session.user_id)
        {
            return Ok(RefreshRotation::Revoked);
        }
        if link.expires_at <= now
            || record.session.expires_at <= now
            || check
                .idle_cutoff
                .is_some_and(|cutoff| record.session.last_seen_at <= cutoff)
        {
            return Ok(RefreshRotation::Expired);
        }
        let Some(user) = stored_user_by_id(&state, realm_id, record.session.user_id) else {
            return Ok(RefreshRotation::Invalid);
        };
        let (session_id, family_id, expires_at) = (
            record.session.id,
            record.family_id,
            record.session.expires_at,
        );
        if let Some(retired) = retired
            && let Some(next) = state.refresh.get_mut(&(realm_id, retired))
        {
            next.consumed_at = Some(now);
        }
        if let Some(current) = state.refresh.get_mut(&(realm_id, presented)) {
            current.consumed_at.get_or_insert(now);
            current.replaced_by = Some(replacement);
        }
        state.refresh.insert(
            (realm_id, replacement),
            RefreshLink {
                session_id,
                family_id,
                expires_at,
                consumed_at: None,
                replaced_by: None,
            },
        );
        state.access.insert(
            (realm_id, access.digest),
            AccessLink {
                session_id,
                expires_at: access.expires_at.min(expires_at),
            },
        );
        let Some(record) = state.sessions.get_mut(&(realm_id, session_id)) else {
            return Err(AuthError::storage_unavailable());
        };
        record.session.last_seen_at = refreshed_last_seen_at(record.session.last_seen_at, now);
        Ok(RefreshRotation::Rotated(Box::new(AccessValidation {
            session: record.session.clone(),
            user: user.user,
        })))
    }

    async fn revoke_session(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(record) = state.sessions.get_mut(&(realm_id, session_id)) else {
            return Ok(false);
        };
        if record.session.user_id != user_id {
            return Ok(false);
        }
        if record.session.revoked_at.is_none() {
            record.session.revoked_at = Some(now);
        }
        state.record_audit(audit);
        Ok(true)
    }

    async fn revoke_all_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        keep: Option<SessionId>,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<u64, AuthError> {
        let mut state = self.state.lock().await;
        let mut count = 0_u64;
        for ((session_realm, session_id), record) in &mut state.sessions {
            if *session_realm == realm_id
                && record.session.user_id == user_id
                && record.session.revoked_at.is_none()
                && keep != Some(*session_id)
            {
                record.session.revoked_at = Some(now);
                count += 1;
            }
        }
        if count > 0 {
            state.record_audit(audit);
        }
        Ok(count)
    }

    async fn revoke_compromised_password_access(
        &self,
        command: RevokeCompromisedPasswordAccess,
    ) -> Result<RevokedAccess, AuthError> {
        let RevokeCompromisedPasswordAccess {
            realm_id,
            user_id,
            revision,
            now,
            audit,
        } = command;
        let mut state = self.state.lock().await;
        if !state.user_emails.contains_key(&(realm_id, user_id))
            || password_revision(&state, realm_id, user_id) != revision
        {
            return Ok(RevokedAccess::default());
        }
        let mut revoked = RevokedAccess::default();
        for ((session_realm, _), record) in &mut state.sessions {
            if *session_realm == realm_id
                && record.session.user_id == user_id
                && record.session.revoked_at.is_none()
            {
                record.session.revoked_at = Some(now);
                revoked.sessions += 1;
            }
        }
        for ((challenge_realm, _), record) in &mut state.mfa_login_challenges {
            if *challenge_realm == realm_id
                && record.challenge.user_id == user_id
                && record.consumed_at.is_none()
            {
                record.consumed_at = Some(now);
                revoked.challenges += 1;
            }
        }
        close_email_change(&mut state, realm_id, user_id, now);
        if revoked.sessions > 0 {
            state.record_audit(audit);
        }
        Ok(revoked)
    }

    async fn list_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<Session>, AuthError> {
        let state = self.state.lock().await;
        let mut sessions: Vec<Session> = state
            .sessions
            .values()
            .filter(|record| {
                record.session.realm_id == realm_id && record.session.user_id == user_id
            })
            .map(|record| record.session.clone())
            .collect();
        sessions.sort_by_key(|session| std::cmp::Reverse(session.created_at));
        Ok(sessions)
    }

    async fn purge_expired(&self, command: PurgeExpired) -> Result<PurgeReport, AuthError> {
        let PurgeExpired {
            before,
            attempts_before,
            limit,
        } = command;
        let limit = usize::try_from(limit).map_err(|_| AuthError::invalid_input())?;
        let mut state = self.state.lock().await;
        let ended: Vec<_> = state
            .sessions
            .iter()
            .filter(|(_, record)| {
                record.session.expires_at < before
                    || record
                        .session
                        .revoked_at
                        .is_some_and(|revoked| revoked < before)
            })
            .map(|(key, _)| *key)
            .take(limit)
            .collect();
        for key in &ended {
            state.sessions.remove(key);
        }
        // Cascade, as the SQL stores do.
        let live: HashSet<(RealmId, SessionId)> = state.sessions.keys().copied().collect();
        state
            .access
            .retain(|(realm_id, _), link| live.contains(&(*realm_id, link.session_id)));
        state
            .refresh
            .retain(|(realm_id, _), link| live.contains(&(*realm_id, link.session_id)));
        state.passkey_ceremonies.retain(|(realm_id, _), record| {
            record
                .ceremony
                .session_id
                .is_none_or(|session_id| live.contains(&(*realm_id, session_id)))
        });
        let mut report = PurgeReport {
            sessions: u64::try_from(ended.len()).map_err(|_| AuthError::storage_unavailable())?,
            ..PurgeReport::default()
        };
        report.tokens += purge_where(&mut state.access, limit, |link| link.expires_at < before)?;
        report.tokens += purge_where(&mut state.refresh, limit, |link| link.expires_at < before)?;
        report.challenges += purge_where(&mut state.challenges, limit, |record| {
            record.challenge.expires_at < before
        })?;
        report.challenges += purge_where(&mut state.email_otp_challenges, limit, |record| {
            record.challenge.expires_at < before
        })?;
        report.challenges += purge_where(&mut state.mfa_login_challenges, limit, |record| {
            record.challenge.expires_at < before
        })?;
        report.challenges += purge_where(&mut state.passkey_ceremonies, limit, |record| {
            record.ceremony.expires_at < before
        })?;
        report.attempts = purge_where(&mut state.attempts, limit, |record| {
            record
                .blocked_until
                .is_none_or(|until| until < attempts_before)
                && record.timestamps.iter().all(|at| *at < attempts_before)
        })?;
        Ok(report)
    }
}

/// Removes up to `limit` entries matching `expired` and counts them.
fn purge_where<K, V>(
    map: &mut HashMap<K, V>,
    limit: usize,
    expired: impl Fn(&V) -> bool,
) -> Result<u64, AuthError>
where
    K: std::hash::Hash + Eq + Clone,
{
    let keys: Vec<K> = map
        .iter()
        .filter(|(_, value)| expired(value))
        .map(|(key, _)| key.clone())
        .take(limit)
        .collect();
    for key in &keys {
        map.remove(key);
    }
    u64::try_from(keys.len()).map_err(|_| AuthError::storage_unavailable())
}

#[async_trait]
impl ChallengeStore for MemoryAuthStore {
    async fn replace_challenge(
        &self,
        realm_id: RealmId,
        challenge: OneTimeChallenge,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        state
            .challenges
            .retain(|(existing_realm, _, kind), record| {
                !(*existing_realm == realm_id
                    && *kind == challenge.kind
                    && record.challenge.user_id == challenge.user_id
                    && record.consumed_at.is_none())
            });
        state.challenges.insert(
            (realm_id, challenge.digest, challenge.kind),
            ChallengeRecord {
                challenge,
                consumed_at: None,
            },
        );
        push_events(&mut state, vec![event]);
        Ok(())
    }

    async fn consume_email_verification(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
        mut audit: AuditRecord,
    ) -> Result<OneTimeOutcome, AuthError> {
        let mut state = self.state.lock().await;
        let key = (
            realm_id,
            digest,
            sdk_auth_core::ChallengeKind::EmailVerification,
        );
        let Some(record) = state.challenges.get_mut(&key) else {
            return Ok(OneTimeOutcome::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(OneTimeOutcome::Reused);
        }
        if record.challenge.expires_at <= now {
            return Ok(OneTimeOutcome::Expired);
        }
        record.consumed_at = Some(now);
        let user_id = record.challenge.user_id;
        let Some(email) = state.user_emails.get(&(realm_id, user_id)).cloned() else {
            return Err(AuthError::storage_unavailable());
        };
        let Some(stored) = state.users.get_mut(&(realm_id, email)) else {
            return Err(AuthError::storage_unavailable());
        };
        stored.user.email_verified = true;
        stored.user.updated_at = now;
        audit.subject_user_id = Some(user_id);
        state.record_audit(audit);
        Ok(OneTimeOutcome::Consumed(user_id))
    }

    async fn reset_password(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        new_password_hash: String,
        now: DateTime<Utc>,
        mut event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError> {
        let mut state = self.state.lock().await;
        let key = (
            realm_id,
            digest,
            sdk_auth_core::ChallengeKind::PasswordReset,
        );
        let Some(record) = state.challenges.get_mut(&key) else {
            return Ok(OneTimeOutcome::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(OneTimeOutcome::Reused);
        }
        if record.challenge.expires_at <= now {
            return Ok(OneTimeOutcome::Expired);
        }
        let user_id = record.challenge.user_id;
        let revision = next_password_revision(&state, realm_id, user_id)?;
        let Some(email) = state.user_emails.get(&(realm_id, user_id)).cloned() else {
            return Err(AuthError::storage_unavailable());
        };
        let Some(stored) = state.users.get_mut(&(realm_id, email)) else {
            return Err(AuthError::storage_unavailable());
        };
        stored.password_hash = Some(new_password_hash);
        stored.user.updated_at = now;
        state
            .password_revisions
            .insert((realm_id, user_id), revision);
        state
            .challenges
            .get_mut(&key)
            .ok_or_else(AuthError::storage_unavailable)?
            .consumed_at = Some(now);
        // A persisted password proof must not create access after recovery.
        for ((challenge_realm, _), challenge) in &mut state.mfa_login_challenges {
            if *challenge_realm == realm_id
                && challenge.challenge.user_id == user_id
                && challenge.consumed_at.is_none()
            {
                challenge.consumed_at = Some(now);
            }
        }
        state.totp_enrollments.remove(&(realm_id, user_id));
        for ((session_realm, _), session) in &mut state.sessions {
            if *session_realm == realm_id && session.session.user_id == user_id {
                session.session.revoked_at = Some(now);
            }
        }
        for ((device_realm, _), device) in &mut state.trusted_devices {
            if *device_realm == realm_id && device.user_id == user_id {
                device.revoked_at = Some(now);
            }
        }
        consume_email_otp(&mut state, realm_id, user_id, now);
        close_email_change(&mut state, realm_id, user_id, now);
        event.user_id = user_id;
        push_events(&mut state, vec![event]);
        Ok(OneTimeOutcome::Consumed(user_id))
    }

    async fn find_password_reset_owner(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        let state = self.state.lock().await;
        Ok(state
            .challenges
            .get(&(
                realm_id,
                digest,
                sdk_auth_core::ChallengeKind::PasswordReset,
            ))
            .filter(|record| record.consumed_at.is_none() && record.challenge.expires_at > now)
            .map(|record| record.challenge.user_id))
    }
}

#[async_trait]
impl EmailOtpStore for MemoryAuthStore {
    async fn replace_email_otp(
        &self,
        mut challenge: StoredEmailOtpChallenge,
        event: AuthEvent,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let mut state = self.state.lock().await;
        state
            .email_otp_challenges
            .retain(|_, record| record.challenge.expires_at + chrono::Duration::days(1) > now);
        let key = (challenge.realm_id, challenge.email.normalized().to_owned());
        if let Some(current) = state.email_otp_challenges.get(&key)
            && current.consumed_at.is_none()
            && current.challenge.expires_at > now
        {
            if current.challenge.attempts >= current.challenge.max_attempts {
                return Ok(AttemptDecision::BlockedUntil(current.challenge.expires_at));
            }
            challenge.attempts = current.challenge.attempts;
            challenge.created_at = current.challenge.created_at;
        }
        state.email_otp_challenges.insert(
            key,
            EmailOtpRecord {
                challenge,
                consumed_at: None,
            },
        );
        push_events(&mut state, vec![event]);
        Ok(AttemptDecision::Allowed)
    }

    async fn load_email_otp(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        now: DateTime<Utc>,
    ) -> Result<EmailOtpLookup, AuthError> {
        let state = self.state.lock().await;
        let Some(record) = state
            .email_otp_challenges
            .get(&(realm_id, normalized_email.to_owned()))
        else {
            return Ok(EmailOtpLookup::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(EmailOtpLookup::Reused);
        }
        if record.challenge.expires_at <= now {
            return Ok(EmailOtpLookup::Expired);
        }
        if record.challenge.attempts >= record.challenge.max_attempts {
            return Ok(EmailOtpLookup::RateLimited);
        }
        Ok(EmailOtpLookup::Active(record.challenge.clone()))
    }

    async fn complete_email_otp(
        &self,
        command: CompleteEmailOtp,
    ) -> Result<EmailOtpCompletionOutcome, AuthError> {
        let mut state = self.state.lock().await;
        let key = (command.realm_id, command.normalized_email.clone());
        let Some(snapshot) = state
            .email_otp_challenges
            .get(&key)
            .map(|record| (record.challenge.clone(), record.consumed_at))
        else {
            return Ok(EmailOtpCompletionOutcome::Invalid);
        };
        let (challenge, consumed_at) = snapshot;
        if consumed_at.is_some() {
            return Ok(EmailOtpCompletionOutcome::Reused);
        }
        if challenge.expires_at <= command.now {
            return Ok(EmailOtpCompletionOutcome::Expired);
        }
        if challenge.attempts >= challenge.max_attempts {
            return Ok(EmailOtpCompletionOutcome::RateLimited);
        }
        if !challenge.digest.constant_time_eq(&command.presented_digest) {
            let Some(record) = state.email_otp_challenges.get_mut(&key) else {
                return Err(AuthError::storage_unavailable());
            };
            record.challenge.attempts = record.challenge.attempts.saturating_add(1);
            return Ok(
                if record.challenge.attempts >= record.challenge.max_attempts {
                    EmailOtpCompletionOutcome::RateLimited
                } else {
                    EmailOtpCompletionOutcome::Invalid
                },
            );
        }
        if command.consume_without_session {
            if command.new_user.is_some() || challenge.creates_user {
                return Err(AuthError::storage_unavailable());
            }
            let user_key = (command.realm_id, command.normalized_email.clone());
            let matches_user = state
                .users
                .get(&user_key)
                .is_some_and(|stored| stored.user.id == challenge.user_id);
            if !matches_user {
                return Ok(EmailOtpCompletionOutcome::Invalid);
            }
            state.email_otp_challenges.remove(&key);
            return Ok(EmailOtpCompletionOutcome::Invalid);
        }
        if challenge.user_id != command.session.session.user_id
            || challenge.realm_id != command.session.session.realm_id
            || challenge.email.normalized() != command.normalized_email
        {
            return Err(AuthError::storage_unavailable());
        }
        let user_key = (command.realm_id, command.normalized_email.clone());
        let mut user = match (&command.new_user, challenge.creates_user) {
            (Some(user), true)
                if user.id == challenge.user_id
                    && user.realm_id == command.realm_id
                    && user.email.normalized() == command.normalized_email
                    && user.email_verified
                    && !state.users.contains_key(&user_key) =>
            {
                user.clone()
            }
            (None, false) => {
                let Some(stored) = state.users.get(&user_key) else {
                    return Ok(EmailOtpCompletionOutcome::Invalid);
                };
                if stored.user.id != challenge.user_id {
                    return Ok(EmailOtpCompletionOutcome::Invalid);
                }
                stored.user.clone()
            }
            _ => return Ok(EmailOtpCompletionOutcome::Invalid),
        };
        let unproven = !user.email_verified;
        user.email_verified = true;
        user.updated_at = command.now;
        let session_key = (command.realm_id, command.session.session.id);
        if state.sessions.contains_key(&session_key)
            || state
                .access
                .contains_key(&(command.realm_id, command.session.access.digest))
            || state
                .refresh
                .contains_key(&(command.realm_id, command.session.refresh_digest))
        {
            return Err(conflict("authentication token identifier already exists"));
        }
        if unproven {
            end_unproven_access(&mut state, command.realm_id, user.id, command.now)?;
        }
        if let Some(new_user) = command.new_user {
            state.user_emails.insert(
                (new_user.realm_id, new_user.id),
                new_user.email.normalized().to_owned(),
            );
            state.users.insert(
                user_key,
                StoredUser {
                    user: user.clone(),
                    password_hash: None,
                },
            );
        } else if let Some(stored) = state.users.get_mut(&user_key) {
            stored.user = user.clone();
            if unproven {
                stored.password_hash = None;
            }
        }
        let Some(record) = state.email_otp_challenges.get_mut(&key) else {
            return Err(AuthError::storage_unavailable());
        };
        record.consumed_at = Some(command.now);
        if let Some(event) = command.registration_event {
            push_events(&mut state, vec![event]);
        }
        let session = command.session.session.clone();
        insert_session(&mut state, command.session)?;
        Ok(EmailOtpCompletionOutcome::Completed {
            user,
            session: Box::new(session),
        })
    }
}

#[async_trait]
impl RateLimitStore for MemoryAuthStore {
    async fn record_login_attempt(
        &self,
        realm_id: RealmId,
        subject: &str,
        network_hash: Option<&str>,
        now: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<AttemptDecision, AuthError> {
        let mut state = self.state.lock().await;
        let account_key = (realm_id, subject.to_owned(), "account".to_owned());
        let account = update_attempt(&mut state.attempts, account_key, now, policy);
        let Some(network_hash) = network_hash else {
            return Ok(account);
        };
        let network_key = (realm_id, network_hash.to_owned(), "network".to_owned());
        let network = update_attempt(&mut state.attempts, network_key, now, policy);
        Ok(later_block(account, network))
    }

    async fn clear_login_attempts(
        &self,
        realm_id: RealmId,
        subject: &str,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        state
            .attempts
            .retain(|(candidate_realm, candidate_subject, scope), _| {
                *candidate_realm != realm_id || candidate_subject != subject || scope != "account"
            });
        Ok(())
    }

    async fn release_network_attempt(
        &self,
        realm_id: RealmId,
        network_hash: &str,
        attempted_at: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let key = (realm_id, network_hash.to_owned(), "network".to_owned());
        release_attempt(&mut state.attempts, key, attempted_at, policy);
        Ok(())
    }

    async fn record_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let mut state = self.state.lock().await;
        let blocked = keys
            .iter()
            .filter_map(|key| {
                state
                    .attempts
                    .get(&attempt_key(realm_id, key.subject))
                    .and_then(|record| record.blocked_until)
                    .filter(|until| *until > now)
            })
            .max();
        if let Some(until) = blocked {
            return Ok(AttemptDecision::BlockedUntil(until));
        }
        let mut decision = AttemptDecision::Allowed;
        for key in keys {
            let recorded = update_attempt(
                &mut state.attempts,
                attempt_key(realm_id, key.subject),
                now,
                key.policy,
            );
            decision = decision.later(recorded);
        }
        Ok(decision)
    }

    async fn release_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        for key in keys {
            release_attempt(
                &mut state.attempts,
                attempt_key(realm_id, key.subject),
                attempted_at,
                key.policy,
            );
        }
        Ok(())
    }
}

#[async_trait]
impl EventStore for MemoryAuthStore {
    async fn pending_events(&self, limit: u32) -> Result<Vec<AuthEvent>, AuthError> {
        let state = self.state.lock().await;
        Ok(state
            .events
            .iter()
            .filter(|record| record.delivered_at.is_none() && record.claim_id.is_none())
            .take(limit as usize)
            .map(|record| record.event.clone())
            .collect())
    }

    async fn acknowledge_event(
        &self,
        event_id: EventId,
        delivered_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(record) = state
            .events
            .iter_mut()
            .find(|record| record.event.id == event_id)
        else {
            return Ok(false);
        };
        if record.delivered_at.is_some()
            || record
                .lease_expires_at
                .is_some_and(|lease_expires_at| lease_expires_at > delivered_at)
        {
            return Ok(false);
        }
        record.delivered_at = Some(delivered_at);
        record.claim_id = None;
        record._consumer_id = None;
        record.lease_expires_at = None;
        Ok(true)
    }
}

#[async_trait]
impl LeasedEventStore for MemoryAuthStore {
    async fn claim_events(
        &self,
        request: ClaimEventsRequest,
        claim_id: OutboxClaimId,
        now: DateTime<Utc>,
    ) -> Result<Vec<ClaimedEvent>, AuthError> {
        let mut state = self.state.lock().await;
        let lease_expires_at = now + request.lease_duration;
        let mut claimed = Vec::new();
        for record in &mut state.events {
            if claimed.len() >= request.limit as usize || record.delivered_at.is_some() {
                continue;
            }
            if record
                .lease_expires_at
                .is_some_and(|expires_at| expires_at > now)
            {
                continue;
            }
            record.claim_id = Some(claim_id);
            record._consumer_id = Some(request.consumer_id.clone());
            record.lease_expires_at = Some(lease_expires_at);
            claimed.push(ClaimedEvent {
                event: record.event.clone(),
                claim_id,
                lease_expires_at,
            });
        }
        Ok(claimed)
    }

    async fn acknowledge_claim(
        &self,
        event_id: EventId,
        claim_id: OutboxClaimId,
        delivered_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(record) = state
            .events
            .iter_mut()
            .find(|record| record.event.id == event_id)
        else {
            return Ok(false);
        };
        if record.delivered_at.is_some()
            || record.claim_id != Some(claim_id)
            || !record
                .lease_expires_at
                .is_some_and(|expires_at| expires_at > delivered_at)
        {
            return Ok(false);
        }
        record.delivered_at = Some(delivered_at);
        record.claim_id = None;
        record._consumer_id = None;
        record.lease_expires_at = None;
        Ok(true)
    }

    async fn release_claim(&self, claim_id: OutboxClaimId) -> Result<u64, AuthError> {
        let mut state = self.state.lock().await;
        let mut released = 0_u64;
        for record in &mut state.events {
            if record.delivered_at.is_none() && record.claim_id == Some(claim_id) {
                record.claim_id = None;
                record._consumer_id = None;
                record.lease_expires_at = None;
                released = released.saturating_add(1);
            }
        }
        Ok(released)
    }
}

#[async_trait]
impl AuditStore for MemoryAuthStore {
    async fn list_audit_records(
        &self,
        realm_id: RealmId,
        before: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        let state = self.state.lock().await;
        let mut records: Vec<_> = state
            .audit_records
            .iter()
            .filter(|record| {
                record.realm_id == realm_id
                    && before.is_none_or(|instant| record.occurred_at < instant)
            })
            .cloned()
            .collect();
        records.sort_by(|left, right| {
            right
                .occurred_at
                .cmp(&left.occurred_at)
                .then_with(|| right.id.to_string().cmp(&left.id.to_string()))
        });
        records.truncate(limit as usize);
        Ok(records)
    }

    async fn list_user_audit_records(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        before: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        if limit == 0 || limit > 1_000 {
            return Err(AuthError::invalid_input());
        }
        let state = self.state.lock().await;
        let mut records: Vec<_> = state
            .audit_records
            .iter()
            .filter(|record| {
                record.realm_id == realm_id
                    && (record.subject_user_id == Some(user_id)
                        || record.actor == AuditActor::User(user_id))
                    && before.is_none_or(|instant| record.occurred_at < instant)
            })
            .cloned()
            .collect();
        records.sort_by(|left, right| {
            right
                .occurred_at
                .cmp(&left.occurred_at)
                .then_with(|| right.id.to_string().cmp(&left.id.to_string()))
        });
        records.truncate(limit as usize);
        Ok(records)
    }

    async fn append_audit(&self, audit: AuditRecord) -> Result<(), AuthError> {
        self.state.lock().await.record_audit(audit);
        Ok(())
    }
}

#[async_trait]
impl MfaStore for MemoryAuthStore {
    async fn find_totp_factor(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredTotpFactor>, AuthError> {
        let state = self.state.lock().await;
        Ok(state.totp_factors.get(&(realm_id, user_id)).cloned())
    }

    async fn replace_totp_enrollment(
        &self,
        enrollment: PendingTotpEnrollment,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let key = (enrollment.realm_id, enrollment.user_id);
        let has_factor = state.totp_factors.contains_key(&key);
        if has_factor != enrollment.replacing {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "MFA enrollment conflicts with current factor state",
                false,
            ));
        }
        state.totp_enrollments.insert(key, enrollment);
        Ok(())
    }

    async fn find_totp_enrollment(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        enrollment_id: MfaEnrollmentId,
    ) -> Result<Option<PendingTotpEnrollment>, AuthError> {
        let state = self.state.lock().await;
        Ok(state
            .totp_enrollments
            .get(&(realm_id, user_id))
            .filter(|enrollment| enrollment.id == enrollment_id)
            .cloned())
    }

    async fn record_totp_enrollment_failure(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        enrollment_id: MfaEnrollmentId,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let mut state = self.state.lock().await;
        let Some(enrollment) = state.totp_enrollments.get_mut(&(realm_id, user_id)) else {
            return Ok(AttemptDecision::BlockedUntil(now));
        };
        if enrollment.id != enrollment_id || enrollment.expires_at <= now {
            return Ok(AttemptDecision::BlockedUntil(now));
        }
        enrollment.attempts = enrollment.attempts.saturating_add(1);
        if enrollment.attempts >= enrollment.max_attempts {
            Ok(AttemptDecision::BlockedUntil(enrollment.expires_at))
        } else {
            Ok(AttemptDecision::Allowed)
        }
    }

    async fn activate_totp(
        &self,
        command: ActivateTotp,
    ) -> Result<MfaEnrollmentOutcome, AuthError> {
        let mut state = self.state.lock().await;
        let key = (command.factor.realm_id, command.factor.user_id);
        let Some(enrollment) = state.totp_enrollments.get(&key).cloned() else {
            return Ok(MfaEnrollmentOutcome::Invalid);
        };
        if enrollment.id != command.enrollment_id
            || enrollment.replacing != state.totp_factors.contains_key(&key)
        {
            return Ok(MfaEnrollmentOutcome::Invalid);
        }
        if enrollment.expires_at <= command.now {
            return Ok(MfaEnrollmentOutcome::Expired);
        }
        if enrollment.attempts >= enrollment.max_attempts {
            return Ok(MfaEnrollmentOutcome::RateLimited);
        }
        let Some(current) = state
            .sessions
            .get_mut(&(command.factor.realm_id, command.current_session_id))
        else {
            return Ok(MfaEnrollmentOutcome::Invalid);
        };
        if current.session.user_id != command.factor.user_id
            || current.session.revoked_at.is_some()
            || current.session.expires_at <= command.now
        {
            return Ok(MfaEnrollmentOutcome::Invalid);
        }
        current.session.authentication_method = AuthenticationMethod::PasswordTotp;
        current.session.second_factor_verified_at = Some(command.now);
        for ((session_realm, session_id), record) in &mut state.sessions {
            if *session_realm == command.factor.realm_id
                && record.session.user_id == command.factor.user_id
                && *session_id != command.current_session_id
                && record.session.revoked_at.is_none()
            {
                record.session.revoked_at = Some(command.now);
            }
        }
        for ((device_realm, _), device) in &mut state.trusted_devices {
            if *device_realm == command.factor.realm_id
                && device.user_id == command.factor.user_id
                && device.revoked_at.is_none()
            {
                device.revoked_at = Some(command.now);
            }
        }
        state
            .recovery_codes
            .retain(|(realm, user, _), _| *realm != key.0 || *user != key.1);
        for digest in command.recovery_digests {
            state.recovery_codes.insert((key.0, key.1, digest), None);
        }
        state.totp_factors.insert(key, command.factor);
        state.totp_enrollments.remove(&key);
        if let Some(trusted) = command.trusted_device {
            insert_trusted_device(&mut state, trusted)?;
        }
        push_events(&mut state, command.events);
        Ok(MfaEnrollmentOutcome::Activated)
    }

    async fn create_mfa_login_challenge(
        &self,
        challenge: StoredMfaLoginChallenge,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        insert_mfa_challenge(&mut state, challenge);
        Ok(())
    }

    async fn load_mfa_login_challenge(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<MfaChallengeLookup, AuthError> {
        let state = self.state.lock().await;
        let Some(record) = state.mfa_login_challenges.get(&(realm_id, digest)) else {
            return Ok(MfaChallengeLookup::Invalid);
        };
        if record.consumed_at.is_some()
            || record.password_revision
                != password_revision(&state, realm_id, record.challenge.user_id)
        {
            return Ok(MfaChallengeLookup::Invalid);
        }
        if record.challenge.expires_at <= now {
            return Ok(MfaChallengeLookup::Expired);
        }
        if record.challenge.attempts >= record.challenge.max_attempts {
            return Ok(MfaChallengeLookup::RateLimited);
        }
        let Some(factor) = state
            .totp_factors
            .get(&(realm_id, record.challenge.user_id))
            .cloned()
        else {
            return Ok(MfaChallengeLookup::Invalid);
        };
        Ok(MfaChallengeLookup::Active {
            challenge: Box::new(record.challenge.clone()),
            factor: Box::new(factor),
            password_revision: record.password_revision,
        })
    }

    async fn record_mfa_login_failure(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let mut state = self.state.lock().await;
        let Some(record) = state.mfa_login_challenges.get_mut(&(realm_id, digest)) else {
            return Ok(AttemptDecision::BlockedUntil(now));
        };
        if record.consumed_at.is_some() || record.challenge.expires_at <= now {
            return Ok(AttemptDecision::BlockedUntil(now));
        }
        record.challenge.attempts = record.challenge.attempts.saturating_add(1);
        if record.challenge.attempts >= record.challenge.max_attempts {
            Ok(AttemptDecision::BlockedUntil(record.challenge.expires_at))
        } else {
            Ok(AttemptDecision::Allowed)
        }
    }

    async fn complete_mfa_login(
        &self,
        command: CompleteMfaLogin,
    ) -> Result<MfaCompletionOutcome, AuthError> {
        let mut state = self.state.lock().await;
        let realm_id = command.session.session.realm_id;
        let user_id = command.session.session.user_id;
        let Some(record) = state
            .mfa_login_challenges
            .get(&(realm_id, command.challenge_digest))
        else {
            return Ok(MfaCompletionOutcome::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(MfaCompletionOutcome::Reused);
        }
        if record.challenge.user_id != user_id {
            return Ok(MfaCompletionOutcome::Invalid);
        }
        if record.challenge.flow_binding.is_some() {
            return Ok(MfaCompletionOutcome::Invalid);
        }
        if record.password_revision != password_revision(&state, realm_id, user_id) {
            return Ok(MfaCompletionOutcome::Invalid);
        }
        if record.challenge.expires_at <= command.now {
            return Ok(MfaCompletionOutcome::Expired);
        }
        if record.challenge.attempts >= record.challenge.max_attempts {
            return Ok(MfaCompletionOutcome::RateLimited);
        }
        match command.proof {
            VerifiedMfaProof::Totp { factor_id, counter } => {
                let Some(factor) = state.totp_factors.get_mut(&(realm_id, user_id)) else {
                    return Ok(MfaCompletionOutcome::Invalid);
                };
                if factor.id != factor_id {
                    return Ok(MfaCompletionOutcome::Invalid);
                }
                if factor
                    .last_accepted_counter
                    .is_some_and(|last| counter <= last)
                {
                    return Ok(MfaCompletionOutcome::Reused);
                }
                factor.last_accepted_counter = Some(counter);
                factor.updated_at = command.now;
            }
            VerifiedMfaProof::RecoveryCode(digest) => {
                let Some(consumed_at) = state.recovery_codes.get_mut(&(realm_id, user_id, digest))
                else {
                    return Ok(MfaCompletionOutcome::Invalid);
                };
                if consumed_at.is_some() {
                    return Ok(MfaCompletionOutcome::Reused);
                }
                *consumed_at = Some(command.now);
            }
        }
        let Some(record) = state
            .mfa_login_challenges
            .get_mut(&(realm_id, command.challenge_digest))
        else {
            return Err(AuthError::storage_unavailable());
        };
        record.consumed_at = Some(command.now);
        let session = command.session.session.clone();
        insert_session(&mut state, command.session)?;
        let trusted_device = command
            .trusted_device
            .map(|trusted| insert_trusted_device(&mut state, trusted))
            .transpose()?;
        push_events(&mut state, command.events);
        Ok(MfaCompletionOutcome::Completed {
            session: Box::new(session),
            trusted_device: trusted_device.map(Box::new),
        })
    }

    async fn complete_flow_mfa_login(
        &self,
        command: FlowBoundMfaCompletion,
    ) -> Result<MfaCompletionOutcome, AuthError> {
        command.validate()?;
        let mut state = self.state.lock().await;
        let completion = &command.completion;
        let realm_id = completion.session.session.realm_id;
        let user_id = completion.session.session.user_id;
        let Some(record) = state
            .mfa_login_challenges
            .get(&(realm_id, completion.challenge_digest))
        else {
            return Ok(MfaCompletionOutcome::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(MfaCompletionOutcome::Reused);
        }
        let challenge = record.challenge.clone();
        if record.password_revision != password_revision(&state, realm_id, user_id) {
            return Ok(MfaCompletionOutcome::Invalid);
        }
        if challenge.expires_at <= completion.now {
            return Ok(MfaCompletionOutcome::Expired);
        }
        if challenge.attempts >= challenge.max_attempts {
            return Ok(MfaCompletionOutcome::RateLimited);
        }
        let flow_key = (command.flow.realm_id, command.flow.flow_id);
        let mut flow = state.auth_flows.get(&flow_key).cloned().ok_or_else(|| {
            AuthError::new(
                ErrorCode::TokenInvalid,
                "authentication flow is invalid",
                false,
            )
        })?;
        command.validate_flow(&challenge, &flow)?;
        flow.advance(
            command.flow.expected_revision,
            sdk_auth_core::AuthFlowStepKind::VerifySecondFactor,
            completion.now,
        )?;

        // Validate every fallible insertion before mutating the proof. Holding
        // the mutex makes the subsequent writes one indivisible section.
        let session_key = (realm_id, completion.session.session.id);
        if state.sessions.contains_key(&session_key)
            || state
                .access
                .contains_key(&(realm_id, completion.session.access.digest))
            || state
                .refresh
                .contains_key(&(realm_id, completion.session.refresh_digest))
            || completion.trusted_device.as_ref().is_some_and(|trusted| {
                state
                    .trusted_devices
                    .contains_key(&(realm_id, trusted.device.id))
                    || state
                        .trusted_tokens
                        .contains_key(&(realm_id, trusted.token_digest))
            })
        {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "authentication grant already exists",
                false,
            ));
        }
        if let Some(receipt) = &command.receipt
            && state.flow_receipts.contains_key(&(
                receipt.realm_id,
                receipt.flow_id,
                receipt.operation,
            ))
        {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "authentication flow result exists",
                false,
            ));
        }
        match completion.proof {
            VerifiedMfaProof::Totp { factor_id, counter } => {
                let Some(factor) = state.totp_factors.get(&(realm_id, user_id)) else {
                    return Ok(MfaCompletionOutcome::Invalid);
                };
                if factor.id != factor_id {
                    return Ok(MfaCompletionOutcome::Invalid);
                }
                if factor
                    .last_accepted_counter
                    .is_some_and(|last| counter <= last)
                {
                    return Ok(MfaCompletionOutcome::Reused);
                }
            }
            VerifiedMfaProof::RecoveryCode(digest) => {
                let Some(consumed_at) = state.recovery_codes.get(&(realm_id, user_id, digest))
                else {
                    return Ok(MfaCompletionOutcome::Invalid);
                };
                if consumed_at.is_some() {
                    return Ok(MfaCompletionOutcome::Reused);
                }
            }
        }
        let session = completion.session.session.clone();
        let trusted_device = completion
            .trusted_device
            .as_ref()
            .map(|trusted| trusted.device.clone());
        insert_session(&mut state, completion.session.clone())?;
        if let Some(trusted) = completion.trusted_device.clone() {
            insert_trusted_device(&mut state, trusted)?;
        }
        match completion.proof {
            VerifiedMfaProof::Totp { counter, .. } => {
                let factor = state
                    .totp_factors
                    .get_mut(&(realm_id, user_id))
                    .ok_or_else(AuthError::storage_unavailable)?;
                factor.last_accepted_counter = Some(counter);
                factor.updated_at = completion.now;
            }
            VerifiedMfaProof::RecoveryCode(digest) => {
                let consumed_at = state
                    .recovery_codes
                    .get_mut(&(realm_id, user_id, digest))
                    .ok_or_else(AuthError::storage_unavailable)?;
                *consumed_at = Some(completion.now);
            }
        }
        state
            .mfa_login_challenges
            .get_mut(&(realm_id, completion.challenge_digest))
            .ok_or_else(AuthError::storage_unavailable)?
            .consumed_at = Some(completion.now);
        state.auth_flows.insert(flow_key, flow);
        push_events(&mut state, completion.events.clone());
        if let Some(receipt) = command.receipt {
            state.flow_receipts.insert(
                (receipt.realm_id, receipt.flow_id, receipt.operation),
                receipt,
            );
        }
        Ok(MfaCompletionOutcome::Completed {
            session: Box::new(session),
            trusted_device: trusted_device.map(Box::new),
        })
    }

    async fn rotate_trusted_and_create_session(
        &self,
        command: RotateTrustedLogin,
    ) -> Result<TrustedLoginOutcome, AuthError> {
        let mut state = self.state.lock().await;
        rotate_trusted_login(&mut state, command)
    }

    async fn accept_management_totp(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        factor_id: MfaFactorId,
        counter: u64,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(factor) = state.totp_factors.get_mut(&(realm_id, user_id)) else {
            return Ok(false);
        };
        if factor.id != factor_id
            || factor
                .last_accepted_counter
                .is_some_and(|last| counter <= last)
        {
            return Ok(false);
        }
        factor.last_accepted_counter = Some(counter);
        Ok(true)
    }

    async fn consume_management_recovery(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        digest: TokenDigest,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(consumed_at) = state.recovery_codes.get_mut(&(realm_id, user_id, digest)) else {
            return Ok(false);
        };
        if consumed_at.is_some() {
            return Ok(false);
        }
        *consumed_at = Some(event.created_at);
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn replace_recovery_codes(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        proof: VerifiedManagementProof,
        digests: Vec<TokenDigest>,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        if !state.totp_factors.contains_key(&(realm_id, user_id)) {
            return Err(AuthError::new(
                ErrorCode::MfaNotEnrolled,
                "MFA is not enrolled",
                false,
            ));
        }
        let session_active = state
            .sessions
            .get(&(realm_id, session_id))
            .is_some_and(|record| {
                record.session.user_id == user_id
                    && record.session.revoked_at.is_none()
                    && record.session.expires_at > event.created_at
            });
        if !session_active {
            return Err(AuthError::invalid_credentials());
        }
        consume_management_proof(&mut state, realm_id, user_id, proof)?;
        state
            .recovery_codes
            .retain(|(realm, user, _), _| *realm != realm_id || *user != user_id);
        for digest in digests {
            state
                .recovery_codes
                .insert((realm_id, user_id, digest), None);
        }
        push_events(&mut state, vec![event]);
        Ok(())
    }

    async fn disable_mfa(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        proof: VerifiedManagementProof,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let session_active = state
            .sessions
            .get(&(realm_id, session_id))
            .is_some_and(|record| {
                record.session.user_id == user_id
                    && record.session.revoked_at.is_none()
                    && record.session.expires_at > now
            });
        if !session_active {
            return Err(AuthError::invalid_credentials());
        }
        if !state.totp_factors.contains_key(&(realm_id, user_id)) {
            return Ok(false);
        }
        consume_management_proof(&mut state, realm_id, user_id, proof)?;
        if state.totp_factors.remove(&(realm_id, user_id)).is_none() {
            return Ok(false);
        }
        state.totp_enrollments.remove(&(realm_id, user_id));
        state
            .recovery_codes
            .retain(|(realm, user, _), _| *realm != realm_id || *user != user_id);
        state.mfa_login_challenges.retain(|_, challenge| {
            challenge.challenge.realm_id != realm_id || challenge.challenge.user_id != user_id
        });
        revoke_user_state(&mut state, realm_id, user_id, now);
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn trusted_device_owner(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        let state = self.state.lock().await;
        let Some(token) = state.trusted_tokens.get(&(realm_id, digest)) else {
            return Ok(None);
        };
        if token.consumed_at.is_some() {
            return Ok(None);
        }
        Ok(state
            .trusted_devices
            .get(&(realm_id, token.trusted_device_id))
            .filter(|device| device.revoked_at.is_none() && device.expires_at > now)
            .map(|device| device.user_id))
    }

    async fn list_trusted_devices(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<TrustedDevice>, AuthError> {
        let state = self.state.lock().await;
        let mut devices: Vec<_> = state
            .trusted_devices
            .values()
            .filter(|device| device.realm_id == realm_id && device.user_id == user_id)
            .cloned()
            .collect();
        devices.sort_by_key(|device| std::cmp::Reverse(device.created_at));
        Ok(devices)
    }

    async fn revoke_trusted_device(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        trusted_device_id: TrustedDeviceId,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(device) = state
            .trusted_devices
            .get_mut(&(realm_id, trusted_device_id))
        else {
            return Ok(false);
        };
        if device.user_id != user_id {
            return Ok(false);
        }
        if device.revoked_at.is_none() {
            device.revoked_at = Some(now);
            push_events(&mut state, vec![event]);
        }
        Ok(true)
    }

    async fn factors_needing_rewrap(
        &self,
        realm_id: RealmId,
        active_key_id: &str,
        after: Option<MfaFactorId>,
        limit: u32,
    ) -> Result<Vec<StoredTotpFactor>, AuthError> {
        let state = self.state.lock().await;
        let mut factors: Vec<_> = state
            .totp_factors
            .values()
            .filter(|factor| {
                factor.realm_id == realm_id
                    && factor.sealed_seed.key_id() != active_key_id
                    && after.is_none_or(|after| factor.id.as_uuid() > after.as_uuid())
            })
            .cloned()
            .collect();
        factors.sort_by_key(|factor| factor.id.as_uuid());
        factors.truncate(limit as usize);
        Ok(factors)
    }

    async fn update_rewrapped_factor(
        &self,
        factor: StoredTotpFactor,
        expected_key_id: &str,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(current) = state
            .totp_factors
            .get_mut(&(factor.realm_id, factor.user_id))
        else {
            return Ok(false);
        };
        if current.id != factor.id || current.sealed_seed.key_id() != expected_key_id {
            return Ok(false);
        }
        current.sealed_seed = factor.sealed_seed;
        current.updated_at = factor.updated_at;
        Ok(true)
    }
}

#[async_trait]
impl PasskeyStore for MemoryAuthStore {
    async fn replace_passkey_registration(
        &self,
        ceremony: PendingPasskeyCeremony,
    ) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        if ceremony.kind != PasskeyCeremonyKind::Registration || ceremony.session_id.is_none() {
            return Err(AuthError::invalid_input());
        }
        state
            .passkey_ceremonies
            .retain(|_, current| current.ceremony.expires_at > ceremony.created_at);
        state.passkey_ceremonies.retain(|_, current| {
            current.ceremony.kind != PasskeyCeremonyKind::Registration
                || current.ceremony.realm_id != ceremony.realm_id
                || current.ceremony.user_id != ceremony.user_id
                || current.ceremony.session_id != ceremony.session_id
                || current.consumed_at.is_some()
        });
        state.passkey_ceremonies.insert(
            (ceremony.realm_id, ceremony.digest),
            PasskeyCeremonyRecord {
                ceremony,
                consumed_at: None,
            },
        );
        Ok(())
    }

    async fn create_passkey_authentication(
        &self,
        ceremony: PendingPasskeyCeremony,
    ) -> Result<(), AuthError> {
        if ceremony.kind != PasskeyCeremonyKind::Authentication || ceremony.session_id.is_some() {
            return Err(AuthError::invalid_input());
        }
        let mut state = self.state.lock().await;
        state
            .passkey_ceremonies
            .retain(|_, current| current.ceremony.expires_at > ceremony.created_at);
        let key = (ceremony.realm_id, ceremony.digest);
        if state.passkey_ceremonies.contains_key(&key) {
            return Err(conflict("WebAuthn ceremony identifier already exists"));
        }
        state.passkey_ceremonies.insert(
            key,
            PasskeyCeremonyRecord {
                ceremony,
                consumed_at: None,
            },
        );
        Ok(())
    }

    async fn load_passkey_ceremony(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        kind: PasskeyCeremonyKind,
        now: DateTime<Utc>,
    ) -> Result<PasskeyCeremonyLookup, AuthError> {
        let state = self.state.lock().await;
        let Some(record) = state.passkey_ceremonies.get(&(realm_id, digest)) else {
            return Ok(PasskeyCeremonyLookup::Invalid);
        };
        if record.ceremony.kind != kind {
            return Ok(PasskeyCeremonyLookup::Invalid);
        }
        if record.consumed_at.is_some() {
            return Ok(PasskeyCeremonyLookup::Reused);
        }
        if record.ceremony.expires_at <= now {
            return Ok(PasskeyCeremonyLookup::Expired);
        }
        if record.ceremony.attempts >= record.ceremony.max_attempts {
            return Ok(PasskeyCeremonyLookup::RateLimited);
        }
        Ok(PasskeyCeremonyLookup::Active(Box::new(
            record.ceremony.clone(),
        )))
    }

    async fn record_passkey_failure(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let mut state = self.state.lock().await;
        let Some(record) = state.passkey_ceremonies.get_mut(&(realm_id, digest)) else {
            return Ok(AttemptDecision::Allowed);
        };
        if record.consumed_at.is_some() || record.ceremony.expires_at <= now {
            return Ok(AttemptDecision::Allowed);
        }
        record.ceremony.attempts = record.ceremony.attempts.saturating_add(1);
        if record.ceremony.attempts >= record.ceremony.max_attempts {
            Ok(AttemptDecision::BlockedUntil(record.ceremony.expires_at))
        } else {
            Ok(AttemptDecision::Allowed)
        }
    }

    async fn list_stored_passkeys(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<StoredPasskey>, AuthError> {
        let state = self.state.lock().await;
        Ok(state
            .passkeys
            .values()
            .filter(|credential| {
                credential.passkey.realm_id == realm_id
                    && credential.passkey.user_id == user_id
                    && credential.passkey.revoked_at.is_none()
            })
            .cloned()
            .collect())
    }

    async fn complete_passkey_registration(
        &self,
        command: CompletePasskeyRegistration,
    ) -> Result<PasskeyRegistrationOutcome, AuthError> {
        let mut state = self.state.lock().await;
        let realm_id = command.credential.passkey.realm_id;
        let ceremony_key = (realm_id, command.ceremony_digest);
        let Some(record) = state.passkey_ceremonies.get(&ceremony_key) else {
            return Ok(PasskeyRegistrationOutcome::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(PasskeyRegistrationOutcome::Reused);
        }
        if record.ceremony.expires_at <= command.now {
            return Ok(PasskeyRegistrationOutcome::Expired);
        }
        if record.ceremony.attempts >= record.ceremony.max_attempts {
            return Ok(PasskeyRegistrationOutcome::RateLimited);
        }
        if record.ceremony.kind != PasskeyCeremonyKind::Registration
            || record.ceremony.user_id != command.credential.passkey.user_id
            || record.ceremony.provider_id != command.credential.provider_id
        {
            return Ok(PasskeyRegistrationOutcome::Invalid);
        }
        if state
            .passkey_credential_ids
            .contains_key(&(realm_id, command.credential.credential_id.clone()))
        {
            if let Some(record) = state.passkey_ceremonies.get_mut(&ceremony_key) {
                record.consumed_at = Some(command.now);
            }
            return Ok(PasskeyRegistrationOutcome::Conflict);
        }
        let passkey_key = (realm_id, command.credential.passkey.id);
        if state.passkeys.contains_key(&passkey_key) {
            return Err(conflict("passkey identifier already exists"));
        }
        let public = command.credential.passkey.clone();
        state.passkey_credential_ids.insert(
            (realm_id, command.credential.credential_id.clone()),
            passkey_key,
        );
        state.passkeys.insert(passkey_key, command.credential);
        if let Some(record) = state.passkey_ceremonies.get_mut(&ceremony_key) {
            record.consumed_at = Some(command.now);
        }
        state.record_audit(command.audit);
        Ok(PasskeyRegistrationOutcome::Completed(Box::new(public)))
    }

    async fn complete_passkey_authentication(
        &self,
        command: CompletePasskeyAuthentication,
    ) -> Result<PasskeyAuthenticationOutcome, AuthError> {
        let mut state = self.state.lock().await;
        let realm_id = command.session.session.realm_id;
        let ceremony_key = (realm_id, command.ceremony_digest);
        let Some(record) = state.passkey_ceremonies.get(&ceremony_key) else {
            return Ok(PasskeyAuthenticationOutcome::Invalid);
        };
        if record.consumed_at.is_some() {
            return Ok(PasskeyAuthenticationOutcome::Reused);
        }
        if record.ceremony.expires_at <= command.now {
            return Ok(PasskeyAuthenticationOutcome::Expired);
        }
        if record.ceremony.attempts >= record.ceremony.max_attempts {
            return Ok(PasskeyAuthenticationOutcome::RateLimited);
        }
        if record.ceremony.kind != PasskeyCeremonyKind::Authentication
            || record.ceremony.user_id != command.session.session.user_id
        {
            return Ok(PasskeyAuthenticationOutcome::Invalid);
        }
        let passkey_key = (realm_id, command.passkey_id);
        let Some(passkey) = state.passkeys.get(&passkey_key) else {
            return Ok(PasskeyAuthenticationOutcome::Invalid);
        };
        if passkey.passkey.user_id != record.ceremony.user_id
            || passkey.passkey.revoked_at.is_some()
            || passkey.provider_id != command.provider_id
            || passkey.credential_format != command.credential_format
        {
            return Ok(PasskeyAuthenticationOutcome::Invalid);
        }
        let clone_suspected = passkey.signature_counter > 0
            && command.signature_counter > 0
            && command.signature_counter <= passkey.signature_counter;
        if clone_suspected {
            if let Some(passkey) = state.passkeys.get_mut(&passkey_key) {
                passkey.passkey.revoked_at = Some(command.now);
            }
            if let Some(record) = state.passkey_ceremonies.get_mut(&ceremony_key) {
                record.consumed_at = Some(command.now);
            }
            state.record_audit(command.clone_audit);
            return Ok(PasskeyAuthenticationOutcome::CloneSuspected);
        }
        let session_key = (realm_id, command.session.session.id);
        if state.sessions.contains_key(&session_key)
            || state
                .access
                .contains_key(&(realm_id, command.session.access.digest))
            || state
                .refresh
                .contains_key(&(realm_id, command.session.refresh_digest))
        {
            return Err(conflict("session credential identifier already exists"));
        }
        if let Some(passkey) = state.passkeys.get_mut(&passkey_key) {
            passkey.credential_blob = command.credential_blob;
            passkey.signature_counter = passkey.signature_counter.max(command.signature_counter);
            passkey.passkey.backup_eligible |= command.backup_eligible;
            passkey.passkey.backed_up = command.backed_up;
            passkey.passkey.last_used_at = Some(command.now);
        }
        if let Some(record) = state.passkey_ceremonies.get_mut(&ceremony_key) {
            record.consumed_at = Some(command.now);
        }
        let session = command.session.session.clone();
        insert_session(&mut state, command.session)?;
        Ok(PasskeyAuthenticationOutcome::Completed(Box::new(session)))
    }

    async fn list_passkeys(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<Passkey>, AuthError> {
        let state = self.state.lock().await;
        let mut values = state
            .passkeys
            .values()
            .filter(|credential| {
                credential.passkey.realm_id == realm_id && credential.passkey.user_id == user_id
            })
            .map(|credential| credential.passkey.clone())
            .collect::<Vec<_>>();
        values.sort_by_key(|value| std::cmp::Reverse(value.created_at));
        Ok(values)
    }

    async fn rename_passkey(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        passkey_id: PasskeyId,
        label: String,
        _updated_at: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(passkey) = state.passkeys.get_mut(&(realm_id, passkey_id)) else {
            return Ok(false);
        };
        if passkey.passkey.user_id != user_id || passkey.passkey.revoked_at.is_some() {
            return Ok(false);
        }
        passkey.passkey.label = label;
        state.record_audit(audit);
        Ok(true)
    }

    async fn revoke_passkey(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        passkey_id: PasskeyId,
        revoked_at: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        let Some(passkey) = state.passkeys.get_mut(&(realm_id, passkey_id)) else {
            return Ok(false);
        };
        if passkey.passkey.user_id != user_id || passkey.passkey.revoked_at.is_some() {
            return Ok(false);
        }
        passkey.passkey.revoked_at = Some(revoked_at);
        state.record_audit(audit);
        Ok(true)
    }
}

#[async_trait]
impl IamStore for MemoryAuthStore {
    async fn iam_initialized(&self, realm_id: RealmId) -> Result<bool, AuthError> {
        Ok(self.state.lock().await.iam_realms.contains(&realm_id))
    }

    async fn bootstrap_iam(&self, command: BootstrapIam) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        if state.iam_realms.contains(&command.realm_id) {
            return Err(conflict("realm IAM is already initialized"));
        }
        if !state
            .user_emails
            .contains_key(&(command.realm_id, command.owner_user_id))
            || command.owner_role.realm_id() != command.realm_id
            || !command.owner_role.reserved()
            || command.permissions.is_empty()
            || command.permissions.len() > MAX_PERMISSIONS_PER_ROLE
        {
            return Err(AuthError::invalid_input());
        }
        let mut keys = HashSet::with_capacity(command.permissions.len());
        for permission in &command.permissions {
            if permission.realm_id() != command.realm_id
                || !permission.enabled()
                || !keys.insert(permission.key().as_str())
            {
                return Err(AuthError::invalid_input());
            }
        }
        let role_id = command.owner_role.id();
        for permission in command.permissions {
            state.permission_keys.insert(
                (command.realm_id, permission.key().as_str().to_owned()),
                permission.id(),
            );
            state
                .role_permissions
                .insert((command.realm_id, role_id, permission.id()));
            state
                .permissions
                .insert((command.realm_id, permission.id()), permission);
        }
        state.role_keys.insert(
            (
                command.realm_id,
                command.owner_role.key().as_str().to_owned(),
            ),
            role_id,
        );
        state
            .roles
            .insert((command.realm_id, role_id), command.owner_role);
        state.principal_roles.insert((
            command.realm_id,
            PrincipalId::User(command.owner_user_id),
            role_id,
        ));
        state.iam_realms.insert(command.realm_id);
        push_events(&mut state, vec![command.event]);
        Ok(())
    }

    async fn principal_permissions(
        &self,
        realm_id: RealmId,
        principal: PrincipalId,
    ) -> Result<Vec<PermissionKey>, AuthError> {
        let state = self.state.lock().await;
        Ok(effective_permissions(&state, realm_id, principal))
    }

    async fn create_permission(&self, command: CreatePermission) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        ensure_actor(
            &state,
            command.permission.realm_id(),
            command.actor_user_id,
            &command.required_permission,
        )?;
        let realm_id = command.permission.realm_id();
        let key = (realm_id, command.permission.key().as_str().to_owned());
        if state.permission_keys.contains_key(&key)
            || state
                .permissions
                .contains_key(&(realm_id, command.permission.id()))
        {
            return Err(conflict("permission already exists"));
        }
        state.permission_keys.insert(key, command.permission.id());
        state
            .permissions
            .insert((realm_id, command.permission.id()), command.permission);
        push_events(&mut state, vec![command.event]);
        Ok(())
    }

    async fn set_permission_enabled(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        permission_id: PermissionId,
        enabled: bool,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        ensure_actor(&state, realm_id, actor_user_id, &required_permission)?;
        if !enabled && permission_is_reserved(&state, realm_id, permission_id) {
            return Err(conflict("reserved IAM permissions cannot be disabled"));
        }
        let Some(current) = state.permissions.get(&(realm_id, permission_id)).cloned() else {
            return Ok(false);
        };
        if current.enabled() == enabled {
            return Ok(true);
        }
        let updated = PermissionDefinition::from_parts(
            realm_id,
            current.id(),
            current.key().clone(),
            current.description(),
            enabled,
            current.created_at(),
            now,
        )?;
        state.permissions.insert((realm_id, permission_id), updated);
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn list_permissions(
        &self,
        realm_id: RealmId,
    ) -> Result<Vec<PermissionDefinition>, AuthError> {
        let state = self.state.lock().await;
        let mut values: Vec<_> = state
            .permissions
            .values()
            .filter(|value| value.realm_id() == realm_id)
            .cloned()
            .collect();
        values.sort_by(|left, right| left.key().cmp(right.key()));
        Ok(values)
    }

    async fn create_role(&self, command: CreateRole) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let realm_id = command.role.realm_id();
        ensure_actor(
            &state,
            realm_id,
            command.actor_user_id,
            &command.required_permission,
        )?;
        let key = (realm_id, command.role.key().as_str().to_owned());
        if command.role.reserved()
            || state.role_keys.contains_key(&key)
            || state.roles.contains_key(&(realm_id, command.role.id()))
        {
            return Err(conflict("role already exists or is reserved"));
        }
        state.role_keys.insert(key, command.role.id());
        state
            .roles
            .insert((realm_id, command.role.id()), command.role);
        push_events(&mut state, vec![command.event]);
        Ok(())
    }

    async fn set_role_enabled(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        role_id: RoleId,
        enabled: bool,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        ensure_actor(&state, realm_id, actor_user_id, &required_permission)?;
        let Some(current) = state.roles.get(&(realm_id, role_id)).cloned() else {
            return Ok(false);
        };
        if current.reserved() {
            return Err(conflict("reserved role cannot be changed"));
        }
        ensure_holds(&state, realm_id, actor_user_id, |role, _| role == role_id)?;
        if current.enabled() == enabled {
            return Ok(true);
        }
        let updated = Role::from_parts(
            realm_id,
            current.id(),
            current.key().clone(),
            current.name(),
            current.description(),
            false,
            enabled,
            current.created_at(),
            now,
        )?;
        state.roles.insert((realm_id, role_id), updated);
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn list_roles(&self, realm_id: RealmId) -> Result<Vec<Role>, AuthError> {
        let state = self.state.lock().await;
        let mut values: Vec<_> = state
            .roles
            .values()
            .filter(|value| value.realm_id() == realm_id)
            .cloned()
            .collect();
        values.sort_by(|left, right| left.key().cmp(right.key()));
        Ok(values)
    }

    async fn set_role_permission(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        role_id: RoleId,
        permission_id: PermissionId,
        granted: bool,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        ensure_actor(&state, realm_id, actor_user_id, &required_permission)?;
        let Some(role) = state.roles.get(&(realm_id, role_id)) else {
            return Ok(false);
        };
        if role.reserved() {
            return Err(conflict("reserved role cannot be changed"));
        }
        if !state.permissions.contains_key(&(realm_id, permission_id)) {
            return Ok(false);
        }
        ensure_holds(&state, realm_id, actor_user_id, |_, permission| {
            permission == permission_id
        })?;
        let key = (realm_id, role_id, permission_id);
        let changed = if granted {
            let count = state
                .role_permissions
                .iter()
                .filter(|(candidate_realm, candidate_role, _)| {
                    *candidate_realm == realm_id && *candidate_role == role_id
                })
                .count();
            if count >= MAX_PERMISSIONS_PER_ROLE && !state.role_permissions.contains(&key) {
                return Err(AuthError::invalid_input());
            }
            state.role_permissions.insert(key)
        } else {
            state.role_permissions.remove(&key)
        };
        if changed {
            push_events(&mut state, vec![event]);
        }
        Ok(changed)
    }

    async fn set_principal_role(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        principal: PrincipalId,
        role_id: RoleId,
        granted: bool,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        ensure_actor(&state, realm_id, actor_user_id, &required_permission)?;
        let Some(role) = state.roles.get(&(realm_id, role_id)) else {
            return Ok(false);
        };
        if !principal_exists(&state, realm_id, principal) {
            return Ok(false);
        }
        if role.reserved() && !matches!(principal, PrincipalId::User(_)) {
            return Err(permission_denied());
        }
        ensure_holds(&state, realm_id, actor_user_id, |role, _| role == role_id)?;
        let key = (realm_id, principal, role_id);
        if granted {
            let count = state
                .principal_roles
                .iter()
                .filter(|(candidate_realm, candidate, _)| {
                    *candidate_realm == realm_id && *candidate == principal
                })
                .count();
            if count >= MAX_ROLES_PER_PRINCIPAL && !state.principal_roles.contains(&key) {
                return Err(AuthError::invalid_input());
            }
            let changed = state.principal_roles.insert(key);
            if changed {
                push_events(&mut state, vec![event]);
            }
            return Ok(changed);
        }
        if role.reserved() && is_last_owner(&state, realm_id, principal) {
            return Err(conflict(LAST_OWNER));
        }
        let changed = state.principal_roles.remove(&key);
        if changed {
            push_events(&mut state, vec![event]);
        }
        Ok(changed)
    }

    async fn create_service_account(&self, command: CreateServiceAccount) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let account = command.service_account;
        ensure_actor(
            &state,
            account.realm_id(),
            command.actor_user_id,
            &command.required_permission,
        )?;
        if state
            .service_accounts
            .contains_key(&(account.realm_id(), account.id()))
            || state.service_accounts.values().any(|value| {
                value.realm_id() == account.realm_id() && value.name() == account.name()
            })
        {
            return Err(conflict("service account already exists"));
        }
        state
            .service_accounts
            .insert((account.realm_id(), account.id()), account);
        push_events(&mut state, vec![command.event]);
        Ok(())
    }

    async fn set_service_account_enabled(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        service_account_id: ServiceAccountId,
        enabled: bool,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        ensure_actor(&state, realm_id, actor_user_id, &required_permission)?;
        let Some(current) = state
            .service_accounts
            .get(&(realm_id, service_account_id))
            .cloned()
        else {
            return Ok(false);
        };
        if current.enabled() == enabled {
            return Ok(true);
        }
        let updated = ServiceAccount::from_parts(
            realm_id,
            service_account_id,
            current.name(),
            current.description(),
            enabled,
            current.created_at(),
            now,
        )?;
        state
            .service_accounts
            .insert((realm_id, service_account_id), updated);
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn list_service_accounts(
        &self,
        realm_id: RealmId,
    ) -> Result<Vec<ServiceAccount>, AuthError> {
        let state = self.state.lock().await;
        let mut values: Vec<_> = state
            .service_accounts
            .values()
            .filter(|value| value.realm_id() == realm_id)
            .cloned()
            .collect();
        values.sort_by_key(ServiceAccount::created_at);
        Ok(values)
    }

    async fn create_api_key(&self, command: CreateApiKey) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let realm_id = command.stored.key.realm_id();
        ensure_actor(
            &state,
            realm_id,
            command.actor_user_id,
            &command.required_permission,
        )?;
        validate_api_key_scope(&state, &command.stored.key)?;
        let key = (realm_id, command.stored.key.id());
        if state.api_keys.contains_key(&key) {
            return Err(conflict("API key identifier already exists"));
        }
        state.api_keys.insert(key, command.stored);
        push_events(&mut state, vec![command.event]);
        Ok(())
    }

    async fn find_api_key(
        &self,
        realm_id: RealmId,
        id: ApiKeyId,
    ) -> Result<Option<ApiKey>, AuthError> {
        Ok(self
            .state
            .lock()
            .await
            .api_keys
            .get(&(realm_id, id))
            .map(|stored| stored.key.clone()))
    }

    async fn list_api_keys(
        &self,
        realm_id: RealmId,
        principal: PrincipalId,
    ) -> Result<Vec<ApiKey>, AuthError> {
        let state = self.state.lock().await;
        let mut values: Vec<_> = state
            .api_keys
            .values()
            .filter(|stored| {
                stored.key.realm_id() == realm_id && stored.key.principal() == principal
            })
            .map(|stored| stored.key.clone())
            .collect();
        values.sort_by_key(ApiKey::created_at);
        Ok(values)
    }

    async fn rotate_api_key(&self, command: RotateApiKey) -> Result<(), AuthError> {
        let mut state = self.state.lock().await;
        let realm_id = command.replacement.key.realm_id();
        ensure_actor(
            &state,
            realm_id,
            command.actor_user_id,
            &command.required_permission,
        )?;
        validate_api_key_scope(&state, &command.replacement.key)?;
        let Some(previous) = state
            .api_keys
            .get(&(realm_id, command.previous_id))
            .cloned()
        else {
            return Err(AuthError::invalid_credentials());
        };
        if previous.key.principal() != command.replacement.key.principal()
            || previous.key.scopes() != command.replacement.key.scopes()
            || previous.key.revoked_at().is_some()
            || state
                .api_keys
                .contains_key(&(realm_id, command.replacement.key.id()))
        {
            return Err(AuthError::invalid_credentials());
        }
        let grace = command
            .previous_grace_expires_at
            .min(previous.key.expires_at());
        // A second rotation never gives a retired key more time.
        let grace = previous
            .key
            .grace_expires_at()
            .map_or(grace, |earlier| grace.min(earlier));
        let updated_previous = ApiKey::from_parts(
            realm_id,
            previous.key.id(),
            previous.key.principal(),
            previous.key.name(),
            previous.key.scopes().to_vec(),
            previous.key.created_at(),
            previous.key.expires_at(),
            Some(grace),
            previous.key.revoked_at(),
        )?;
        state.api_keys.insert(
            (realm_id, command.previous_id),
            StoredApiKey {
                key: updated_previous,
                digest: previous.digest,
            },
        );
        state.api_keys.insert(
            (realm_id, command.replacement.key.id()),
            command.replacement,
        );
        push_events(&mut state, vec![command.event]);
        Ok(())
    }

    async fn revoke_api_key(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        api_key_id: ApiKeyId,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        let mut state = self.state.lock().await;
        ensure_actor(&state, realm_id, actor_user_id, &required_permission)?;
        let Some(current) = state.api_keys.get(&(realm_id, api_key_id)).cloned() else {
            return Ok(false);
        };
        if current.key.revoked_at().is_some() {
            return Ok(true);
        }
        let revoked = ApiKey::from_parts(
            realm_id,
            api_key_id,
            current.key.principal(),
            current.key.name(),
            current.key.scopes().to_vec(),
            current.key.created_at(),
            current.key.expires_at(),
            current.key.grace_expires_at(),
            Some(now),
        )?;
        state.api_keys.insert(
            (realm_id, api_key_id),
            StoredApiKey {
                key: revoked,
                digest: current.digest,
            },
        );
        push_events(&mut state, vec![event]);
        Ok(true)
    }

    async fn authenticate_api_key(
        &self,
        realm_id: RealmId,
        parsed: sdk_auth_crypto::ParsedApiKey,
        now: DateTime<Utc>,
    ) -> Result<Option<ApiKeyAuthentication>, AuthError> {
        let state = self.state.lock().await;
        let Some(stored) = state.api_keys.get(&(realm_id, parsed.id)) else {
            return Ok(None);
        };
        if !stored.digest.constant_time_eq(&parsed.digest)
            || stored.key.revoked_at().is_some()
            || stored.key.expires_at() <= now
            || stored
                .key
                .grace_expires_at()
                .is_some_and(|value| value <= now)
            || !principal_active(&state, realm_id, stored.key.principal())
        {
            return Ok(None);
        }
        Ok(Some(ApiKeyAuthentication {
            key: stored.key.clone(),
            permissions: effective_permissions(&state, realm_id, stored.key.principal()),
        }))
    }
}

fn effective_permissions(
    state: &State,
    realm_id: RealmId,
    principal: PrincipalId,
) -> Vec<PermissionKey> {
    if !principal_active(state, realm_id, principal) {
        return Vec::new();
    }
    let mut values = HashSet::new();
    for (candidate_realm, candidate_principal, role_id) in &state.principal_roles {
        if *candidate_realm != realm_id || *candidate_principal != principal {
            continue;
        }
        let Some(role) = state.roles.get(&(realm_id, *role_id)) else {
            continue;
        };
        if !role.enabled() {
            continue;
        }
        for (permission_realm, permission_role, permission_id) in &state.role_permissions {
            if *permission_realm != realm_id || permission_role != role_id {
                continue;
            }
            let Some(permission) = state.permissions.get(&(realm_id, *permission_id)) else {
                continue;
            };
            if permission.enabled() {
                values.insert(permission.key().clone());
            }
        }
    }
    let mut values: Vec<_> = values.into_iter().collect();
    values.sort_unstable();
    values
}

fn principal_exists(state: &State, realm_id: RealmId, principal: PrincipalId) -> bool {
    match principal {
        PrincipalId::User(id) => state.user_emails.contains_key(&(realm_id, id)),
        PrincipalId::ServiceAccount(id) => state.service_accounts.contains_key(&(realm_id, id)),
        _ => false,
    }
}

fn principal_active(state: &State, realm_id: RealmId, principal: PrincipalId) -> bool {
    match principal {
        PrincipalId::User(id) => {
            state.user_emails.contains_key(&(realm_id, id)) && !is_disabled(state, realm_id, id)
        }
        PrincipalId::ServiceAccount(id) => state
            .service_accounts
            .get(&(realm_id, id))
            .is_some_and(ServiceAccount::enabled),
        _ => false,
    }
}

const LAST_OWNER: &str = "the last realm owner cannot be removed";

fn is_reserved_role(state: &State, realm_id: RealmId, role_id: RoleId) -> bool {
    state
        .roles
        .get(&(realm_id, role_id))
        .is_some_and(Role::reserved)
}

/// Nobody hands out or takes away a permission of the reserved role that they
/// do not hold: managing roles or assignments alone must not be enough to own
/// the realm. Disabled roles count, because they can be enabled later.
/// `affected` picks the grants, by role and permission, that the change is about.
fn ensure_holds(
    state: &State,
    realm_id: RealmId,
    actor: UserId,
    affected: impl Fn(RoleId, PermissionId) -> bool,
) -> Result<(), AuthError> {
    let held = effective_permissions(state, realm_id, PrincipalId::User(actor));
    let missing = state
        .role_permissions
        .iter()
        .filter(|(realm, role, permission)| *realm == realm_id && affected(*role, *permission))
        .filter(|(_, _, permission)| {
            state.role_permissions.iter().any(|(realm, role, other)| {
                *realm == realm_id
                    && other == permission
                    && is_reserved_role(state, realm_id, *role)
            })
        })
        .filter_map(|(_, _, permission)| state.permissions.get(&(realm_id, *permission)))
        .any(|permission| !held.contains(permission.key()));
    if missing {
        Err(permission_denied())
    } else {
        Ok(())
    }
}

/// Whether the principal holds the reserved role and no other enabled account does.
fn is_last_owner(state: &State, realm_id: RealmId, principal: PrincipalId) -> bool {
    let holds = |candidate: PrincipalId| {
        state.principal_roles.iter().any(|(realm, holder, role)| {
            *realm == realm_id && *holder == candidate && is_reserved_role(state, realm_id, *role)
        })
    };
    holds(principal)
        && !state.principal_roles.iter().any(|(realm, other, _)| {
            *realm == realm_id
                && *other != principal
                && matches!(other, PrincipalId::User(_))
                && holds(*other)
                && principal_active(state, realm_id, *other)
        })
}

fn ensure_actor(
    state: &State,
    realm_id: RealmId,
    actor: UserId,
    required: &PermissionKey,
) -> Result<(), AuthError> {
    if effective_permissions(state, realm_id, PrincipalId::User(actor))
        .iter()
        .any(|value| value == required)
    {
        Ok(())
    } else {
        Err(permission_denied())
    }
}

fn validate_api_key_scope(state: &State, key: &ApiKey) -> Result<(), AuthError> {
    if !principal_active(state, key.realm_id(), key.principal()) {
        return Err(permission_denied());
    }
    let granted = effective_permissions(state, key.realm_id(), key.principal());
    if key
        .scopes()
        .iter()
        .all(|scope| granted.iter().any(|permission| permission == scope))
    {
        Ok(())
    } else {
        Err(permission_denied())
    }
}

fn permission_is_reserved(state: &State, realm_id: RealmId, permission_id: PermissionId) -> bool {
    state
        .role_permissions
        .iter()
        .any(|(candidate_realm, role_id, candidate_permission)| {
            *candidate_realm == realm_id
                && *candidate_permission == permission_id
                && state
                    .roles
                    .get(&(realm_id, *role_id))
                    .is_some_and(Role::reserved)
        })
}

fn conflict(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Conflict, message, false)
}

fn permission_denied() -> AuthError {
    AuthError::new(ErrorCode::PermissionDenied, "permission denied", false)
}

fn password_revision(state: &State, realm: RealmId, user: UserId) -> u64 {
    state
        .password_revisions
        .get(&(realm, user))
        .copied()
        .unwrap_or(0)
}

fn next_password_revision(state: &State, realm: RealmId, user: UserId) -> Result<u64, AuthError> {
    password_revision(state, realm, user)
        .checked_add(1)
        .filter(|revision| *revision <= i64::MAX as u64)
        .ok_or_else(AuthError::storage_unavailable)
}

fn insert_mfa_challenge(state: &mut State, challenge: StoredMfaLoginChallenge) {
    let revision = password_revision(state, challenge.realm_id, challenge.user_id);
    state.mfa_login_challenges.retain(|_, record| {
        record.challenge.realm_id != challenge.realm_id
            || record.challenge.user_id != challenge.user_id
            || record.consumed_at.is_some()
            || record.challenge.flow_binding.is_some()
    });
    state.mfa_login_challenges.insert(
        (challenge.realm_id, challenge.digest),
        MfaChallengeRecord {
            challenge,
            password_revision: revision,
            consumed_at: None,
        },
    );
}

fn rotate_trusted_login(
    state: &mut State,
    command: RotateTrustedLogin,
) -> Result<TrustedLoginOutcome, AuthError> {
    let RotateTrustedLogin {
        realm_id,
        user_id,
        presented,
        replacement,
        session,
        now,
        mut replay_event,
    } = command;
    let Some(token_record) = state.trusted_tokens.get(&(realm_id, presented)).copied() else {
        return Ok(TrustedLoginOutcome::Invalid);
    };
    let key = (realm_id, token_record.trusted_device_id);
    let Some(device) = state.trusted_devices.get_mut(&key) else {
        return Ok(TrustedLoginOutcome::Invalid);
    };
    // Ownership must be established before replay can revoke or audit a device.
    if device.user_id != user_id {
        return Ok(TrustedLoginOutcome::Invalid);
    }
    if token_record.consumed_at.is_some() {
        device.revoked_at = Some(now);
        replay_event.user_id = user_id;
        push_events(state, vec![replay_event]);
        return Ok(TrustedLoginOutcome::Reused);
    }
    if device.revoked_at.is_some() || device.expires_at <= now {
        return Ok(TrustedLoginOutcome::Invalid);
    }
    device.last_used_at = now;
    let updated = device.clone();
    if let Some(current) = state.trusted_tokens.get_mut(&(realm_id, presented)) {
        current.consumed_at = Some(now);
    }
    state.trusted_tokens.insert(
        (realm_id, replacement),
        TrustedTokenRecord {
            trusted_device_id: token_record.trusted_device_id,
            consumed_at: None,
        },
    );
    let created_session = session.session.clone();
    insert_session(state, session)?;
    Ok(TrustedLoginOutcome::Authenticated {
        session: Box::new(created_session),
        trusted_device: Box::new(updated),
    })
}

fn insert_session(state: &mut State, command: CreateSession) -> Result<(), AuthError> {
    if is_disabled(state, command.session.realm_id, command.session.user_id) {
        return Err(AuthError::account_disabled());
    }
    // Read before the new session exists: any earlier session, and one from this device.
    let new_device = command.new_device.filter(|_| {
        let session = &command.session;
        let mut earlier = state
            .sessions
            .values()
            .filter(|record| {
                record.session.realm_id == session.realm_id
                    && record.session.user_id == session.user_id
            })
            .peekable();
        earlier.peek().is_some()
            && !earlier.any(|record| {
                record.session.device.user_agent == session.device.user_agent
                    && record.session.device.network_hash == session.device.network_hash
            })
    });
    let key = (command.session.realm_id, command.session.id);
    if state.sessions.contains_key(&key) {
        return Err(AuthError::new(
            ErrorCode::Conflict,
            "session identifier already exists",
            false,
        ));
    }
    state.access.insert(
        (command.session.realm_id, command.access.digest),
        AccessLink {
            session_id: command.session.id,
            expires_at: command.access.expires_at,
        },
    );
    state.refresh.insert(
        (command.session.realm_id, command.refresh_digest),
        RefreshLink {
            session_id: command.session.id,
            family_id: command.family_id,
            expires_at: command.session.expires_at,
            consumed_at: None,
            replaced_by: None,
        },
    );
    state.sessions.insert(
        key,
        SessionRecord {
            session: command.session,
            family_id: command.family_id,
        },
    );
    state.record_audit(command.audit);
    if let Some(event) = new_device {
        push_events(state, vec![event]);
    }
    Ok(())
}

fn insert_trusted_device(
    state: &mut State,
    command: CreateTrustedDevice,
) -> Result<TrustedDevice, AuthError> {
    let key = (command.device.realm_id, command.device.id);
    if state.trusted_devices.contains_key(&key) {
        return Err(AuthError::new(
            ErrorCode::Conflict,
            "trusted-device identifier already exists",
            false,
        ));
    }
    state.trusted_tokens.insert(
        (command.device.realm_id, command.token_digest),
        TrustedTokenRecord {
            trusted_device_id: command.device.id,
            consumed_at: None,
        },
    );
    state.trusted_devices.insert(key, command.device.clone());
    Ok(command.device)
}

fn consume_management_proof(
    state: &mut State,
    realm_id: RealmId,
    user_id: UserId,
    proof: VerifiedManagementProof,
) -> Result<(), AuthError> {
    let invalid = || {
        AuthError::new(
            ErrorCode::SecondFactorInvalid,
            "second-factor verification failed",
            false,
        )
    };
    match proof {
        VerifiedManagementProof::Totp { factor_id, counter } => {
            let factor = state
                .totp_factors
                .get_mut(&(realm_id, user_id))
                .ok_or_else(invalid)?;
            if factor.id != factor_id
                || factor
                    .last_accepted_counter
                    .is_some_and(|last| counter <= last)
            {
                return Err(invalid());
            }
            factor.last_accepted_counter = Some(counter);
        }
        VerifiedManagementProof::RecoveryCode { digest, used_event } => {
            let consumed_at = state
                .recovery_codes
                .get_mut(&(realm_id, user_id, digest))
                .ok_or_else(invalid)?;
            if consumed_at.is_some() {
                return Err(invalid());
            }
            *consumed_at = Some(used_event.created_at);
            push_events(state, vec![used_event]);
        }
    }
    Ok(())
}

impl State {
    /// Keeps the audit record and, for a published one, its outbox event.
    fn record_audit(&mut self, audit: AuditRecord) {
        if let Some(event) = audit.published_event() {
            self.events.push(EventRecord {
                event,
                delivered_at: None,
                claim_id: None,
                _consumer_id: None,
                lease_expires_at: None,
            });
        }
        self.audit_records.push(audit);
    }
}

fn push_events(state: &mut State, events: Vec<AuthEvent>) {
    for event in events {
        state
            .audit_records
            .push(AuditRecord::from_outbox_event(&event));
        state.events.push(EventRecord {
            event,
            delivered_at: None,
            claim_id: None,
            _consumer_id: None,
            lease_expires_at: None,
        });
    }
}

fn consume_email_otp(state: &mut State, realm_id: RealmId, user_id: UserId, now: DateTime<Utc>) {
    for ((otp_realm, _), record) in &mut state.email_otp_challenges {
        if *otp_realm == realm_id
            && record.challenge.user_id == user_id
            && record.consumed_at.is_none()
        {
            record.consumed_at = Some(now);
        }
    }
}

/// Closes the email change still waiting for its confirmation. Undo links stay.
fn close_email_change(state: &mut State, realm_id: RealmId, user_id: UserId, now: DateTime<Utc>) {
    for ((realm, _), record) in &mut state.email_changes {
        if *realm == realm_id
            && record.challenge.user_id == user_id
            && record.challenge.kind == EmailChangeKind::Confirm
        {
            record.consumed_at.get_or_insert(now);
        }
    }
}

/// Ends what an account opened before anyone proved its address: the mailbox
/// owner is signing in, and the rest may belong to whoever registered it.
/// Password-reset links stay, because they go to the same mailbox. The caller
/// clears the password itself.
fn end_unproven_access(
    state: &mut State,
    realm_id: RealmId,
    user_id: UserId,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    let revision = next_password_revision(state, realm_id, user_id)?;
    state
        .password_revisions
        .insert((realm_id, user_id), revision);
    revoke_user_state(state, realm_id, user_id, now);
    for ((realm, _), stored) in &mut state.passkeys {
        if *realm == realm_id && stored.passkey.user_id == user_id {
            stored.passkey.revoked_at.get_or_insert(now);
        }
    }
    for ((realm, _), record) in &mut state.mfa_login_challenges {
        if *realm == realm_id && record.challenge.user_id == user_id {
            record.consumed_at.get_or_insert(now);
        }
    }
    for ((realm, _), record) in &mut state.passkey_ceremonies {
        if *realm == realm_id && record.ceremony.user_id == user_id {
            record.consumed_at.get_or_insert(now);
        }
    }
    for ((realm, _), record) in &mut state.federated_links {
        if *realm == realm_id && record.pending.user_id == user_id {
            record.consumed_at.get_or_insert(now);
        }
    }
    close_email_change(state, realm_id, user_id, now);
    // The core refuses an account with TOTP, but one may be confirmed since.
    state.totp_enrollments.remove(&(realm_id, user_id));
    state.totp_factors.remove(&(realm_id, user_id));
    state
        .recovery_codes
        .retain(|(realm, user, _), _| *realm != realm_id || *user != user_id);
    Ok(())
}

fn revoke_user_state(state: &mut State, realm_id: RealmId, user_id: UserId, now: DateTime<Utc>) {
    for ((session_realm, _), session) in &mut state.sessions {
        if *session_realm == realm_id && session.session.user_id == user_id {
            session.session.revoked_at = Some(now);
        }
    }
    for ((device_realm, _), device) in &mut state.trusted_devices {
        if *device_realm == realm_id && device.user_id == user_id {
            device.revoked_at = Some(now);
        }
    }
}

fn update_attempt(
    attempts: &mut HashMap<(RealmId, String, String), AttemptRecord>,
    key: (RealmId, String, String),
    now: DateTime<Utc>,
    policy: LoginAttemptPolicy,
) -> AttemptDecision {
    let record = attempts.entry(key).or_insert(AttemptRecord {
        timestamps: VecDeque::new(),
        blocked_until: None,
    });
    if let Some(blocked_until) = record.blocked_until {
        if blocked_until > now {
            return AttemptDecision::BlockedUntil(blocked_until);
        }
        // A progressive key keeps counting across cooldowns so the next
        // cooldown grows; a fixed lockout starts over.
        if !policy.progressive {
            record.timestamps.clear();
        }
        record.blocked_until = None;
    }
    let cutoff = now - policy.window;
    while record
        .timestamps
        .front()
        .is_some_and(|timestamp| *timestamp < cutoff)
    {
        record.timestamps.pop_front();
    }
    record.timestamps.push_back(now);
    let limit = policy.max_failures as usize;
    if record.timestamps.len() > limit {
        let blocked_until = now + policy.cooldown(record.timestamps.len() - limit);
        record.blocked_until = Some(blocked_until);
        // A progressive key lets this attempt through and makes the next one
        // wait; a fixed lockout refuses the attempt that crosses the limit.
        if policy.progressive {
            AttemptDecision::Allowed
        } else {
            AttemptDecision::BlockedUntil(blocked_until)
        }
    } else {
        AttemptDecision::Allowed
    }
}

fn attempt_key(realm_id: RealmId, subject: &str) -> (RealmId, String, String) {
    (realm_id, subject.to_owned(), "account".to_owned())
}

/// Drops the observation made at `attempted_at` unless the key is blocked.
fn release_attempt(
    attempts: &mut HashMap<(RealmId, String, String), AttemptRecord>,
    key: (RealmId, String, String),
    attempted_at: DateTime<Utc>,
    policy: LoginAttemptPolicy,
) {
    let remove =
        {
            let Some(record) = attempts.get_mut(&key) else {
                return;
            };
            if record
                .blocked_until
                .is_some_and(|blocked_until| blocked_until > attempted_at)
            {
                return;
            }
            let cutoff = attempted_at - policy.window;
            while record
                .timestamps
                .front()
                .is_some_and(|timestamp| *timestamp < cutoff)
            {
                record.timestamps.pop_front();
            }
            if let Some(position) = record.timestamps.iter().rposition(|timestamp| {
                timestamp.timestamp_micros() == attempted_at.timestamp_micros()
            }) {
                record.timestamps.remove(position);
            }
            record.blocked_until = None;
            record.timestamps.is_empty()
        };
    if remove {
        attempts.remove(&key);
    }
}

fn later_block(first: AttemptDecision, second: AttemptDecision) -> AttemptDecision {
    match (first, second) {
        (AttemptDecision::BlockedUntil(left), AttemptDecision::BlockedUntil(right)) => {
            AttemptDecision::BlockedUntil(left.max(right))
        }
        (AttemptDecision::BlockedUntil(until), AttemptDecision::Allowed)
        | (AttemptDecision::Allowed, AttemptDecision::BlockedUntil(until)) => {
            AttemptDecision::BlockedUntil(until)
        }
        (AttemptDecision::Allowed, AttemptDecision::Allowed) => AttemptDecision::Allowed,
    }
}
