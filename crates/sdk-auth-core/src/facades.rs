//! Capability-oriented public facades over authentication use cases.
//!
//! The facades keep callers from depending on the historical monolithic
//! service surface while all rules continue to execute in the same core.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sdk_auth_error::AuthError;
use sdk_auth_types::{
    AuditRecord, AuthEvent, AuthFlowId, EventId, OutboxClaimId, RealmId, SecretString, Session,
    SessionId, TrustedDevice, User, UserId,
};

use crate::{
    AccessValidation, AuditStore, AuthService, Authentication, BeginTotpEnrollmentRequest,
    BeginTotpReplacementRequest, ChallengeDispatch, ClaimEventsRequest, ClaimedEvent, Clock,
    CompleteEmailOtpRequest, CompleteLoginRequest, ConfirmTotpEnrollmentRequest, IamAdminProof,
    IamService, ImportLegacyUserRequest, LeasedEventStore, LegacyUserImportOutcome, LoginOutcome,
    LoginRequest, ManageMfaRequest, RefreshRequest, RegisterRequest, Registration,
    RequestEmailOtpOutcome, RequestEmailOtpRequest, ResealedPasswords, ResetPasswordRequest,
    RevokeTrustedDeviceRequest, TotpActivation, TotpEnrollment,
};

macro_rules! facade {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone)]
        pub struct $name {
            service: Arc<AuthService>,
        }

        impl $name {
            pub(crate) fn new(service: Arc<AuthService>) -> Self {
                Self { service }
            }
        }
    };
}

facade!(
    IdentityService,
    "Identity lifecycle facade for registration and email ownership."
);
facade!(
    AuthenticationService,
    "Authentication facade for login, refresh and credential validation."
);
facade!(
    AuthenticatorService,
    "Authenticator lifecycle facade for MFA and trusted devices."
);
facade!(
    SessionService,
    "Session lifecycle facade for listing and revocation."
);
facade!(
    RecoveryService,
    "Account recovery facade for password-reset workflows."
);
/// Trusted-host facade for concurrent durable integration-event delivery.
#[derive(Clone)]
pub struct OutboxService {
    store: Arc<dyn LeasedEventStore>,
    clock: Arc<dyn Clock>,
}

impl OutboxService {
    pub(crate) fn new(store: Arc<dyn LeasedEventStore>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }
}
/// Append-only audit and durable outbox facade.
pub struct AuditService {
    audit_store: Arc<dyn AuditStore>,
    iam: IamService,
}

impl AuditService {
    pub(crate) fn new(audit_store: Arc<dyn AuditStore>, iam: IamService) -> Self {
        Self { audit_store, iam }
    }

    /// Records about one user, for that user's own data export.
    pub(crate) async fn user_records(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        self.audit_store
            .list_user_audit_records(realm_id, user_id, None, limit)
            .await
    }
}

impl IdentityService {
    /// Registers a unique identity and returns its email-verification dispatch.
    pub async fn register(&self, request: RegisterRequest) -> Result<Registration, AuthError> {
        self.service.register(request).await
    }

    /// Stages one UUID-preserving account from a trusted offline migration.
    pub async fn import_legacy_user(
        &self,
        request: ImportLegacyUserRequest,
    ) -> Result<LegacyUserImportOutcome, AuthError> {
        self.service.import_legacy_user(request).await
    }

    /// Creates a new email-verification challenge without account enumeration.
    pub async fn request_email_verification(
        &self,
        realm_id: RealmId,
        email: String,
    ) -> Result<Option<ChallengeDispatch>, AuthError> {
        self.service
            .request_email_verification(realm_id, email)
            .await
    }

    /// Consumes a single-use email-verification token.
    pub async fn verify_email(
        &self,
        realm_id: RealmId,
        token: &SecretString,
    ) -> Result<(), AuthError> {
        self.service.verify_email(realm_id, token).await
    }
}

impl AuthenticationService {
    /// A handle that drains the login stage's breach queue, or `None` when
    /// that stage is off. See [`crate::LoginBreachWorker`].
    #[must_use]
    pub fn login_breach_worker(&self) -> Option<crate::LoginBreachWorker> {
        self.service.login_breach_worker()
    }

    /// What a correct sign-in with a password marked breached does. See
    /// [`AuthService::compromised_password`].
    #[must_use]
    pub fn compromised_password(&self) -> crate::CompromisedPasswordPolicy {
        self.service.compromised_password()
    }

    /// Whether `user`'s current password is marked compromised by the login
    /// stage. See [`AuthService::password_change_required`].
    pub async fn password_change_required(
        &self,
        realm_id: RealmId,
        user: &sdk_auth_types::User,
    ) -> bool {
        self.service.password_change_required(realm_id, user).await
    }

    /// Starts a passwordless email-code flow with enumeration-resistant semantics.
    pub async fn request_email_otp(
        &self,
        request: RequestEmailOtpRequest,
    ) -> Result<RequestEmailOtpOutcome, AuthError> {
        self.service.request_email_otp(request).await
    }

    /// Consumes an email code and returns the atomically persisted authentication.
    pub async fn complete_email_otp(
        &self,
        request: CompleteEmailOtpRequest,
    ) -> Result<Authentication, AuthError> {
        self.service.complete_email_otp(request).await
    }

    /// A token for the browser where `user` just signed in; see
    /// [`AuthService::issue_device_token`].
    pub async fn issue_device_token(
        &self,
        realm_id: RealmId,
        user: &User,
    ) -> Result<Option<SecretString>, AuthError> {
        self.service.issue_device_token(realm_id, user).await
    }

    /// Verifies a primary credential and returns authentication or an MFA challenge.
    pub async fn login(&self, request: LoginRequest) -> Result<LoginOutcome, AuthError> {
        self.service.login(request).await
    }

    /// Completes a pending second-factor login.
    pub async fn complete_login(
        &self,
        request: CompleteLoginRequest,
    ) -> Result<Authentication, AuthError> {
        self.service.complete_login(request).await
    }

    /// The password step of an auth flow, repeatable with the same
    /// `retry_key`; see [`AuthService::login_in_flow_idempotent`].
    pub async fn login_in_flow_idempotent(
        &self,
        request: LoginRequest,
        flow_id: AuthFlowId,
        expected_revision: u64,
        retry_key: &SecretString,
    ) -> Result<LoginOutcome, AuthError> {
        self.service
            .login_in_flow_idempotent(request, flow_id, expected_revision, retry_key)
            .await
    }

    /// The second-factor step of an auth flow, repeatable with the same
    /// `retry_key`; see [`AuthService::complete_login_in_flow_idempotent`].
    pub async fn complete_login_in_flow_idempotent(
        &self,
        request: CompleteLoginRequest,
        flow_id: AuthFlowId,
        expected_revision: u64,
        retry_key: &SecretString,
    ) -> Result<Authentication, AuthError> {
        self.service
            .complete_login_in_flow_idempotent(request, flow_id, expected_revision, retry_key)
            .await
    }

    /// Rotates a refresh token and returns a renewed authentication.
    pub async fn refresh(&self, request: RefreshRequest) -> Result<Authentication, AuthError> {
        self.service.refresh(request).await
    }

    /// Validates an access token and resolves the current session assurance.
    pub async fn validate_access(
        &self,
        realm_id: RealmId,
        token: &SecretString,
    ) -> Result<AccessValidation, AuthError> {
        self.service.validate_access(realm_id, token).await
    }
}

impl AuthenticatorService {
    /// Starts first-time TOTP enrollment after password reauthentication.
    pub async fn begin_totp_enrollment(
        &self,
        request: BeginTotpEnrollmentRequest,
    ) -> Result<TotpEnrollment, AuthError> {
        self.service.begin_totp_enrollment(request).await
    }

    /// Starts replacement of an active TOTP factor after step-up.
    pub async fn begin_totp_replacement(
        &self,
        request: BeginTotpReplacementRequest,
    ) -> Result<TotpEnrollment, AuthError> {
        self.service.begin_totp_replacement(request).await
    }

    /// Confirms and atomically activates a pending TOTP enrollment.
    pub async fn confirm_totp_enrollment(
        &self,
        request: ConfirmTotpEnrollmentRequest,
    ) -> Result<TotpActivation, AuthError> {
        self.service.confirm_totp_enrollment(request).await
    }

    /// Invalidates old recovery codes and returns a new one-time set.
    pub async fn regenerate_recovery_codes(
        &self,
        request: ManageMfaRequest,
    ) -> Result<Vec<SecretString>, AuthError> {
        self.service.regenerate_recovery_codes(request).await
    }

    /// Disables MFA after fresh management proof.
    pub async fn disable_mfa(&self, request: ManageMfaRequest) -> Result<(), AuthError> {
        self.service.disable_mfa(request).await
    }

    /// Lists trusted devices owned by the authenticated user.
    pub async fn list_trusted_devices(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<Vec<TrustedDevice>, AuthError> {
        self.service
            .list_trusted_devices(realm_id, access_token)
            .await
    }

    /// Revokes one trusted-device grant.
    pub async fn revoke_trusted_device(
        &self,
        request: RevokeTrustedDeviceRequest,
    ) -> Result<bool, AuthError> {
        self.service.revoke_trusted_device(request).await
    }

    /// Re-encrypts a bounded batch with the active vault key and returns how
    /// many factors moved: call it until it returns 0. It fails when only
    /// factors that no configured key opens are left in the realm.
    pub async fn rewrap_mfa_secrets(
        &self,
        realm_id: RealmId,
        limit: u32,
    ) -> Result<u32, AuthError> {
        self.service.rewrap_mfa_secrets(realm_id, limit).await
    }

    /// Seals every password hash of the realm with the active root key. See
    /// [`AuthService::reseal_passwords`].
    pub async fn reseal_passwords(
        &self,
        realm_id: RealmId,
    ) -> Result<ResealedPasswords, AuthError> {
        self.service.reseal_passwords(realm_id).await
    }

    /// Identifier of the vault key that seals now, such as `root:1`.
    #[must_use]
    pub fn active_vault_key_id(&self) -> &str {
        self.service.active_vault_key_id()
    }
}

impl SessionService {
    /// Whether a login can ask to be remembered: false for the `aal2` and
    /// `aal3` session presets, which ignore the request. A browser host leaves
    /// the cookie without `Max-Age` then.
    #[must_use]
    pub fn remember_me_available(&self) -> bool {
        self.service.remember_me_available()
    }

    /// Revokes the session associated with an access token.
    pub async fn logout(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<(), AuthError> {
        self.service.logout(realm_id, access_token).await
    }

    /// Lists sessions owned by the authenticated user.
    pub async fn list(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<Vec<Session>, AuthError> {
        self.service.list_sessions(realm_id, access_token).await
    }

    /// Revokes one session only when it belongs to the authenticated user.
    pub async fn revoke(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
        session_id: SessionId,
    ) -> Result<bool, AuthError> {
        self.service
            .revoke_session(realm_id, access_token, session_id)
            .await
    }

    /// Revokes all sessions owned by the authenticated user.
    pub async fn revoke_all(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<u64, AuthError> {
        self.service
            .revoke_all_sessions(realm_id, access_token)
            .await
    }

    /// Revokes every other session of the account and keeps the current one.
    pub async fn revoke_others(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<u64, AuthError> {
        self.service
            .revoke_other_sessions(realm_id, access_token)
            .await
    }

    /// Deletes one batch of rows no request can use any more. See
    /// [`AuthService::purge_expired`].
    pub async fn purge_expired(
        &self,
        retention: chrono::Duration,
        limit: u32,
    ) -> Result<crate::PurgeReport, AuthError> {
        self.service.purge_expired(retention, limit).await
    }

    /// The shortest retention [`Self::purge_expired`] accepts.
    #[must_use]
    pub fn minimum_purge_retention(&self) -> chrono::Duration {
        self.service.minimum_purge_retention()
    }
}

impl IdentityService {
    /// Starts moving the account to a new address. See
    /// [`AuthService::request_email_change`].
    pub async fn request_email_change(
        &self,
        request: crate::RequestEmailChangeRequest,
    ) -> Result<Option<crate::ChallengeDispatch>, AuthError> {
        self.service.request_email_change(request).await
    }

    /// Completes an email change with the token sent to the new address.
    pub async fn confirm_email_change(
        &self,
        realm_id: RealmId,
        token: &SecretString,
    ) -> Result<crate::EmailChangeConfirmation, AuthError> {
        self.service.confirm_email_change(realm_id, token).await
    }

    /// Undoes an email change with the link sent to the previous address.
    pub async fn revert_email_change(
        &self,
        realm_id: RealmId,
        token: &SecretString,
    ) -> Result<sdk_auth_types::User, AuthError> {
        self.service.revert_email_change(realm_id, token).await
    }

    /// Schedules the deletion of the account. See
    /// [`AuthService::request_account_deletion`].
    pub async fn request_deletion(
        &self,
        request: crate::AccountDeletionRequest,
    ) -> Result<crate::ScheduledAccountDeletion, AuthError> {
        self.service.request_account_deletion(request).await
    }

    /// Undoes a scheduled deletion with the emailed restore token.
    pub async fn restore(
        &self,
        realm_id: RealmId,
        restore_token: &SecretString,
    ) -> Result<(), AuthError> {
        self.service.restore_account(realm_id, restore_token).await
    }

    /// Deletes accounts whose grace period ended. Trusted maintenance only.
    pub async fn purge_deleted(&self, limit: u32) -> Result<u32, AuthError> {
        self.service.purge_deleted_accounts(limit).await
    }

    /// Blocks an account. Trusted administrative code only.
    pub async fn disable(&self, realm_id: RealmId, user_id: UserId) -> Result<bool, AuthError> {
        self.service.disable_account(realm_id, user_id).await
    }

    /// Lifts a block or cancels a deletion, and starts the count of wrong
    /// passwords in a row again. Trusted administrative code only.
    pub async fn enable(&self, realm_id: RealmId, user_id: UserId) -> Result<bool, AuthError> {
        self.service.enable_account(realm_id, user_id).await
    }

    /// What the signed-in account has: a verified email, a local password, an
    /// active TOTP factor. Read from the store, never inferred from the
    /// session's assurance.
    pub async fn security_state(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<crate::AccountSecurityState, AuthError> {
        self.service.account_security(realm_id, access_token).await
    }

    /// Reads the disabled and deletion state. Trusted administrative code only.
    pub async fn status(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<crate::AccountStatus>, AuthError> {
        self.service.account_status(realm_id, user_id).await
    }
}

impl RecoveryService {
    /// Checks a new password against the policy without side effects. See
    /// [`AuthService::check_password`](crate::AuthService::check_password).
    ///
    /// # Errors
    ///
    /// [`AuthError::password_rejected`] with one reason.
    pub fn check_password(
        &self,
        realm_id: RealmId,
        email: Option<&str>,
        password: &SecretString,
    ) -> Result<(), AuthError> {
        self.service.check_password(realm_id, email, password)
    }

    /// Breach lookups since the service was built, by outcome, or `None`
    /// when no breach source is configured.
    #[must_use]
    pub fn breach_check_counts(&self) -> Option<crate::BreachCheckCounts> {
        self.service.breach_check_counts()
    }

    /// Both stages' breach counters, or `None` without a breach source.
    #[must_use]
    pub fn breach_metrics(&self) -> Option<crate::BreachMetrics> {
        self.service.breach_metrics()
    }

    /// Sets the first password of an account that has none.
    pub async fn set_password(&self, request: crate::SetPasswordRequest) -> Result<(), AuthError> {
        self.service.set_password(request).await
    }

    /// Replaces a password with fresh current-password and optional MFA proof.
    pub async fn change_password(
        &self,
        request: crate::ChangePasswordRequest,
    ) -> Result<(), AuthError> {
        self.service.change_password(request).await
    }

    /// Creates a password-reset challenge without account enumeration.
    pub async fn request_password_reset(
        &self,
        realm_id: RealmId,
        email: String,
    ) -> Result<Option<ChallengeDispatch>, AuthError> {
        self.service.request_password_reset(realm_id, email).await
    }

    /// A reset link for a pending second-factor sign-in refused because its
    /// password was found breached after it was typed. See
    /// [`AuthService::request_password_reset_for_challenge`](crate::AuthService::request_password_reset_for_challenge).
    pub async fn request_password_reset_for_challenge(
        &self,
        realm_id: RealmId,
        challenge_token: &SecretString,
    ) -> Result<Option<ChallengeDispatch>, AuthError> {
        self.service
            .request_password_reset_for_challenge(realm_id, challenge_token)
            .await
    }

    /// Consumes a password-reset token and revokes authentication state.
    pub async fn reset_password(&self, request: ResetPasswordRequest) -> Result<(), AuthError> {
        self.service.reset_password(request).await
    }
}

impl AuditService {
    /// Lists append-only audit records after fresh administrative step-up.
    pub async fn list_records(
        &self,
        admin: IamAdminProof,
        before: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        if limit == 0 || limit > 1_000 {
            return Err(AuthError::invalid_input());
        }
        self.iam.authorize_audit_reader(&admin).await?;
        self.audit_store
            .list_audit_records(admin.realm_id(), before, limit)
            .await
    }
}

impl OutboxService {
    /// Returns pending secret-free outbox events for a single consumer.
    #[deprecated(
        since = "0.6.0",
        note = "use claim_events for safe concurrent delivery"
    )]
    pub async fn pending_events(&self, limit: u32) -> Result<Vec<AuthEvent>, AuthError> {
        validate_outbox_limit(limit)?;
        self.store.pending_events(limit).await
    }

    /// Acknowledges an unleased outbox event for a single consumer.
    #[deprecated(
        since = "0.6.0",
        note = "use acknowledge_claim for safe concurrent delivery"
    )]
    pub async fn acknowledge_event(&self, event_id: EventId) -> Result<bool, AuthError> {
        self.store
            .acknowledge_event(event_id, self.clock.now())
            .await
    }

    /// Atomically leases a bounded batch of events for one dispatcher.
    pub async fn claim_events(
        &self,
        request: ClaimEventsRequest,
    ) -> Result<Vec<ClaimedEvent>, AuthError> {
        validate_outbox_limit(request.limit)?;
        if request.consumer_id.trim().is_empty()
            || request.consumer_id.chars().count() > 128
            || request.lease_duration < chrono::Duration::seconds(5)
            || request.lease_duration > chrono::Duration::minutes(15)
        {
            return Err(AuthError::invalid_input());
        }
        let claim_id = OutboxClaimId::new();
        self.store
            .claim_events(request, claim_id, self.clock.now())
            .await
    }

    /// Acknowledges one event only while the supplied claim remains active.
    pub async fn acknowledge_claim(
        &self,
        event_id: EventId,
        claim_id: OutboxClaimId,
    ) -> Result<bool, AuthError> {
        self.store
            .acknowledge_claim(event_id, claim_id, self.clock.now())
            .await
    }

    /// Releases all undelivered events associated with one claim.
    pub async fn release_claim(&self, claim_id: OutboxClaimId) -> Result<u64, AuthError> {
        self.store.release_claim(claim_id).await
    }
}

fn validate_outbox_limit(limit: u32) -> Result<(), AuthError> {
    if limit == 0 || limit > 1_000 {
        return Err(AuthError::invalid_input());
    }
    Ok(())
}
