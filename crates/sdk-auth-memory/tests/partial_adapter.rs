//! A third-party adapter that implements only the mandatory port methods.
//!
//! Every optional port method has a default body. Those defaults must fail
//! closed: an adapter that predates a capability refuses the operation with
//! `StorageUnavailable` and changes nothing, instead of pretending it worked.
//! The adapter below forwards the mandatory methods to the memory store, so a
//! fully capable service on the same data can check that nothing changed.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as Pause;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sdk_auth_core::{
    AccessValidation, AccountDeletionRequest, AccountStatus, ActivateTotp, AttemptDecision,
    AuditStore, AuthConfig, AuthService, AuthStore, AuthenticatorManagementProof, BreachCheckMode,
    BreachUnavailable, ChallengeStore, ChangePasswordRequest, CompleteMfaLogin,
    CompromisedPasswordPolicy, CreateSession, CreateUser, DeleteAccount, EventStore,
    FlowReceiptOperation, IdentityStore, LoginAttemptPolicy, LoginBreachCheck, LoginOutcome,
    LoginRequest, MfaChallengeLookup, MfaCompletionOutcome, MfaEnrollmentOutcome, MfaStore,
    OneTimeChallenge, OneTimeOutcome, PasswordBreachChecker, PasswordLoginCommit,
    PasswordLoginGrant, PasswordLoginGuard, PendingTotpEnrollment, RateLimitStore, RefreshRotation,
    RegisterRequest, RequestEmailChangeRequest, RevokeCompromisedPasswordAccess, RevokedAccess,
    RotateRefresh, RotateTrustedLogin, SessionCheck, SessionStore, SetPasswordRequest,
    StoredMfaLoginChallenge, StoredPasswordUser, StoredTotpFactor, StoredUser, TrustedLoginOutcome,
    VerifiedManagementProof,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, Argon2Settings, OsTokenGenerator, PasswordEngine, TokenDigest, VaultKey,
    XChaCha20Vault,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::{
    AuditRecord, AuthEvent, AuthEventKind, AuthFlowId, DeviceContext, EventId, MfaEnrollmentId,
    MfaFactorId, OpaqueToken, RealmId, SecretBytes, SecretString, Session, SessionId,
    TrustedDevice, TrustedDeviceId, UserId,
};

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "partial-adapter@example.com";

/// What a test makes of the ports the adapter forwards: whether `account_status`
/// (optional, failing closed by default) is forwarded, how many of the next
/// revocations a breach finding asks for fail, and how many were asked for.
#[derive(Default)]
struct Switches {
    account_status: AtomicBool,
    fail_revocations: AtomicU32,
    revocations: AtomicU32,
}

/// Forwards the mandatory methods of every authentication port. `LOGIN`
/// additionally forwards the atomic password-login port.
struct Partial<const LOGIN: bool>(Arc<MemoryAuthStore>, Arc<Switches>);

impl<const LOGIN: bool> Partial<LOGIN> {
    fn new(store: Arc<MemoryAuthStore>) -> Self {
        Self(store, Arc::default())
    }
}

#[async_trait]
impl IdentityStore for Partial<false> {
    async fn create_user(&self, command: CreateUser) -> Result<(), AuthError> {
        IdentityStore::create_user(&*self.0, command).await
    }

    async fn find_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<StoredUser>, AuthError> {
        IdentityStore::find_user_by_email(&*self.0, realm_id, normalized_email).await
    }

    async fn find_user_by_id(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredUser>, AuthError> {
        IdentityStore::find_user_by_id(&*self.0, realm_id, user_id).await
    }

    async fn update_password_hash(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        password_hash: String,
        updated_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        IdentityStore::update_password_hash(&*self.0, realm_id, user_id, password_hash, updated_at)
            .await
    }
}

#[async_trait]
impl IdentityStore for Partial<true> {
    async fn find_password_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<StoredPasswordUser>, AuthError> {
        IdentityStore::find_password_user_by_email(&*self.0, realm_id, normalized_email).await
    }

    async fn account_status(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<AccountStatus>, AuthError> {
        if !self.1.account_status.load(Ordering::SeqCst) {
            // What the port does when an adapter leaves it out.
            return Err(AuthError::storage_unavailable());
        }
        IdentityStore::account_status(&*self.0, realm_id, user_id).await
    }

    async fn commit_password_login(
        &self,
        guard: PasswordLoginGuard,
        grant: PasswordLoginGrant,
    ) -> Result<PasswordLoginCommit, AuthError> {
        IdentityStore::commit_password_login(&*self.0, guard, grant).await
    }

    async fn create_user(&self, command: CreateUser) -> Result<(), AuthError> {
        IdentityStore::create_user(&*self.0, command).await
    }

    async fn find_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<StoredUser>, AuthError> {
        IdentityStore::find_user_by_email(&*self.0, realm_id, normalized_email).await
    }

    async fn find_user_by_id(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredUser>, AuthError> {
        IdentityStore::find_user_by_id(&*self.0, realm_id, user_id).await
    }

    async fn update_password_hash(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        password_hash: String,
        updated_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        IdentityStore::update_password_hash(&*self.0, realm_id, user_id, password_hash, updated_at)
            .await
    }
}

#[async_trait]
impl<const LOGIN: bool> SessionStore for Partial<LOGIN> {
    async fn create_session(&self, command: CreateSession) -> Result<(), AuthError> {
        SessionStore::create_session(&*self.0, command).await
    }

    async fn authenticate_access(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        check: SessionCheck,
    ) -> Result<Option<AccessValidation>, AuthError> {
        SessionStore::authenticate_access(&*self.0, realm_id, digest, check).await
    }

    async fn rotate_refresh(&self, command: RotateRefresh) -> Result<RefreshRotation, AuthError> {
        SessionStore::rotate_refresh(&*self.0, command).await
    }

    async fn revoke_session(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError> {
        SessionStore::revoke_session(&*self.0, realm_id, user_id, session_id, now, audit).await
    }

    async fn revoke_all_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        keep: Option<SessionId>,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<u64, AuthError> {
        SessionStore::revoke_all_sessions(&*self.0, realm_id, user_id, keep, now, audit).await
    }

    /// What a finding of the login stage asks for: counted, and refused as
    /// many times as the test plans.
    async fn revoke_compromised_password_access(
        &self,
        command: RevokeCompromisedPasswordAccess,
    ) -> Result<RevokedAccess, AuthError> {
        self.1.revocations.fetch_add(1, Ordering::SeqCst);
        // Takes one planned failure when any is left (no `fetch_update`:
        // nightly deprecates it for `try_update`, which the MSRV lacks).
        let failures = &self.1.fail_revocations;
        let mut left = failures.load(Ordering::SeqCst);
        let refused = loop {
            let Some(next) = left.checked_sub(1) else {
                break false;
            };
            match failures.compare_exchange_weak(left, next, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break true,
                Err(current) => left = current,
            }
        };
        if refused {
            return Err(AuthError::storage_unavailable());
        }
        SessionStore::revoke_compromised_password_access(&*self.0, command).await
    }

    async fn list_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<Session>, AuthError> {
        SessionStore::list_sessions(&*self.0, realm_id, user_id).await
    }
}

#[async_trait]
impl<const LOGIN: bool> ChallengeStore for Partial<LOGIN> {
    async fn replace_challenge(
        &self,
        realm_id: RealmId,
        challenge: OneTimeChallenge,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        ChallengeStore::replace_challenge(&*self.0, realm_id, challenge, event).await
    }

    async fn consume_email_verification(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<OneTimeOutcome, AuthError> {
        ChallengeStore::consume_email_verification(&*self.0, realm_id, digest, now, audit).await
    }

    async fn reset_password(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        new_password_hash: String,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError> {
        ChallengeStore::reset_password(&*self.0, realm_id, digest, new_password_hash, now, event)
            .await
    }

    async fn find_password_reset_owner(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        ChallengeStore::find_password_reset_owner(&*self.0, realm_id, digest, now).await
    }
}

#[async_trait]
impl<const LOGIN: bool> RateLimitStore for Partial<LOGIN> {
    async fn record_login_attempt(
        &self,
        realm_id: RealmId,
        subject: &str,
        network_hash: Option<&str>,
        now: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<AttemptDecision, AuthError> {
        RateLimitStore::record_login_attempt(&*self.0, realm_id, subject, network_hash, now, policy)
            .await
    }

    async fn clear_login_attempts(
        &self,
        realm_id: RealmId,
        subject: &str,
    ) -> Result<(), AuthError> {
        RateLimitStore::clear_login_attempts(&*self.0, realm_id, subject).await
    }

    async fn release_network_attempt(
        &self,
        realm_id: RealmId,
        network_hash: &str,
        attempted_at: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<(), AuthError> {
        RateLimitStore::release_network_attempt(
            &*self.0,
            realm_id,
            network_hash,
            attempted_at,
            policy,
        )
        .await
    }
}

#[async_trait]
impl<const LOGIN: bool> EventStore for Partial<LOGIN> {
    async fn pending_events(&self, limit: u32) -> Result<Vec<AuthEvent>, AuthError> {
        EventStore::pending_events(&*self.0, limit).await
    }

    async fn acknowledge_event(
        &self,
        event_id: EventId,
        delivered_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        EventStore::acknowledge_event(&*self.0, event_id, delivered_at).await
    }
}

#[async_trait]
impl<const LOGIN: bool> MfaStore for Partial<LOGIN> {
    async fn find_totp_factor(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredTotpFactor>, AuthError> {
        MfaStore::find_totp_factor(&*self.0, realm_id, user_id).await
    }

    async fn replace_totp_enrollment(
        &self,
        enrollment: PendingTotpEnrollment,
    ) -> Result<(), AuthError> {
        MfaStore::replace_totp_enrollment(&*self.0, enrollment).await
    }

    async fn find_totp_enrollment(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        enrollment_id: MfaEnrollmentId,
    ) -> Result<Option<PendingTotpEnrollment>, AuthError> {
        MfaStore::find_totp_enrollment(&*self.0, realm_id, user_id, enrollment_id).await
    }

    async fn record_totp_enrollment_failure(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        enrollment_id: MfaEnrollmentId,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        MfaStore::record_totp_enrollment_failure(&*self.0, realm_id, user_id, enrollment_id, now)
            .await
    }

    async fn activate_totp(
        &self,
        command: ActivateTotp,
    ) -> Result<MfaEnrollmentOutcome, AuthError> {
        MfaStore::activate_totp(&*self.0, command).await
    }

    async fn create_mfa_login_challenge(
        &self,
        challenge: StoredMfaLoginChallenge,
    ) -> Result<(), AuthError> {
        MfaStore::create_mfa_login_challenge(&*self.0, challenge).await
    }

    async fn load_mfa_login_challenge(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<MfaChallengeLookup, AuthError> {
        MfaStore::load_mfa_login_challenge(&*self.0, realm_id, digest, now).await
    }

    async fn record_mfa_login_failure(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        MfaStore::record_mfa_login_failure(&*self.0, realm_id, digest, now).await
    }

    async fn complete_mfa_login(
        &self,
        command: CompleteMfaLogin,
    ) -> Result<MfaCompletionOutcome, AuthError> {
        MfaStore::complete_mfa_login(&*self.0, command).await
    }

    async fn rotate_trusted_and_create_session(
        &self,
        command: RotateTrustedLogin,
    ) -> Result<TrustedLoginOutcome, AuthError> {
        MfaStore::rotate_trusted_and_create_session(&*self.0, command).await
    }

    async fn accept_management_totp(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        factor_id: MfaFactorId,
        counter: u64,
    ) -> Result<bool, AuthError> {
        MfaStore::accept_management_totp(&*self.0, realm_id, user_id, factor_id, counter).await
    }

    async fn consume_management_recovery(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        digest: TokenDigest,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        MfaStore::consume_management_recovery(&*self.0, realm_id, user_id, digest, event).await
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
        MfaStore::replace_recovery_codes(
            &*self.0, realm_id, user_id, session_id, proof, digests, event,
        )
        .await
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
        MfaStore::disable_mfa(&*self.0, realm_id, user_id, session_id, proof, now, event).await
    }

    async fn list_trusted_devices(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<TrustedDevice>, AuthError> {
        MfaStore::list_trusted_devices(&*self.0, realm_id, user_id).await
    }

    async fn revoke_trusted_device(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        trusted_device_id: TrustedDeviceId,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        MfaStore::revoke_trusted_device(&*self.0, realm_id, user_id, trusted_device_id, now, event)
            .await
    }

    async fn factors_needing_rewrap(
        &self,
        realm_id: RealmId,
        active_key_id: &str,
        after: Option<MfaFactorId>,
        limit: u32,
    ) -> Result<Vec<StoredTotpFactor>, AuthError> {
        MfaStore::factors_needing_rewrap(&*self.0, realm_id, active_key_id, after, limit).await
    }

    async fn update_rewrapped_factor(
        &self,
        factor: StoredTotpFactor,
        expected_key_id: &str,
    ) -> Result<bool, AuthError> {
        MfaStore::update_rewrapped_factor(&*self.0, factor, expected_key_id).await
    }
}

/// An audit adapter that can only page the realm log.
struct RealmAuditOnly;

#[async_trait]
impl AuditStore for RealmAuditOnly {
    async fn list_audit_records(
        &self,
        _realm_id: RealmId,
        _before: Option<DateTime<Utc>>,
        _limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        Ok(Vec::new())
    }
}

fn service(
    store: Arc<dyn AuthStore>,
    engine: Argon2PasswordEngine,
) -> Result<AuthService, AuthError> {
    AuthService::builder()
        .store(store)
        .password_engine(Arc::new(engine))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "partial-v1",
            vec![VaultKey::new(
                "partial-v1",
                SecretBytes::new(vec![0x2D; 32]),
            )?],
        )?))
        .config(AuthConfig::default())
        .build()
}

/// The capable service and the partial one share the same data.
struct Fixture<const LOGIN: bool> {
    full: AuthService,
    partial: AuthService,
    realm_id: RealmId,
}

impl<const LOGIN: bool> Fixture<LOGIN>
where
    Partial<LOGIN>: AuthStore + 'static,
{
    async fn new() -> Result<Self, AuthError> {
        let store = Arc::new(MemoryAuthStore::new());
        let full = service(store.clone(), Argon2PasswordEngine::recommended()?)?;
        let partial = service(
            Arc::new(Partial::<LOGIN>::new(store)),
            Argon2PasswordEngine::recommended()?,
        )?;
        let realm_id = RealmId::new();
        let registration = full
            .register(RegisterRequest {
                realm_id,
                email: EMAIL.to_owned(),
                password: SecretString::new(PASSWORD),
                device: DeviceContext::default(),
            })
            .await?;
        full.verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
        Ok(Self {
            full,
            partial,
            realm_id,
        })
    }

    async fn sign_in(&self, service: &AuthService) -> Result<SecretString, AuthError> {
        match service.login(self.login_request(PASSWORD)).await? {
            LoginOutcome::Authenticated(authentication) => Ok(SecretString::new(
                authentication.tokens.access_token.expose_secret(),
            )),
            _ => Err(AuthError::storage_unavailable()),
        }
    }

    fn login_request(&self, password: &str) -> LoginRequest {
        LoginRequest {
            realm_id: self.realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(password),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        }
    }

    async fn user_id(&self, access_token: &SecretString) -> Result<UserId, AuthError> {
        Ok(self
            .full
            .validate_access(self.realm_id, access_token)
            .await?
            .user
            .id)
    }
}

fn unavailable<T>(result: Result<T, AuthError>) -> bool {
    matches!(result, Err(error) if error.code() == ErrorCode::StorageUnavailable)
}

fn password_proof() -> AuthenticatorManagementProof {
    AuthenticatorManagementProof::Password {
        password: SecretString::new(PASSWORD),
        second_factor: None,
    }
}

#[tokio::test]
async fn login_without_the_atomic_login_port_fails_closed() -> Result<(), AuthError> {
    let fixture = Fixture::<false>::new().await?;
    let mut request = fixture.login_request(PASSWORD);
    // A presented trusted-device token is looked up first; the default
    // lookup vouches for nobody.
    request.trusted_device_token = Some(SecretString::new("an-unknown-trusted-device-token"));

    assert!(unavailable(fixture.partial.login(request).await));

    let access_token = fixture.sign_in(&fixture.full).await?;
    let sessions = fixture
        .full
        .list_sessions(fixture.realm_id, &access_token)
        .await?;
    assert_eq!(sessions.len(), 1, "the refused login created no session");
    Ok(())
}

#[tokio::test]
async fn flow_bound_login_without_the_flow_ports_fails_closed() -> Result<(), AuthError> {
    let fixture = Fixture::<true>::new().await?;
    let flow_id = AuthFlowId::new();

    let bound = fixture
        .partial
        .login_in_flow(fixture.login_request(PASSWORD), flow_id, 0)
        .await;
    assert!(unavailable(bound));

    let retry_key = SecretString::new("r".repeat(43));
    let idempotent = fixture
        .partial
        .login_in_flow_idempotent(fixture.login_request(PASSWORD), flow_id, 0, &retry_key)
        .await;
    assert!(unavailable(idempotent));

    let access_token = fixture.sign_in(&fixture.full).await?;
    let sessions = fixture
        .full
        .list_sessions(fixture.realm_id, &access_token)
        .await?;
    assert_eq!(sessions.len(), 1, "no flow-bound session was committed");
    Ok(())
}

#[tokio::test]
async fn default_attempt_ports_still_throttle_and_settle() -> Result<(), AuthError> {
    let fixture = Fixture::<true>::new().await?;
    // The partial adapter has no batched attempt methods: the defaults
    // record each key on its own and settle a success.
    fixture.sign_in(&fixture.partial).await?;

    let limit = AuthConfig::default().login_attempts.max_failures;
    let mut refused = None;
    for _ in 0..=limit {
        let outcome = fixture
            .partial
            .login(fixture.login_request("a wrong passphrase for this account"))
            .await;
        match outcome {
            Err(error) if error.code() == ErrorCode::InvalidCredentials => {}
            Err(error) => {
                refused = Some(error.code());
                break;
            }
            Ok(_) => return Err(AuthError::storage_unavailable()),
        }
    }
    assert_eq!(refused, Some(ErrorCode::RateLimited));
    let blocked = fixture.partial.login(fixture.login_request(PASSWORD)).await;
    assert!(
        matches!(blocked, Err(error) if error.code() == ErrorCode::RateLimited),
        "the right password is refused while the account is throttled"
    );
    Ok(())
}

#[tokio::test]
async fn an_outdated_hash_is_not_upgraded_without_the_rehash_port() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let full = service(store.clone(), Argon2PasswordEngine::recommended()?)?;
    let stronger = || {
        Argon2PasswordEngine::new(Argon2Settings {
            iterations: 3,
            ..Argon2Settings::default()
        })
    };
    let partial = service(Arc::new(Partial::<true>::new(store.clone())), stronger()?)?;
    let realm_id = RealmId::new();
    let registration = full
        .register(RegisterRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    full.verify_email(
        realm_id,
        &SecretString::new(registration.verification.token.expose_secret()),
    )
    .await?;
    let before = IdentityStore::find_user_by_id(&*store, realm_id, registration.user.id)
        .await?
        .and_then(|stored| stored.password_hash)
        .ok_or_else(AuthError::storage_unavailable)?;

    let login = partial
        .login(LoginRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await;

    assert!(
        unavailable(login),
        "the login stops instead of skipping the upgrade"
    );
    let after = IdentityStore::find_user_by_id(&*store, realm_id, registration.user.id)
        .await?
        .and_then(|stored| stored.password_hash)
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(before, after);
    assert!(
        stronger()?.needs_rehash(&after),
        "the weaker hash is still stored"
    );
    Ok(())
}

#[tokio::test]
async fn account_administration_without_its_ports_fails_closed() -> Result<(), AuthError> {
    let fixture = Fixture::<true>::new().await?;
    let access_token = fixture.sign_in(&fixture.full).await?;
    let user_id = fixture.user_id(&access_token).await?;
    let partial = &fixture.partial;
    let realm_id = fixture.realm_id;

    assert!(unavailable(partial.account_status(realm_id, user_id).await));
    assert!(unavailable(
        partial.disable_account(realm_id, user_id).await
    ));
    assert!(unavailable(partial.enable_account(realm_id, user_id).await));
    assert!(unavailable(
        partial
            .request_account_deletion(AccountDeletionRequest {
                realm_id,
                access_token: SecretString::new(access_token.expose_secret()),
                proof: password_proof(),
            })
            .await
    ));
    assert!(unavailable(
        partial
            .restore_account(realm_id, &SecretString::new("an-unknown-restore-token"))
            .await
    ));
    assert!(unavailable(partial.purge_deleted_accounts(10).await));
    let retention = partial.minimum_purge_retention();
    assert!(unavailable(partial.purge_expired(retention, 10).await));

    // The account is untouched: still active, still able to sign in.
    let status = fixture
        .full
        .account_status(realm_id, user_id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(status.disabled_at, None);
    assert_eq!(status.deletion_scheduled_at, None);
    fixture.sign_in(&fixture.full).await?;
    Ok(())
}

#[tokio::test]
async fn credential_changes_without_their_ports_fail_closed() -> Result<(), AuthError> {
    let fixture = Fixture::<true>::new().await?;
    let access_token = fixture.sign_in(&fixture.full).await?;
    let partial = &fixture.partial;
    let realm_id = fixture.realm_id;

    assert!(unavailable(
        partial
            .change_password(ChangePasswordRequest {
                realm_id,
                access_token: SecretString::new(access_token.expose_secret()),
                current_password: SecretString::new(PASSWORD),
                second_factor: None,
                new_password: SecretString::new("an entirely new passphrase 2026"),
            })
            .await
    ));
    assert!(unavailable(
        partial
            .set_password(SetPasswordRequest {
                realm_id,
                access_token: SecretString::new(access_token.expose_secret()),
                new_password: SecretString::new("an entirely new passphrase 2026"),
                proof: password_proof(),
            })
            .await
    ));
    assert!(unavailable(
        partial
            .request_email_change(RequestEmailChangeRequest {
                realm_id,
                access_token: SecretString::new(access_token.expose_secret()),
                new_email: "moved@example.com".to_owned(),
                proof: password_proof(),
            })
            .await
    ));
    let token = SecretString::new("an-unknown-email-change-token");
    assert!(unavailable(
        partial.confirm_email_change(realm_id, &token).await
    ));
    assert!(unavailable(
        partial.revert_email_change(realm_id, &token).await
    ));

    // The old password and address still sign in.
    fixture.sign_in(&fixture.full).await?;
    Ok(())
}

#[tokio::test]
async fn optional_queries_without_support_fail_closed() -> Result<(), AuthError> {
    let store = Partial::<true>::new(Arc::new(MemoryAuthStore::new()));
    let realm_id = RealmId::new();
    let now = Utc::now();
    let digest = sdk_auth_crypto::digest_token(&OpaqueToken::new("an-opaque-bearer-token"));

    assert!(unavailable(
        store
            .find_flow_receipt(
                realm_id,
                AuthFlowId::new(),
                FlowReceiptOperation::MfaCompletion
            )
            .await
    ));
    assert!(unavailable(
        store
            .find_receipt_auth_flow(realm_id, AuthFlowId::new())
            .await
    ));
    assert!(unavailable(
        store.redact_expired_flow_receipts(now, 10).await
    ));
    assert!(unavailable(store.due_account_deletions(now, 10).await));
    assert!(unavailable(
        store
            .delete_account(DeleteAccount {
                realm_id,
                user_id: UserId::new(),
                now,
                event: AuthEvent {
                    id: EventId::new(),
                    realm_id,
                    user_id: UserId::new(),
                    kind: AuthEventKind::AccountDeleted,
                    payload: "{}".to_owned(),
                    created_at: now,
                },
            })
            .await
    ));
    assert!(unavailable(
        store
            .is_flow_receipt_refresh_active(realm_id, SessionId::new(), digest, now)
            .await
    ));
    // A trusted-device lookup the adapter cannot answer vouches for nobody.
    assert_eq!(
        store.trusted_device_owner(realm_id, digest, now).await?,
        None
    );
    // Releasing attempts is a no-op by default, never an error.
    store.release_attempts(realm_id, &[], now).await?;
    assert!(unavailable(
        RealmAuditOnly
            .list_user_audit_records(realm_id, UserId::new(), None, 10)
            .await
    ));
    Ok(())
}

/// Reports every password.
struct ListsEverything;

#[async_trait]
impl PasswordBreachChecker for ListsEverything {
    async fn check(&self, _sha1: &zeroize::Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        Ok(true)
    }
}

/// A password marked breached needs the account's status before the
/// sign-in goes on. A store that cannot say fails the sign-in: going on would
/// open a session with that password, as if the policy were `flag`.
#[tokio::test]
async fn a_breached_password_needs_the_account_status_port() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let full = service(store.clone(), Argon2PasswordEngine::recommended()?)?;
    let partial = AuthService::builder()
        .store(Arc::new(Partial::<true>::new(store)))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "partial-v1",
            vec![VaultKey::new(
                "partial-v1",
                SecretBytes::new(vec![0x2D; 32]),
            )?],
        )?))
        .password_breach_checker(Arc::new(ListsEverything), BreachCheckMode::Api)
        .login_breach_check(LoginBreachCheck::new(
            CompromisedPasswordPolicy::RequireChange,
            Arc::new(|| {}),
        ))
        .config(AuthConfig::default())
        .build()?;
    let realm_id = RealmId::new();
    let registration = full
        .register(RegisterRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    full.verify_email(
        realm_id,
        &SecretString::new(registration.verification.token.expose_secret()),
    )
    .await?;
    let login = || LoginRequest {
        realm_id,
        email: EMAIL.to_owned(),
        password: SecretString::new(PASSWORD),
        remember_me: false,
        device: DeviceContext::default(),
        trusted_device_token: None,
        device_token: None,
    };
    assert!(matches!(
        partial.login(login()).await?,
        LoginOutcome::Authenticated(_)
    ));
    let worker = partial
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(worker.run_queued().await, 1);

    assert!(unavailable(partial.login(login()).await));
    Ok(())
}

async fn verified_account(service: &AuthService, realm_id: RealmId) -> Result<(), AuthError> {
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await
}

/// A finding under `require_change` ends the account's sessions after its
/// mark is kept. A store that fails then is tried again in the worker, with
/// the host's pause between the attempts, and given up on after the third:
/// logged as an error and counted. The refused sign-in that follows never
/// ends sessions, however often it is made: whoever knows the password would
/// end the account's sessions with every attempt.
#[tokio::test]
async fn a_failed_revocation_is_tried_again_in_the_worker_and_never_by_a_refused_sign_in()
-> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let full = service(store.clone(), Argon2PasswordEngine::recommended()?)?;
    let adapter = Partial::<true>::new(store.clone());
    let switches = Arc::clone(&adapter.1);
    switches.account_status.store(true, Ordering::SeqCst);
    let pauses = Arc::new(Mutex::new(Vec::<Pause>::new()));
    let recorded = Arc::clone(&pauses);
    let check = LoginBreachCheck::new(CompromisedPasswordPolicy::RequireChange, Arc::new(|| {}))
        .revoke_pause(Arc::new(move |pause| {
            recorded
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(pause);
            Box::pin(async {})
        }));
    let partial = AuthService::builder()
        .store(Arc::new(adapter))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "partial-v1",
            vec![VaultKey::new(
                "partial-v1",
                SecretBytes::new(vec![0x2D; 32]),
            )?],
        )?))
        .password_breach_checker(Arc::new(ListsEverything), BreachCheckMode::Api)
        .login_breach_check(check)
        .config(AuthConfig::default())
        .build()?;
    let worker = partial
        .login_breach_worker()
        .ok_or_else(AuthError::storage_unavailable)?;
    let login = |realm_id: RealmId| LoginRequest {
        realm_id,
        email: EMAIL.to_owned(),
        password: SecretString::new(PASSWORD),
        remember_me: false,
        device: DeviceContext::default(),
        trusted_device_token: None,
        device_token: None,
    };
    let sign_in = |realm_id: RealmId| {
        let partial = &partial;
        let request = login(realm_id);
        async move {
            match partial.login(request).await? {
                LoginOutcome::Authenticated(authentication) => Ok(SecretString::new(
                    authentication.tokens.access_token.expose_secret(),
                )),
                _ => Err(AuthError::storage_unavailable()),
            }
        }
    };
    let pauses_taken = || {
        let mut taken = pauses.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *taken)
    };
    let revocations = || switches.revocations.load(Ordering::SeqCst);
    let (healing, failing) = (RealmId::new(), RealmId::new());
    verified_account(&full, healing).await?;
    verified_account(&full, failing).await?;

    // Two refusals, then the store is back: the third attempt ends the
    // session, once, after the pauses of 1 s and 2 s.
    let opened = sign_in(healing).await?;
    assert!(full.validate_access(healing, &opened).await.is_ok());
    switches.fail_revocations.store(2, Ordering::SeqCst);
    assert_eq!(worker.run_queued().await, 1);
    assert_eq!(revocations(), 3);
    assert_eq!(pauses_taken(), [Pause::from_secs(1), Pause::from_secs(2)]);
    assert!(full.validate_access(healing, &opened).await.is_err());
    let audit = store.list_audit_records(healing, None, 100).await?;
    let ended = audit
        .iter()
        .filter(|record| record.kind == AuthEventKind::SessionsRevoked)
        .count();
    assert_eq!(ended, 1, "recorded once, not once per attempt");
    assert_eq!(
        partial.breach_metrics().map(|m| m.revocations_failed),
        Some(0)
    );

    // Three refusals: given up on. The session stays until it expires, and
    // the count says so.
    let kept = sign_in(failing).await?;
    switches.fail_revocations.store(3, Ordering::SeqCst);
    assert_eq!(worker.run_queued().await, 1);
    assert_eq!(revocations(), 6);
    assert_eq!(pauses_taken(), [Pause::from_secs(1), Pause::from_secs(2)]);
    assert!(full.validate_access(failing, &kept).await.is_ok());
    assert_eq!(
        partial.breach_metrics().map(|m| m.revocations_failed),
        Some(1)
    );

    // The refused sign-in asks the store for nothing of the kind.
    for _ in 0..3 {
        assert_eq!(
            partial
                .login(login(failing))
                .await
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::PasswordChangeRequired)
        );
    }
    assert_eq!(worker.run_queued().await, 0);
    assert_eq!(revocations(), 6);
    assert!(full.validate_access(failing, &kept).await.is_ok());
    assert_eq!(
        partial.breach_metrics().map(|m| m.revocations_failed),
        Some(1)
    );
    Ok(())
}
