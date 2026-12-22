//! A password marked compromised proves nothing under `require_change`. It
//! cannot replace itself, manage the account's factors or address, export the
//! account or step up to IAM, and a session it opened with a second factor no
//! longer counts as a fresh proof; only a reset replaces it. A second factor
//! typed after the finding opens no session, and the finding consumes the
//! second-factor challenges still pending. Under `flag` the mark only informs.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_authorization::RoleKey;
use sdk_auth_core::{
    AccountDeletionRequest, AuditStore as _, AuthConfig, AuthFlow, AuthFlowIntent, AuthFlowStatus,
    AuthFlowStep, AuthFlowStore as _, AuthService, Authentication, AuthenticatorManagementProof,
    BeginPasskeyLoginRequest, BeginPasskeyRegistrationRequest, BeginTotpEnrollmentRequest,
    BeginTotpReplacementRequest, BreachCheckMode, BreachMark, BreachMarkKey, BreachMarks,
    BreachUnavailable, COMPROMISED_MARK_DAYS, ChallengeDispatch, ChangePasswordRequest, Clock as _,
    CompleteFederatedLinkRequest, CompleteLoginRequest, CompromisedPasswordPolicy,
    ConfirmTotpEnrollmentRequest, EventStore as _, FinishPasskeyLoginRequest,
    FinishPasskeyRegistrationRequest, FlowReceiptOperation, IamAdminProof, IdentityStore as _,
    LOGIN_BREACH_QUEUE, LoginBreachCheck, LoginBreachWorker, LoginOutcome, LoginRequest,
    ManageMfaRequest, MemoryBreachMarks, MfaLoginChallenge, MfaManagementProof, MfaStore as _,
    PasswordBreachChecker, PrimaryAuthMethod, RegisterRequest, RequestEmailChangeRequest,
    ResetPasswordRequest, RevokePasskeyRequest, SdkAuth, SecondFactorMethod, SecondFactorProof,
    StoredPasswordUser, UnlinkFederatedIdentityRequest, VersionedPasskeyCredential,
    WebAuthnAuthenticationResult, WebAuthnCeremony, WebAuthnEngine, WebAuthnProviderMetadata,
    WebAuthnRegistrationResult,
};
use sdk_auth_crypto::{OsTokenGenerator, PasswordEngine, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{
    AuthEventKind, AuthenticationMethod, DeviceContext, PasskeyId, RealmId, SecretBytes,
    SecretString, User, UserId,
};
use sha1::Digest as _;
use zeroize::Zeroizing;

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const EMAIL: &str = "reauth.owner@example.com";
const PASSWORD: &str = "Unlisted harbor lantern 58";
const REPLACEMENT: &str = "Another unlisted passphrase 31";
const WRONG: &str = "Not the password at all 7";
const PROVIDER: &str = "reauth-passkey-provider";

/// Fast, deterministic stand-in for Argon2: outcomes, not hashing cost, are
/// under test here, and one test signs a thousand accounts in.
struct PlainPasswordEngine;

impl PasswordEngine for PlainPasswordEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        Ok(format!("$plain${}", password.expose_secret()))
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        Ok(self.hash(password)? == encoded)
    }

    fn fake_verify(&self, _password: &SecretString) -> Result<(), AuthError> {
        Ok(())
    }

    fn needs_rehash(&self, _encoded: &str) -> bool {
        false
    }
}

/// Reports the passwords listed so far, or nothing while `down`.
#[derive(Default)]
struct Source {
    listed: Mutex<Vec<[u8; 20]>>,
    down: AtomicBool,
}

impl Source {
    fn list(&self, password: &str) {
        let mut digest = [0_u8; 20];
        digest.copy_from_slice(&sha1::Sha1::digest(password.as_bytes()));
        if let Ok(mut listed) = self.listed.lock() {
            listed.push(digest);
        }
    }
}

#[async_trait]
impl PasswordBreachChecker for Source {
    async fn check(&self, sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        if self.down.load(Ordering::SeqCst) {
            return Err(BreachUnavailable::Connect);
        }
        Ok(self
            .listed
            .lock()
            .map_or(false, |listed| listed.contains(&**sha1)))
    }
}

/// Marks in memory that count their reads and can be made unreadable, as a
/// Redis outage would.
#[derive(Default)]
struct CountingMarks {
    inner: MemoryBreachMarks,
    reads: AtomicUsize,
    broken: AtomicBool,
}

impl CountingMarks {
    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn set_broken(&self, broken: bool) {
        self.broken.store(broken, Ordering::SeqCst);
    }

    /// What the store holds at `key`, without counting a read.
    async fn peek(
        &self,
        key: BreachMarkKey,
        now: DateTime<Utc>,
    ) -> Result<Option<BreachMark>, AuthError> {
        self.inner.get(key, now).await
    }
}

#[async_trait]
impl BreachMarks for CountingMarks {
    async fn get(
        &self,
        key: BreachMarkKey,
        now: DateTime<Utc>,
    ) -> Result<Option<BreachMark>, AuthError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.broken.load(Ordering::SeqCst) {
            return Err(AuthError::dependency_unavailable());
        }
        self.inner.get(key, now).await
    }

    async fn put(
        &self,
        key: BreachMarkKey,
        mark: BreachMark,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<(), AuthError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(AuthError::dependency_unavailable());
        }
        self.inner.put(key, mark, now, ttl).await
    }
}

/// Registers and signs in one fixed passkey, credential `[1; 32]`.
struct OnePasskey;

impl OnePasskey {
    fn ceremony(state: &[u8]) -> WebAuthnCeremony {
        WebAuthnCeremony {
            public_options_json: "{\"publicKey\":{}}".to_owned(),
            provider_id: PROVIDER.to_owned(),
            state_format: 1,
            state: state.to_vec(),
        }
    }
}

impl WebAuthnEngine for OnePasskey {
    fn metadata(&self) -> WebAuthnProviderMetadata {
        WebAuthnProviderMetadata {
            provider_id: PROVIDER.to_owned(),
            state_format: 1,
            credential_format: 1,
        }
    }

    fn start_registration(
        &self,
        _realm_id: RealmId,
        _user_id: UserId,
        _user_name: &str,
        _display_name: &str,
        _existing: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnCeremony, AuthError> {
        Ok(Self::ceremony(b"registration"))
    }

    fn finish_registration(
        &self,
        _realm_id: RealmId,
        _response_json: &str,
        state: &[u8],
        _state_format: u16,
    ) -> Result<WebAuthnRegistrationResult, AuthError> {
        if state != b"registration" {
            return Err(AuthError::invalid_credentials());
        }
        Ok(WebAuthnRegistrationResult {
            credential_id: vec![1; 32],
            provider_id: PROVIDER.to_owned(),
            credential_format: 1,
            credential_blob: vec![1, 0],
        })
    }

    fn start_authentication(
        &self,
        _realm_id: RealmId,
        credentials: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnCeremony, AuthError> {
        if credentials.is_empty() {
            return Err(AuthError::invalid_credentials());
        }
        Ok(Self::ceremony(b"authentication"))
    }

    fn finish_authentication(
        &self,
        _realm_id: RealmId,
        _response_json: &str,
        state: &[u8],
        _state_format: u16,
        credentials: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnAuthenticationResult, AuthError> {
        if state != b"authentication" {
            return Err(AuthError::invalid_credentials());
        }
        let credential = credentials
            .iter()
            .find(|value| value.credential_id == vec![1; 32])
            .ok_or_else(AuthError::invalid_credentials)?;
        Ok(WebAuthnAuthenticationResult {
            credential_id: credential.credential_id.clone(),
            provider_id: PROVIDER.to_owned(),
            credential_format: 1,
            credential_blob: vec![1, 1],
            signature_counter: 1,
            user_verified: true,
            backup_eligible: true,
            backed_up: true,
        })
    }
}

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 8, 9, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn vault() -> Result<Arc<XChaCha20Vault>, AuthError> {
    Ok(Arc::new(XChaCha20Vault::new(
        "reauth-breach",
        vec![VaultKey::new(
            "reauth-breach",
            SecretBytes::new(vec![0x2B; 32]),
        )?],
    )?))
}

fn check(policy: CompromisedPasswordPolicy, marks: &Arc<CountingMarks>) -> LoginBreachCheck {
    LoginBreachCheck::new(policy, Arc::new(|| {})).marks(Arc::clone(marks) as _)
}

fn code<T>(outcome: Result<T, AuthError>) -> Option<ErrorCode> {
    outcome.err().map(|error| error.code())
}

fn access(authentication: &Authentication) -> SecretString {
    SecretString::new(authentication.tokens.access_token.expose_secret())
}

fn request(realm: RealmId, email: &str, password: &str) -> LoginRequest {
    LoginRequest {
        realm_id: realm,
        email: email.to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    }
}

/// One account in one realm, on an `AuthService` whose marks and breach
/// source the test controls.
struct Fixture {
    store: Arc<MemoryAuthStore>,
    marks: Arc<CountingMarks>,
    source: Arc<Source>,
    clock: Arc<ManualClock>,
    service: AuthService,
    realm: RealmId,
}

impl Fixture {
    fn new(policy: CompromisedPasswordPolicy) -> Result<Self, AuthError> {
        let store = Arc::new(MemoryAuthStore::new());
        let marks = Arc::new(CountingMarks::default());
        let source = Arc::new(Source::default());
        let clock = Arc::new(ManualClock::new(start()?));
        let service = AuthService::builder()
            .store(Arc::clone(&store) as _)
            .password_engine(Arc::new(PlainPasswordEngine))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(vault()?)
            .clock(Arc::clone(&clock) as _)
            .password_breach_checker(Arc::clone(&source) as _, BreachCheckMode::Api)
            .login_breach_check(check(policy, &marks).audit_store(Arc::clone(&store) as _))
            .config(AuthConfig::default())
            .build()?;
        Ok(Self {
            store,
            marks,
            source,
            clock,
            service,
            realm: RealmId::new(),
        })
    }

    async fn sign_up_as(&self, email: &str) -> Result<User, AuthError> {
        let registration = self
            .service
            .register(RegisterRequest {
                realm_id: self.realm,
                email: email.to_owned(),
                password: SecretString::new(PASSWORD),
                device: DeviceContext::default(),
            })
            .await?;
        self.service
            .verify_email(
                self.realm,
                &SecretString::new(registration.verification.token.expose_secret()),
            )
            .await?;
        Ok(registration.user)
    }

    async fn sign_up(&self) -> Result<User, AuthError> {
        self.sign_up_as(EMAIL).await
    }

    async fn login(&self, password: &str) -> Result<LoginOutcome, AuthError> {
        self.service
            .login(request(self.realm, EMAIL, password))
            .await
    }

    async fn signed_in_with(&self, password: &str) -> Result<Authentication, AuthError> {
        match self.login(password).await? {
            LoginOutcome::Authenticated(authentication) => Ok(*authentication),
            _ => Err(AuthError::storage_unavailable()),
        }
    }

    async fn signed_in(&self) -> Result<Authentication, AuthError> {
        self.signed_in_with(PASSWORD).await
    }

    async fn challenge(&self) -> Result<MfaLoginChallenge, AuthError> {
        match self.login(PASSWORD).await? {
            LoginOutcome::SecondFactorRequired(challenge) => Ok(challenge),
            _ => Err(AuthError::storage_unavailable()),
        }
    }

    async fn complete(
        &self,
        challenge: &MfaLoginChallenge,
        proof: SecondFactorProof,
    ) -> Result<Authentication, AuthError> {
        self.service
            .complete_login(CompleteLoginRequest {
                realm_id: self.realm,
                challenge_token: SecretString::new(challenge.token.expose_secret()),
                proof,
                trust_device: false,
            })
            .await
    }

    /// Whether `authentication` still opens its session.
    async fn alive(&self, authentication: &Authentication) -> bool {
        self.service
            .validate_access(self.realm, &access(authentication))
            .await
            .is_ok()
    }

    async fn stored(&self) -> Result<StoredPasswordUser, AuthError> {
        self.store
            .find_password_user_by_email(self.realm, EMAIL)
            .await?
            .ok_or_else(AuthError::storage_unavailable)
    }

    /// The key of the account's current password.
    async fn key(&self) -> Result<BreachMarkKey, AuthError> {
        let stored = self.stored().await?;
        Ok(BreachMarkKey {
            realm_id: self.realm,
            user_id: stored.stored.user.id,
            revision: stored.revision,
        })
    }

    /// Marks the current password, as the login stage's worker would.
    async fn mark(&self, mark: BreachMark) -> Result<(), AuthError> {
        let key = self.key().await?;
        self.marks
            .inner
            .put(
                key,
                mark,
                self.clock.now(),
                Duration::days(COMPROMISED_MARK_DAYS),
            )
            .await
    }

    fn worker(&self) -> Result<LoginBreachWorker, AuthError> {
        self.service
            .login_breach_worker()
            .ok_or_else(AuthError::storage_unavailable)
    }

    /// A TOTP code for the next time step.
    fn totp(&self, seed: &str) -> Result<SecretString, AuthError> {
        self.clock.advance(Duration::seconds(30))?;
        Ok(SecretString::new(test_totp(
            seed,
            self.clock.now().timestamp(),
        )?))
    }

    /// Enrolls TOTP with the password; returns the seed and recovery codes.
    async fn enroll(
        &self,
        session: &Authentication,
    ) -> Result<(String, Vec<SecretString>), AuthError> {
        let enrollment = self
            .service
            .begin_totp_enrollment(BeginTotpEnrollmentRequest {
                realm_id: self.realm,
                access_token: access(session),
                password: SecretString::new(PASSWORD),
                issuer: "Reauth Breach".to_owned(),
            })
            .await?;
        let seed = enrollment.base32_secret.expose_secret().to_owned();
        let activation = self
            .service
            .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
                realm_id: self.realm,
                access_token: access(session),
                enrollment_id: enrollment.id,
                code: self.totp(&seed)?,
                trust_current_device: false,
            })
            .await?;
        Ok((seed, activation.recovery_codes))
    }

    async fn change(
        &self,
        session: &Authentication,
        current: &str,
        second_factor: Option<SecondFactorProof>,
    ) -> Result<(), AuthError> {
        self.service
            .change_password(ChangePasswordRequest {
                realm_id: self.realm,
                access_token: access(session),
                current_password: SecretString::new(current),
                second_factor,
                new_password: SecretString::new(REPLACEMENT),
            })
            .await
    }

    async fn begin_enrollment(
        &self,
        session: &Authentication,
        password: &str,
    ) -> Result<(), AuthError> {
        self.service
            .begin_totp_enrollment(BeginTotpEnrollmentRequest {
                realm_id: self.realm,
                access_token: access(session),
                password: SecretString::new(password),
                issuer: "Reauth Breach".to_owned(),
            })
            .await
            .map(drop)
    }

    async fn reset(&self) -> Result<(), AuthError> {
        let reset = self
            .service
            .request_password_reset(self.realm, EMAIL.to_owned())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        self.service
            .reset_password(ResetPasswordRequest {
                realm_id: self.realm,
                reset_token: SecretString::new(reset.token.expose_secret()),
                new_password: SecretString::new(REPLACEMENT),
                device: DeviceContext::default(),
            })
            .await
    }

    async fn reset_for(&self, challenge: &str) -> Result<Option<ChallengeDispatch>, AuthError> {
        self.service
            .request_password_reset_for_challenge(self.realm, &SecretString::new(challenge))
            .await
    }

    async fn count(&self, kind: AuthEventKind) -> Result<usize, AuthError> {
        Ok(self
            .store
            .list_audit_records(self.realm, None, 1_000)
            .await?
            .iter()
            .filter(|record| record.kind == kind)
            .count())
    }

    async fn published(&self) -> Result<usize, AuthError> {
        Ok(self.store.pending_events(1_000).await?.len())
    }

    async fn counter(&self, user: UserId) -> Result<Option<u64>, AuthError> {
        Ok(self
            .store
            .find_totp_factor(self.realm, user)
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .last_accepted_counter)
    }
}

fn management(second_factor: SecondFactorProof) -> MfaManagementProof {
    MfaManagementProof {
        password: SecretString::new(PASSWORD),
        second_factor,
    }
}

fn password_proof(second_factor: Option<SecondFactorProof>) -> AuthenticatorManagementProof {
    AuthenticatorManagementProof::Password {
        password: SecretString::new(PASSWORD),
        second_factor,
    }
}

/// The right password, once marked, cannot replace itself: `403`, the hash
/// and its revision stay, nothing is recorded, and the session stays. The
/// right password is no failure: it clears the reauthentication attempts.
#[tokio::test]
async fn a_compromised_password_cannot_change_itself_under_require_change() -> Result<(), AuthError>
{
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    fixture.mark(BreachMark::Compromised).await?;
    let before = fixture.stored().await?;

    // Three wrong tries and the right one, twice: eight attempts in the
    // window would be blocked (five allowed) unless the right one clears
    // the count.
    for _ in 0..2 {
        for _ in 0..3 {
            assert_eq!(
                code(fixture.change(&session, WRONG, None).await),
                Some(ErrorCode::InvalidCredentials)
            );
        }
        assert_eq!(
            code(fixture.change(&session, PASSWORD, None).await),
            Some(ErrorCode::PasswordChangeRequired)
        );
    }
    let after = fixture.stored().await?;
    assert_eq!(after.revision, before.revision);
    assert_eq!(after.stored.password_hash, before.stored.password_hash);
    assert_eq!(fixture.count(AuthEventKind::PasswordChanged).await?, 0);
    assert!(fixture.alive(&session).await);
    assert_eq!(ErrorCode::PasswordChangeRequired.http_status(), 403);
    Ok(())
}

/// One caller of each family that takes the password as a fresh proof. All
/// refuse the marked password the same way, before the second factor is
/// looked at and before anything changes.
#[tokio::test]
async fn every_password_proof_refuses_a_compromised_password() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let marks = Arc::new(CountingMarks::default());
    let clock = Arc::new(ManualClock::new(start()?));
    let sdk = SdkAuth::builder()
        .store(Arc::clone(&store))
        .passkey_store(Arc::clone(&store) as _)
        .webauthn_engine(Arc::new(OnePasskey))
        .password_engine(Arc::new(PlainPasswordEngine))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(vault()?)
        .clock(Arc::clone(&clock) as _)
        .password_breach_checker(Arc::new(Source::default()), BreachCheckMode::Api)
        .login_breach_check(check(CompromisedPasswordPolicy::RequireChange, &marks))
        .auth_config(AuthConfig::default())
        .build()?;
    let passkeys = sdk.passkeys().ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    let registration = sdk
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    sdk.identity()
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let user = registration.user.id;
    let session = match sdk
        .authentication()
        .login(request(realm, EMAIL, PASSWORD))
        .await?
    {
        LoginOutcome::Authenticated(authentication) => *authentication,
        _ => return Err(AuthError::storage_unavailable()),
    };
    let token = || access(&session);
    let enrollment = sdk
        .mfa()
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: token(),
            password: SecretString::new(PASSWORD),
            issuer: "Reauth Breach".to_owned(),
        })
        .await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    clock.advance(Duration::seconds(30))?;
    sdk.mfa()
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: token(),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(&seed, clock.now().timestamp())?),
            trust_current_device: false,
        })
        .await?;
    let revision = store
        .find_password_user_by_email(realm, EMAIL)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .revision;
    marks
        .inner
        .put(
            BreachMarkKey {
                realm_id: realm,
                user_id: user,
                revision,
            },
            BreachMark::Compromised,
            clock.now(),
            Duration::days(COMPROMISED_MARK_DAYS),
        )
        .await?;
    clock.advance(Duration::seconds(30))?;
    let totp = test_totp(&seed, clock.now().timestamp())?;
    let factor = || SecondFactorProof::Totp(SecretString::new(&totp));
    let admin = || IamAdminProof::new(realm, token(), management(factor()));
    let audit_before = store.list_audit_records(realm, None, 1_000).await?.len();
    let published_before = store.pending_events(1_000).await?.len();
    let counter_before = store
        .find_totp_factor(realm, user)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .last_accepted_counter;

    let outcomes = [
        (
            "change_password",
            code(
                sdk.recovery()
                    .change_password(ChangePasswordRequest {
                        realm_id: realm,
                        access_token: token(),
                        current_password: SecretString::new(PASSWORD),
                        second_factor: Some(factor()),
                        new_password: SecretString::new(REPLACEMENT),
                    })
                    .await,
            ),
        ),
        (
            "begin_totp_enrollment",
            code(
                sdk.mfa()
                    .begin_totp_enrollment(BeginTotpEnrollmentRequest {
                        realm_id: realm,
                        access_token: token(),
                        password: SecretString::new(PASSWORD),
                        issuer: "Reauth Breach".to_owned(),
                    })
                    .await,
            ),
        ),
        (
            "begin_totp_replacement",
            code(
                sdk.mfa()
                    .begin_totp_replacement(BeginTotpReplacementRequest {
                        realm_id: realm,
                        access_token: token(),
                        proof: management(factor()),
                        issuer: "Reauth Breach".to_owned(),
                    })
                    .await,
            ),
        ),
        (
            "regenerate_recovery_codes",
            code(
                sdk.mfa()
                    .regenerate_recovery_codes(ManageMfaRequest {
                        realm_id: realm,
                        access_token: token(),
                        proof: management(factor()),
                    })
                    .await,
            ),
        ),
        (
            "disable_mfa",
            code(
                sdk.mfa()
                    .disable_mfa(ManageMfaRequest {
                        realm_id: realm,
                        access_token: token(),
                        proof: management(factor()),
                    })
                    .await,
            ),
        ),
        (
            "request_deletion",
            code(
                sdk.identity()
                    .request_deletion(AccountDeletionRequest {
                        realm_id: realm,
                        access_token: token(),
                        proof: password_proof(Some(factor())),
                    })
                    .await,
            ),
        ),
        (
            "request_email_change",
            code(
                sdk.identity()
                    .request_email_change(RequestEmailChangeRequest {
                        realm_id: realm,
                        access_token: token(),
                        new_email: "reauth.new@example.com".to_owned(),
                        proof: password_proof(Some(factor())),
                    })
                    .await,
            ),
        ),
        (
            "export_account_data",
            code(
                sdk.export_account_data(realm, &token(), &password_proof(Some(factor())))
                    .await,
            ),
        ),
        (
            "passkey begin_registration",
            code(
                passkeys
                    .begin_registration(BeginPasskeyRegistrationRequest {
                        realm_id: realm,
                        access_token: token(),
                        label: "Laptop key".to_owned(),
                        proof: password_proof(Some(factor())),
                    })
                    .await,
            ),
        ),
        (
            "passkey revoke",
            code(
                passkeys
                    .revoke(RevokePasskeyRequest {
                        realm_id: realm,
                        access_token: token(),
                        passkey_id: PasskeyId::new(),
                        proof: password_proof(Some(factor())),
                    })
                    .await,
            ),
        ),
        (
            "federation complete_link",
            code(
                sdk.federation()
                    .complete_link(CompleteFederatedLinkRequest {
                        realm_id: realm,
                        access_token: token(),
                        link_token: SecretString::new("a-link-token-never-issued"),
                        proof: password_proof(Some(factor())),
                    })
                    .await,
            ),
        ),
        (
            "federation unlink_identity",
            code(
                sdk.federation()
                    .unlink_identity(UnlinkFederatedIdentityRequest {
                        realm_id: realm,
                        access_token: token(),
                        issuer: "https://accounts.example.com".to_owned(),
                        subject: "reauth-subject".to_owned(),
                        proof: password_proof(Some(factor())),
                    })
                    .await,
            ),
        ),
        (
            "iam create_role",
            code(
                sdk.iam()
                    .create_role(
                        admin(),
                        RoleKey::parse("report_reader")?,
                        "Report reader",
                        "Reads reports",
                    )
                    .await,
            ),
        ),
        (
            "audit list_records (authorize_audit_reader)",
            code(sdk.audit().list_records(admin(), None, 10).await),
        ),
    ];
    for (caller, outcome) in outcomes {
        assert_eq!(outcome, Some(ErrorCode::PasswordChangeRequired), "{caller}");
    }

    // Nothing changed: no record or event (no new factor, deletion, address
    // challenge, passkey, link or role), the code is unspent, and the
    // session still works.
    assert_eq!(
        store.list_audit_records(realm, None, 1_000).await?.len(),
        audit_before
    );
    assert_eq!(store.pending_events(1_000).await?.len(), published_before);
    let factor_after = store
        .find_totp_factor(realm, user)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(factor_after.last_accepted_counter, counter_before);
    assert!(passkeys.list(realm, &token()).await?.is_empty());
    assert!(
        sdk.authentication()
            .validate_access(realm, &token())
            .await
            .is_ok()
    );
    Ok(())
}

/// A wrong current password is the same `401` as before, and reads no mark.
#[tokio::test]
async fn a_wrong_current_password_reads_no_mark() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    fixture.mark(BreachMark::Compromised).await?;
    let reads = fixture.marks.reads();

    assert_eq!(
        code(fixture.change(&session, WRONG, None).await),
        Some(ErrorCode::InvalidCredentials)
    );
    assert_eq!(
        code(fixture.begin_enrollment(&session, WRONG).await),
        Some(ErrorCode::InvalidCredentials)
    );
    assert_eq!(ErrorCode::InvalidCredentials.http_status(), 401);
    assert_eq!(fixture.marks.reads(), reads);
    Ok(())
}

/// A session opened with the password and a second factor proves no more
/// than that password: once it is marked, `CurrentMfaSession` is refused. A
/// passkey session never involved the password and still proves.
#[tokio::test]
async fn a_current_mfa_session_is_no_proof_once_its_password_is_marked() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let marks = Arc::new(CountingMarks::default());
    let clock = Arc::new(ManualClock::new(start()?));
    let sdk = SdkAuth::builder()
        .store(Arc::clone(&store))
        .passkey_store(Arc::clone(&store) as _)
        .webauthn_engine(Arc::new(OnePasskey))
        .password_engine(Arc::new(PlainPasswordEngine))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(vault()?)
        .clock(Arc::clone(&clock) as _)
        .password_breach_checker(Arc::new(Source::default()), BreachCheckMode::Api)
        .login_breach_check(check(CompromisedPasswordPolicy::RequireChange, &marks))
        .auth_config(AuthConfig::default())
        .build()?;
    let passkeys = sdk.passkeys().ok_or_else(AuthError::storage_unavailable)?;
    let realm = RealmId::new();
    let registration = sdk
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    sdk.identity()
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let password_session = match sdk
        .authentication()
        .login(request(realm, EMAIL, PASSWORD))
        .await?
    {
        LoginOutcome::Authenticated(authentication) => *authentication,
        _ => return Err(AuthError::storage_unavailable()),
    };
    let ceremony = passkeys
        .begin_registration(BeginPasskeyRegistrationRequest {
            realm_id: realm,
            access_token: access(&password_session),
            label: "Laptop key".to_owned(),
            proof: password_proof(None),
        })
        .await?;
    passkeys
        .finish_registration(FinishPasskeyRegistrationRequest {
            realm_id: realm,
            access_token: access(&password_session),
            ceremony_token: SecretString::new(ceremony.ceremony_token.expose_secret()),
            response_json: "{\"id\":1}".to_owned(),
        })
        .await?;
    let enrollment = sdk
        .mfa()
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access(&password_session),
            password: SecretString::new(PASSWORD),
            issuer: "Reauth Breach".to_owned(),
        })
        .await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    clock.advance(Duration::seconds(30))?;
    sdk.mfa()
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access(&password_session),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(&seed, clock.now().timestamp())?),
            trust_current_device: false,
        })
        .await?;
    let LoginOutcome::SecondFactorRequired(challenge) = sdk
        .authentication()
        .login(request(realm, EMAIL, PASSWORD))
        .await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    clock.advance(Duration::seconds(30))?;
    let mfa_session = sdk
        .authentication()
        .complete_login(CompleteLoginRequest {
            realm_id: realm,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::Totp(SecretString::new(test_totp(
                &seed,
                clock.now().timestamp(),
            )?)),
            trust_device: false,
        })
        .await?;
    assert_eq!(
        mfa_session.session.authentication_method,
        AuthenticationMethod::PasswordTotp
    );
    let mfa = AuthenticatorManagementProof::CurrentMfaSession;
    // Unmarked, the session proves.
    sdk.export_account_data(realm, &access(&mfa_session), &mfa)
        .await?;

    let revision = store
        .find_password_user_by_email(realm, EMAIL)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .revision;
    marks
        .inner
        .put(
            BreachMarkKey {
                realm_id: realm,
                user_id: registration.user.id,
                revision,
            },
            BreachMark::Compromised,
            clock.now(),
            Duration::days(COMPROMISED_MARK_DAYS),
        )
        .await?;
    assert_eq!(
        code(
            sdk.export_account_data(realm, &access(&mfa_session), &mfa)
                .await
        ),
        Some(ErrorCode::PasswordChangeRequired)
    );
    assert_eq!(
        code(
            sdk.identity()
                .request_email_change(RequestEmailChangeRequest {
                    realm_id: realm,
                    access_token: access(&mfa_session),
                    new_email: "reauth.new@example.com".to_owned(),
                    proof: AuthenticatorManagementProof::CurrentMfaSession,
                })
                .await
        ),
        Some(ErrorCode::PasswordChangeRequired)
    );

    let login = passkeys
        .begin_login(BeginPasskeyLoginRequest {
            realm_id: realm,
            email: EMAIL.to_owned(),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    let passkey_session = passkeys
        .finish_login(FinishPasskeyLoginRequest {
            realm_id: realm,
            ceremony_token: SecretString::new(login.ceremony_token.expose_secret()),
            response_json: "{\"credential\":1}".to_owned(),
        })
        .await?;
    sdk.export_account_data(
        realm,
        &access(&passkey_session),
        &AuthenticatorManagementProof::CurrentPasskeySession,
    )
    .await?;
    Ok(())
}

/// A fresh MFA session stands in for the password only while its mark can be
/// read: under `require_change`, marks that cannot be read are the retryable
/// outage. Under `flag` such a session reads no mark at all.
#[tokio::test]
async fn a_current_mfa_session_needs_readable_marks_under_require_change_only()
-> Result<(), AuthError> {
    for policy in [
        CompromisedPasswordPolicy::RequireChange,
        CompromisedPasswordPolicy::Flag,
    ] {
        let fixture = Fixture::new(policy)?;
        fixture.sign_up().await?;
        let session = fixture.signed_in().await?;
        let (seed, _) = fixture.enroll(&session).await?;
        let challenge = fixture.challenge().await?;
        let mfa_session = fixture
            .complete(&challenge, SecondFactorProof::Totp(fixture.totp(&seed)?))
            .await?;
        assert_eq!(
            mfa_session.session.authentication_method,
            AuthenticationMethod::PasswordTotp
        );
        fixture.marks.set_broken(true);
        let reads = fixture.marks.reads();

        let outcome = fixture
            .service
            .request_email_change(RequestEmailChangeRequest {
                realm_id: fixture.realm,
                access_token: access(&mfa_session),
                new_email: "reauth.new@example.com".to_owned(),
                proof: AuthenticatorManagementProof::CurrentMfaSession,
            })
            .await;
        if policy == CompromisedPasswordPolicy::RequireChange {
            let error = outcome.err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::DependencyUnavailable)
            );
            assert!(error.is_some_and(|error| error.retryable()));
            assert_eq!(fixture.marks.reads(), reads + 1);
        } else {
            assert!(outcome?.is_some());
            assert_eq!(fixture.marks.reads(), reads);
        }
    }
    Ok(())
}

/// A refused proof changes nothing: the sessions stay, nothing is recorded or
/// published, and the second factor that came with it is not spent: the same
/// code and recovery code work once the mark is gone.
#[tokio::test]
async fn a_refused_proof_revokes_nothing_and_records_nothing() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    let user = fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, recovery) = fixture.enroll(&session).await?;
    let other = fixture.challenge().await?;
    let other = fixture
        .complete(&other, SecondFactorProof::Totp(fixture.totp(&seed)?))
        .await?;
    fixture.mark(BreachMark::Compromised).await?;
    let revoked = fixture.count(AuthEventKind::SessionsRevoked).await?;
    let compromised = fixture.count(AuthEventKind::PasswordCompromised).await?;
    let published = fixture.published().await?;
    let counter = fixture.counter(user.id).await?;
    let totp = fixture.totp(&seed)?;
    let recovery_code =
        || SecondFactorProof::RecoveryCode(SecretString::new(recovery[0].expose_secret()));
    let replacement = |second_factor| BeginTotpReplacementRequest {
        realm_id: fixture.realm,
        access_token: access(&session),
        proof: management(second_factor),
        issuer: "Reauth Breach".to_owned(),
    };

    assert_eq!(
        code(
            fixture
                .service
                .begin_totp_replacement(replacement(SecondFactorProof::Totp(SecretString::new(
                    totp.expose_secret()
                ))))
                .await
        ),
        Some(ErrorCode::PasswordChangeRequired)
    );
    for refused in [
        code(
            fixture
                .service
                .regenerate_recovery_codes(ManageMfaRequest {
                    realm_id: fixture.realm,
                    access_token: access(&session),
                    proof: management(recovery_code()),
                })
                .await,
        ),
        code(
            fixture
                .service
                .disable_mfa(ManageMfaRequest {
                    realm_id: fixture.realm,
                    access_token: access(&session),
                    proof: management(recovery_code()),
                })
                .await,
        ),
        code(
            fixture
                .change(&session, PASSWORD, Some(recovery_code()))
                .await,
        ),
    ] {
        assert_eq!(refused, Some(ErrorCode::PasswordChangeRequired));
    }

    assert!(fixture.alive(&session).await);
    assert!(fixture.alive(&other).await);
    assert_eq!(
        fixture.count(AuthEventKind::SessionsRevoked).await?,
        revoked
    );
    assert_eq!(
        fixture.count(AuthEventKind::PasswordCompromised).await?,
        compromised
    );
    assert_eq!(fixture.published().await?, published);
    assert_eq!(fixture.counter(user.id).await?, counter);

    // Unspent: with the mark gone, the same code and recovery code prove.
    fixture.mark(BreachMark::Clean).await?;
    fixture
        .service
        .begin_totp_replacement(replacement(SecondFactorProof::Totp(totp)))
        .await?;
    fixture
        .service
        .regenerate_recovery_codes(ManageMfaRequest {
            realm_id: fixture.realm,
            access_token: access(&session),
            proof: management(recovery_code()),
        })
        .await?;
    Ok(())
}

/// Under `flag` the mark only informs: the password still proves, and the
/// change it allows leaves a new revision with no mark.
#[tokio::test]
async fn under_flag_a_compromised_password_still_proves_and_can_be_changed() -> Result<(), AuthError>
{
    let fixture = Fixture::new(CompromisedPasswordPolicy::Flag)?;
    let user = fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    fixture.mark(BreachMark::Compromised).await?;
    let old = fixture.key().await?;
    assert!(
        fixture
            .service
            .password_change_required(fixture.realm, &user)
            .await
    );

    fixture.change(&session, PASSWORD, None).await?;
    let new = fixture.key().await?;
    assert_ne!(new.revision, old.revision);
    assert_eq!(fixture.marks.peek(new, fixture.clock.now()).await?, None);
    assert!(
        !fixture
            .service
            .password_change_required(fixture.realm, &user)
            .await
    );
    Ok(())
}

/// Marks that cannot be read refuse the proof under `require_change`, with
/// the retryable `DEPENDENCY_UNAVAILABLE`: a mark may be there. Under `flag`
/// the proof goes on.
#[tokio::test]
async fn unreadable_marks_refuse_reauth_under_require_change_only() -> Result<(), AuthError> {
    for (policy, refused) in [
        (CompromisedPasswordPolicy::RequireChange, true),
        (CompromisedPasswordPolicy::Flag, false),
    ] {
        let fixture = Fixture::new(policy)?;
        fixture.sign_up().await?;
        let session = fixture.signed_in().await?;
        let before = fixture.stored().await?;
        fixture.marks.set_broken(true);

        let outcome = fixture.change(&session, PASSWORD, None).await;
        if refused {
            let error = outcome.err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::DependencyUnavailable)
            );
            assert!(error.is_some_and(|error| error.retryable()));
            assert_eq!(fixture.stored().await?.revision, before.revision);
        } else {
            outcome?;
            assert_ne!(fixture.stored().await?.revision, before.revision);
        }
    }
    Ok(())
}

/// A proof with a password that has no mark queues its lookup, as a sign-in
/// does. A finding then ends every session, the current one too.
#[tokio::test]
async fn a_reauth_with_an_unmarked_password_queues_its_lookup() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let worker = fixture.worker()?;
    // The sign-in's lookup goes unanswered: no mark, nothing left queued.
    fixture.source.down.store(true, Ordering::SeqCst);
    assert_eq!(worker.run_queued().await, 1);
    assert_eq!(worker.run_queued().await, 0);
    fixture.source.down.store(false, Ordering::SeqCst);
    fixture.source.list(PASSWORD);

    fixture.begin_enrollment(&session, PASSWORD).await?;
    assert_eq!(worker.run_queued().await, 1);
    assert_eq!(
        fixture
            .marks
            .peek(fixture.key().await?, fixture.clock.now())
            .await?,
        Some(BreachMark::Compromised)
    );
    assert!(!fixture.alive(&session).await);
    assert_eq!(fixture.count(AuthEventKind::SessionsRevoked).await?, 1);
    Ok(())
}

/// The proof's lookup goes through the sign-in's queue: one lookup per
/// password, and the same cap, counted in `dropped`.
#[tokio::test]
async fn a_reauth_lookup_shares_the_login_queue_limits() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    fixture.begin_enrollment(&session, PASSWORD).await?;
    assert_eq!(fixture.worker()?.run_queued().await, 1);

    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    for index in 0..LOGIN_BREACH_QUEUE {
        let email = format!("queue.filler.{index}@example.com");
        fixture.sign_up_as(&email).await?;
        let outcome = fixture
            .service
            .login(request(fixture.realm, &email, PASSWORD))
            .await?;
        assert!(matches!(outcome, LoginOutcome::Authenticated(_)));
    }
    // The queue is full: the sign-in's lookup is dropped, then the proof's.
    let session = fixture.signed_in().await?;
    let dropped = |fixture: &Fixture| {
        fixture
            .service
            .breach_metrics()
            .map(|metrics| metrics.dropped)
    };
    assert_eq!(dropped(&fixture), Some(1));
    fixture.begin_enrollment(&session, PASSWORD).await?;
    assert_eq!(dropped(&fixture), Some(2));
    Ok(())
}

/// The reset link is the way out: it replaces a marked password, and the new
/// one proves again.
#[tokio::test]
async fn the_reset_link_still_replaces_a_marked_password() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    fixture.signed_in().await?;
    fixture.mark(BreachMark::Compromised).await?;
    assert_eq!(
        code(fixture.login(PASSWORD).await),
        Some(ErrorCode::PasswordChangeRequired)
    );

    fixture.reset().await?;
    let session = fixture.signed_in_with(REPLACEMENT).await?;
    fixture.begin_enrollment(&session, REPLACEMENT).await?;
    Ok(())
}

/// A password found breached between the sign-in and its second factor
/// opens no session. Nothing is spent (the TOTP step, the recovery code, the
/// challenge): once the mark is gone the same challenge completes with the
/// same proof.
#[tokio::test]
async fn a_second_factor_completed_after_the_finding_opens_no_session() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    let user = fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, recovery) = fixture.enroll(&session).await?;

    let challenge = fixture.challenge().await?;
    fixture.mark(BreachMark::Compromised).await?;
    let counter = fixture.counter(user.id).await?;
    let totp = fixture.totp(&seed)?;
    let proof = || SecondFactorProof::Totp(SecretString::new(totp.expose_secret()));
    let logins = fixture.count(AuthEventKind::LoginSucceeded).await?;
    assert_eq!(
        code(fixture.complete(&challenge, proof()).await),
        Some(ErrorCode::PasswordChangeRequired)
    );
    assert_eq!(fixture.counter(user.id).await?, counter);
    assert_eq!(fixture.count(AuthEventKind::LoginSucceeded).await?, logins);
    fixture.mark(BreachMark::Clean).await?;
    let completed = fixture.complete(&challenge, proof()).await?;
    assert_eq!(
        completed.session.authentication_method,
        AuthenticationMethod::PasswordTotp
    );

    let challenge = fixture.challenge().await?;
    fixture.mark(BreachMark::Compromised).await?;
    let recovery_code =
        || SecondFactorProof::RecoveryCode(SecretString::new(recovery[0].expose_secret()));
    assert_eq!(
        code(fixture.complete(&challenge, recovery_code()).await),
        Some(ErrorCode::PasswordChangeRequired)
    );
    fixture.mark(BreachMark::Clean).await?;
    let completed = fixture.complete(&challenge, recovery_code()).await?;
    assert_eq!(
        completed.session.authentication_method,
        AuthenticationMethod::PasswordRecoveryCode
    );
    Ok(())
}

/// Bound to a Flow, the refusal leaves the Flow where it was, at the same
/// revision, and keeps no completion receipt for a replay.
#[tokio::test]
async fn a_flow_bound_second_factor_is_refused_the_same_way() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, _) = fixture.enroll(&session).await?;
    let now = fixture.clock.now();
    let flow = AuthFlow::new(
        fixture.realm,
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::Totp],
            },
        ],
        now,
        now + Duration::minutes(5),
    )?;
    fixture.store.create_auth_flow(flow.clone()).await?;
    let LoginOutcome::SecondFactorRequired(challenge) = fixture
        .service
        .login_in_flow(request(fixture.realm, EMAIL, PASSWORD), flow.id(), 0)
        .await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    fixture.mark(BreachMark::Compromised).await?;
    let totp = fixture.totp(&seed)?;
    let completion = || CompleteLoginRequest {
        realm_id: fixture.realm,
        challenge_token: SecretString::new(challenge.token.expose_secret()),
        proof: SecondFactorProof::Totp(SecretString::new(totp.expose_secret())),
        trust_device: false,
    };

    assert_eq!(
        code(
            fixture
                .service
                .complete_login_in_flow(completion(), flow.id(), 1)
                .await
        ),
        Some(ErrorCode::PasswordChangeRequired)
    );
    let kept = fixture
        .store
        .find_auth_flow(fixture.realm, flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(
        (kept.status(), kept.revision()),
        (AuthFlowStatus::Pending, 1)
    );
    assert!(
        fixture
            .store
            .find_flow_receipt(
                fixture.realm,
                flow.id(),
                FlowReceiptOperation::MfaCompletion
            )
            .await?
            .is_none()
    );

    fixture.mark(BreachMark::Clean).await?;
    fixture
        .service
        .complete_login_in_flow(completion(), flow.id(), 1)
        .await?;
    Ok(())
}

/// Marks that cannot be read make the second factor a retryable `503`; once
/// they answer, the same challenge completes.
#[tokio::test]
async fn the_second_factor_with_unreadable_marks_is_retryable() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, _) = fixture.enroll(&session).await?;
    let challenge = fixture.challenge().await?;
    let totp = fixture.totp(&seed)?;
    let proof = || SecondFactorProof::Totp(SecretString::new(totp.expose_secret()));

    fixture.marks.set_broken(true);
    let error = fixture.complete(&challenge, proof()).await.err();
    assert_eq!(
        error.as_ref().map(AuthError::code),
        Some(ErrorCode::DependencyUnavailable)
    );
    assert_eq!(ErrorCode::DependencyUnavailable.http_status(), 503);
    assert!(error.is_some_and(|error| error.retryable()));

    fixture.marks.set_broken(false);
    fixture.complete(&challenge, proof()).await?;
    Ok(())
}

/// Under `flag` the second factor reads no mark and completes; the session
/// then reports that the password must change.
#[tokio::test]
async fn under_flag_the_second_factor_completes_and_the_session_says_so() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::Flag)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, _) = fixture.enroll(&session).await?;
    let challenge = fixture.challenge().await?;
    fixture.mark(BreachMark::Compromised).await?;
    let totp = fixture.totp(&seed)?;

    let reads = fixture.marks.reads();
    let completed = fixture
        .complete(&challenge, SecondFactorProof::Totp(totp))
        .await?;
    assert_eq!(fixture.marks.reads(), reads);
    assert!(
        fixture
            .service
            .password_change_required(fixture.realm, &completed.user)
            .await
    );
    Ok(())
}

/// A reset between the password and its second factor consumes the
/// challenge: the old password's mark does not turn that into a `403`.
#[tokio::test]
async fn a_reset_between_the_password_and_the_second_factor_voids_the_challenge()
-> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, _) = fixture.enroll(&session).await?;
    let challenge = fixture.challenge().await?;
    fixture.mark(BreachMark::Compromised).await?;

    fixture.reset().await?;
    let outcome = code(
        fixture
            .complete(&challenge, SecondFactorProof::Totp(fixture.totp(&seed)?))
            .await,
    );
    assert!(
        matches!(
            outcome,
            Some(ErrorCode::SecondFactorInvalid | ErrorCode::TokenReused)
        ),
        "{outcome:?}"
    );
    Ok(())
}

/// The reset for a challenge is issued only for a second factor refused by
/// its mark: an active challenge whose password is marked compromised under
/// `require_change`.
/// It is throttled like any reset, and leaves the challenge as it was.
#[tokio::test]
async fn a_reset_for_a_challenge_needs_a_compromised_mark() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, _) = fixture.enroll(&session).await?;
    let challenge = fixture.challenge().await?;
    let token = challenge.token.expose_secret();

    // No mark, a clean mark, a challenge that is not one, none at all.
    assert!(fixture.reset_for(token).await?.is_none());
    fixture.mark(BreachMark::Clean).await?;
    assert!(fixture.reset_for(token).await?.is_none());
    fixture.mark(BreachMark::Compromised).await?;
    for other in ["a-challenge-never-issued", ""] {
        assert!(fixture.reset_for(other).await?.is_none());
    }

    let dispatch = fixture
        .reset_for(token)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(dispatch.recipient_email, EMAIL);
    // The reset path's budget, which the anonymous reset shares.
    let mut throttled = false;
    for _ in 0..AuthConfig::default().delivery_attempts.max_failures {
        if code(fixture.reset_for(token).await) == Some(ErrorCode::RateLimited) {
            throttled = true;
            break;
        }
    }
    assert!(throttled);
    assert_eq!(
        code(
            fixture
                .service
                .request_password_reset(fixture.realm, EMAIL.to_owned())
                .await
        ),
        Some(ErrorCode::RateLimited)
    );

    // The challenge is still there.
    fixture.mark(BreachMark::Clean).await?;
    fixture
        .complete(&challenge, SecondFactorProof::Totp(fixture.totp(&seed)?))
        .await?;

    // Under `flag` a compromised mark issues nothing.
    let fixture = Fixture::new(CompromisedPasswordPolicy::Flag)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    fixture.enroll(&session).await?;
    let challenge = fixture.challenge().await?;
    fixture.mark(BreachMark::Compromised).await?;
    assert!(
        fixture
            .reset_for(challenge.token.expose_secret())
            .await?
            .is_none()
    );
    Ok(())
}

/// Marks that cannot be read issue no link for a challenge: the retryable
/// outage, never a dispatch. The challenge stays for the same prompt.
#[tokio::test]
async fn a_reset_for_a_challenge_with_unreadable_marks_is_an_error() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, _) = fixture.enroll(&session).await?;
    let challenge = fixture.challenge().await?;
    fixture.mark(BreachMark::Compromised).await?;
    fixture.marks.set_broken(true);

    let error = fixture
        .reset_for(challenge.token.expose_secret())
        .await
        .err();
    assert_eq!(
        error.as_ref().map(AuthError::code),
        Some(ErrorCode::DependencyUnavailable)
    );
    assert!(error.is_some_and(|error| error.retryable()));

    fixture.marks.set_broken(false);
    fixture.mark(BreachMark::Clean).await?;
    fixture
        .complete(&challenge, SecondFactorProof::Totp(fixture.totp(&seed)?))
        .await?;
    Ok(())
}

/// The finding consumes the second-factor challenges still pending, with the
/// sessions, in one step: the challenge is spent before the mark is read, and
/// stays spent once the mark is gone.
#[tokio::test]
async fn the_finding_voids_pending_second_factor_challenges() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, _) = fixture.enroll(&session).await?;
    let challenge = fixture.challenge().await?;
    fixture.source.list(PASSWORD);

    assert_eq!(fixture.worker()?.run_queued().await, 1);
    assert!(!fixture.alive(&session).await);
    let logins = fixture.count(AuthEventKind::LoginSucceeded).await?;
    for mark in [BreachMark::Compromised, BreachMark::Clean] {
        fixture.mark(mark).await?;
        assert_eq!(
            code(
                fixture
                    .complete(&challenge, SecondFactorProof::Totp(fixture.totp(&seed)?))
                    .await
            ),
            Some(ErrorCode::SecondFactorInvalid),
            "{mark:?}"
        );
    }
    assert_eq!(fixture.count(AuthEventKind::LoginSucceeded).await?, logins);
    Ok(())
}

/// A finding about a password replaced since revokes nothing: the new
/// password's sessions and challenges stay.
#[tokio::test]
async fn a_stale_revision_revokes_nothing() -> Result<(), AuthError> {
    let fixture = Fixture::new(CompromisedPasswordPolicy::RequireChange)?;
    fixture.sign_up().await?;
    let session = fixture.signed_in().await?;
    let (seed, _) = fixture.enroll(&session).await?;
    fixture.source.list(PASSWORD);

    // Queued for the old password; then the password is replaced, and the
    // new one opens a session and a challenge, all before the lookup runs.
    fixture.reset().await?;
    let LoginOutcome::SecondFactorRequired(first) = fixture.login(REPLACEMENT).await? else {
        return Err(AuthError::storage_unavailable());
    };
    let current = fixture
        .complete(&first, SecondFactorProof::Totp(fixture.totp(&seed)?))
        .await?;
    let LoginOutcome::SecondFactorRequired(pending) = fixture.login(REPLACEMENT).await? else {
        return Err(AuthError::storage_unavailable());
    };
    let revoked = fixture.count(AuthEventKind::SessionsRevoked).await?;

    assert_eq!(fixture.worker()?.run_queued().await, 2);
    assert_eq!(fixture.count(AuthEventKind::PasswordCompromised).await?, 1);
    assert_eq!(
        fixture.count(AuthEventKind::SessionsRevoked).await?,
        revoked
    );
    assert!(fixture.alive(&current).await);
    fixture
        .complete(&pending, SecondFactorProof::Totp(fixture.totp(&seed)?))
        .await?;
    Ok(())
}
