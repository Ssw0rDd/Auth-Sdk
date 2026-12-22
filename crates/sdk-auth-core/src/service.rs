//! Authentication and MFA use-case orchestration.

use std::{collections::BTreeSet, sync::Arc, time::Instant};

use chrono::{DateTime, Duration, Utc};
use sdk_auth_crypto::{
    DeviceTokenKey, EmailOtpCodeEngine, KeyedFingerprint, OpenedPassword, PasswordEngine,
    PasswordSealer, SecretVault, TokenDigest, TokenGenerator, digest_token, digest_token_text,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_mfa::{
    generate_recovery_codes, generate_totp_enrollment, matching_totp_counter,
    normalize_recovery_code,
};
use sdk_auth_types::{
    AuditRecord, AuthEvent, AuthEventKind, AuthFlowId, AuthenticationMethod, DeviceContext,
    EmailAddress, EventId, MfaEnrollmentId, MfaFactorId, OpaqueToken, RealmId, SecretString,
    Session, SessionId, TokenFamilyId, TokenPair, TrustedDevice, TrustedDeviceId, User, UserId,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::breach::{
    BreachGuard, BreachMetrics, LoginBreachCheck, LoginBreachWorker, LoginStage, ProofStage,
};
use crate::failure_floor::FailureFloor;
use crate::flow::{FlowOperation, warn_if_clock_behind};
use crate::signals::{
    LoginFailureMethod, LoginFailureReason, NoSecuritySignals, RateLimitScope, SecondFactorKind,
    SecuritySignal, SecuritySignals, raise,
};
use crate::{
    AccessTokenRecord, AccessValidation, AuthConfig, Authentication, BeginTotpEnrollmentRequest,
    BeginTotpReplacementRequest, BlockingExecutor, ChallengeDispatch, ChallengeKind,
    CompleteEmailOtpRequest, CompleteLoginRequest, ConfirmTotpEnrollmentRequest,
    EmailEvidenceGrade, EmailOtpDelivery, EmailOtpMode, IdentityFacts, IdentityPolicy,
    IdentityResolution, IdentityResolver, ImportLegacyUserRequest, LegacyUserImportOutcome,
    LoginAttemptPolicy, LoginOutcome, LoginRequest, ManageMfaRequest, MfaLoginChallenge,
    MfaManagementProof, RefreshRequest, RegisterRequest, Registration, RequestEmailOtpOutcome,
    RequestEmailOtpRequest, ResealedPasswords, ResetPasswordRequest, RevokeTrustedDeviceRequest,
    SecondFactorMethod, SecondFactorProof, TotpActivation, TotpEnrollment, TrustedDeviceGrant,
    ports::{
        AccountStatus, ActivateTotp, AttemptDecision, AttemptKey, AuthFlowMutation, AuthStore,
        BreachCheckCounts, BreachCheckMode, BreachMarkKey, Clock, CompleteEmailChange,
        CompleteEmailOtp, CompleteMfaLogin, CreateSession, CreateTrustedDevice, CreateUser,
        DeleteAccount, DisableAccount, EmailChangeChallenge, EmailChangeKind, EmailChangeOutcome,
        EmailOtpCompletionOutcome, EmailOtpLookup, EmailOtpStore, EnableAccount,
        FlowBoundMfaCompletion, FlowBoundPasswordChallenge, FlowBoundPasswordLogin,
        FlowReceiptGrant, FlowReceiptOperation, MfaChallengeLookup, MfaCompletionOutcome,
        MfaEnrollmentOutcome, MfaFlowBinding, MutateAuthFlow, OneTimeChallenge, OneTimeOutcome,
        PasswordBreachChecker, PasswordLoginCommit, PasswordLoginGrant, PasswordLoginGuard,
        PendingTotpEnrollment, PurgeExpired, PurgeReport, RateLimitStore, RefreshRotation,
        RotateRefresh, RotateTrustedLogin, SessionCheck, SetInitialPassword,
        StoredEmailOtpChallenge, StoredFlowReceipt, StoredMfaLoginChallenge, StoredTotpFactor,
        SystemClock, TrustedLoginOutcome, VerifiedManagementProof, VerifiedMfaProof,
        validate_device,
    },
};

struct PendingFlowReceipt {
    key_digest: TokenDigest,
    request_fingerprint: KeyedFingerprint,
}

#[derive(Serialize)]
struct SealedAuthentication<'a> {
    user: &'a User,
    session: &'a Session,
    access_token: &'a str,
    refresh_token: &'a str,
    access_expires_at: DateTime<Utc>,
    session_expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct OpenedAuthentication {
    user: User,
    session: Session,
    access_token: String,
    refresh_token: String,
    access_expires_at: DateTime<Utc>,
    session_expires_at: DateTime<Utc>,
}

/// Authentication application service.
///
/// The core makes no network call of its own. A breach source for new
/// passwords is injected with
/// [`AuthServiceBuilder::password_breach_checker`]; without one, no password
/// is looked up. The same source screens passwords after a correct sign-in
/// when [`AuthServiceBuilder::login_breach_check`] is set, from a queue the
/// host drains with [`LoginBreachWorker`]. The `sdk-auth` crate's
/// `AuthKitBuilder` injects HIBP Pwned Passwords and both stages by default
/// when its feature `breach-check` is on.
pub struct AuthService {
    store: Arc<dyn AuthStore>,
    rate_limit_store: Option<Arc<dyn RateLimitStore>>,
    password_engine: Arc<dyn PasswordEngine>,
    blocking: Option<Arc<dyn BlockingExecutor>>,
    token_generator: Arc<dyn TokenGenerator>,
    email_otp_engine: Option<Arc<dyn EmailOtpCodeEngine>>,
    email_otp_store: Option<Arc<dyn EmailOtpStore>>,
    secret_vault: Arc<dyn SecretVault>,
    device_tokens: Option<Arc<DeviceTokenKey>>,
    password_sealer: Option<Arc<PasswordSealer>>,
    clock: Arc<dyn Clock>,
    config: AuthConfig,
    failure_floor: FailureFloor,
    breach: Option<Arc<BreachGuard>>,
    login_breach: Option<Arc<LoginStage>>,
    signals: Arc<dyn SecuritySignals>,
}

impl AuthService {
    /// Counts and logs one attack signal; see [`SecuritySignals`].
    pub(crate) fn raise(&self, signal: SecuritySignal) {
        raise(&self.signals, signal);
    }

    /// Raises the signal a refused attempt stands for, and hands the result
    /// back unchanged. `second_factor` is the scope of a rate limit.
    pub(crate) fn note_refusal<T>(
        &self,
        result: Result<T, AuthError>,
        method: Option<LoginFailureMethod>,
        second_factor: bool,
    ) -> Result<T, AuthError> {
        if let Err(error) = &result {
            let signal = match (error.code(), method) {
                (ErrorCode::RateLimited | ErrorCode::PasswordResetRequired, _) => {
                    Some(SecuritySignal::RateLimited {
                        scope: if second_factor {
                            RateLimitScope::SecondFactor
                        } else {
                            RateLimitScope::Account
                        },
                    })
                }
                (ErrorCode::InvalidCredentials, Some(method)) => {
                    Some(SecuritySignal::LoginFailure {
                        method,
                        reason: LoginFailureReason::InvalidCredentials,
                    })
                }
                (ErrorCode::AccountUnverified, Some(method)) => {
                    Some(SecuritySignal::LoginFailure {
                        method,
                        reason: LoginFailureReason::Unverified,
                    })
                }
                (ErrorCode::AccountDisabled, Some(method)) => Some(SecuritySignal::LoginFailure {
                    method,
                    reason: LoginFailureReason::Disabled,
                }),
                _ => None,
            };
            if let Some(signal) = signal {
                self.raise(signal);
            }
        }
        result
    }

    /// Starts a builder that requires every security-sensitive dependency.
    #[must_use]
    pub fn builder() -> AuthServiceBuilder {
        AuthServiceBuilder::default()
    }

    async fn hash_password(&self, password: &SecretString) -> Result<String, AuthError> {
        let engine = Arc::clone(&self.password_engine);
        let password = SecretString::new(password.expose_secret());
        crate::blocking::run(self.blocking.as_ref(), move || engine.hash(&password)).await
    }

    /// The value to store for a new hash of the account's password.
    fn seal_password(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        phc: String,
    ) -> Result<String, AuthError> {
        match &self.password_sealer {
            Some(sealer) => sealer.seal(realm_id, user_id, phc),
            None => Ok(phc),
        }
    }

    /// The hash behind a stored value. `None`, counted as an integrity
    /// failure, when it is not one this service would write for the account.
    fn open_password(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        stored: &str,
    ) -> Option<OpenedPassword> {
        let opened = match &self.password_sealer {
            Some(sealer) => sealer.open(realm_id, user_id, stored),
            None => (!PasswordSealer::is_sealed(stored)).then(|| OpenedPassword {
                phc: SecretString::new(stored),
                outdated: false,
            }),
        };
        if opened.is_none() {
            self.raise(SecuritySignal::PasswordHashRejected);
        }
        opened
    }

    async fn verify_password(
        &self,
        password: &SecretString,
        encoded: &str,
    ) -> Result<bool, AuthError> {
        let engine = Arc::clone(&self.password_engine);
        let password = SecretString::new(password.expose_secret());
        let encoded = encoded.to_owned();
        crate::blocking::run(self.blocking.as_ref(), move || {
            engine.verify(&password, &encoded)
        })
        .await
    }

    async fn fake_verify_password(&self, password: &SecretString) -> Result<(), AuthError> {
        let engine = Arc::clone(&self.password_engine);
        let password = SecretString::new(password.expose_secret());
        crate::blocking::run(self.blocking.as_ref(), move || {
            engine.fake_verify(&password)
        })
        .await
    }

    /// Applies the password policy to a new password, with the account's
    /// email when there is one. A refusal is
    /// [`AuthError::password_rejected`] with the first reason in precedence;
    /// the issues themselves stay here.
    fn check_new_password(
        &self,
        email: Option<&str>,
        password: &SecretString,
    ) -> Result<(), AuthError> {
        self.config
            .password_policy
            .validate_with_context("password", password.expose_secret(), email)
            .map_err(|errors| {
                errors
                    .password_rejected_reason()
                    .map_or_else(AuthError::invalid_input, AuthError::password_rejected)
            })
    }

    /// Checks a new password against the policy without side effects: no
    /// store read, no attempt counted, no hash.
    ///
    /// Hosts call it before a breach lookup, so no hash prefix leaves for a
    /// password the policy refuses. `email` is the request's address at
    /// sign-up and the account's when setting or changing a password. A
    /// reset passes `None`: the account is only known from the token, and
    /// [`Self::reset_password`] checks its email after the token. The
    /// mutations apply the whole policy again; this never replaces them.
    /// Every realm shares the configured policy today; the realm is taken so
    /// a per-realm policy does not change the signature.
    ///
    /// # Errors
    ///
    /// [`AuthError::password_rejected`] with one reason.
    pub fn check_password(
        &self,
        _realm_id: RealmId,
        email: Option<&str>,
        password: &SecretString,
    ) -> Result<(), AuthError> {
        self.check_new_password(email.map(str::trim), password)
    }

    /// Looks a new password up in the breach source, when there is one. Runs
    /// after every local rule and before the hashing queue, so a breached
    /// password never takes a hashing slot. `holder` is the network
    /// (`net:{fingerprint}`) or the account (`user:{id}`) asking; see
    /// [`BREACH_LOOKUPS_PER_HOLDER`](crate::BREACH_LOOKUPS_PER_HOLDER).
    async fn check_breach(
        &self,
        password: &SecretString,
        holder: Option<&str>,
    ) -> Result<(), AuthError> {
        match &self.breach {
            Some(guard) => guard.check(password, holder).await,
            None => Ok(()),
        }
    }

    /// Breach lookups since the service was built, by outcome, or `None`
    /// when no breach source is configured.
    #[must_use]
    pub fn breach_check_counts(&self) -> Option<BreachCheckCounts> {
        self.breach.as_deref().map(BreachGuard::counts)
    }

    /// Both stages' breach counters, or `None` when no breach source is
    /// configured.
    #[must_use]
    pub fn breach_metrics(&self) -> Option<BreachMetrics> {
        self.breach.as_deref().map(BreachGuard::metrics)
    }

    /// A handle that drains the login stage's queue, or `None` when the
    /// login stage is off. See [`LoginBreachWorker`].
    #[must_use]
    pub fn login_breach_worker(&self) -> Option<LoginBreachWorker> {
        self.login_breach
            .as_ref()
            .map(|stage| LoginBreachWorker::new(Arc::clone(stage), Arc::clone(&self.clock)))
    }

    /// What a correct sign-in with a password marked breached does: `Off`
    /// when the login stage is off.
    #[must_use]
    pub fn compromised_password(&self) -> crate::CompromisedPasswordPolicy {
        self.login_breach
            .as_ref()
            .map_or(crate::CompromisedPasswordPolicy::Off, |stage| stage.policy)
    }

    /// Whether `user`'s current password is marked compromised by the login
    /// stage, for a session to show. False when the stage is off, the
    /// account has no password, or the marks cannot be read.
    pub async fn password_change_required(&self, realm_id: RealmId, user: &User) -> bool {
        let Some(stage) = &self.login_breach else {
            return false;
        };
        let Ok(Some(stored)) = self
            .store
            .find_password_user_by_email(realm_id, user.email.normalized())
            .await
        else {
            return false;
        };
        if stored.stored.user.id != user.id || stored.stored.password_hash.is_none() {
            return false;
        }
        let key = BreachMarkKey {
            realm_id,
            user_id: user.id,
            revision: stored.revision,
        };
        stage.is_compromised(key, self.clock.now()).await
    }

    /// Registers a unique email and returns a verification secret to the trusted host.
    #[tracing::instrument(name = "sdk_auth.register", skip_all)]
    pub async fn register(&self, request: RegisterRequest) -> Result<Registration, AuthError> {
        let email = EmailAddress::parse(request.email)?;
        // The request's address, before any account lookup: the answer is
        // the same whether the account exists or not.
        self.check_new_password(Some(email.as_str()), &request.password)?;
        let device = self.validate_external_device(request.device)?;
        // Sign-up mails a verification link, so it spends the same per-address
        // budget as a resend, and it creates an account, so it spends the
        // network's sign-up budget. Both before Argon2 and any account lookup.
        let delivery = format!("send:verify:{}", email.normalized());
        let network = device
            .network_hash
            .as_deref()
            .map(|network| format!("signup:net:{network}"));
        let mut keys = vec![AttemptKey {
            subject: &delivery,
            policy: self.config.delivery_attempts,
        }];
        if let Some(network) = &network {
            keys.push(AttemptKey {
                subject: network,
                policy: self.config.signup_network_attempts,
            });
        }
        let now = self.clock.now();
        let decision = self.record_keys(request.realm_id, &keys, now).await?;
        if matches!(decision, AttemptDecision::BlockedUntil(_)) {
            return Err(rate_limited());
        }
        // Still before any account lookup: a breached password gets the same
        // answer whether the address is taken or not. A source that could not
        // answer, or a lookup refused as busy, checked nothing, so the attempt
        // is released, as for a busy hash. A network past its own lookups is
        // rate limited and keeps the attempt.
        let holder = device
            .network_hash
            .as_deref()
            .map(|network| format!("net:{network}"));
        let breach = self
            .check_breach(&request.password, holder.as_deref())
            .await;
        if let Err(error) = &breach
            && (error.is_breach_check_unavailable() || error.code() == ErrorCode::PoolExhausted)
            && let Err(release) = self.release_keys(request.realm_id, &keys, now).await
        {
            tracing::warn!(code = ?release.code(), "attempt release failed after a breach outage");
        }
        breach?;
        let hashed = self.hash_password(&request.password).await;
        let password_hash = self
            .unless_hashing_busy(request.realm_id, &keys, now, hashed)
            .await?;
        let token = self.token_generator.generate()?;
        let challenge = OneTimeChallenge {
            digest: digest_token(&token),
            kind: ChallengeKind::EmailVerification,
            user_id: UserId::new(),
            expires_at: now + self.config.email_verification_ttl,
        };
        let password_hash =
            self.seal_password(request.realm_id, challenge.user_id, password_hash)?;
        let user = User {
            realm_id: request.realm_id,
            id: challenge.user_id,
            email,
            email_verified: false,
            created_at: now,
            updated_at: now,
        };
        self.store
            .create_user(CreateUser {
                user: user.clone(),
                password_hash,
                challenge,
                event: event(
                    request.realm_id,
                    user.id,
                    AuthEventKind::EmailVerificationRequested,
                    now,
                ),
            })
            .await?;
        // Clearing the count tells that the address was free. Where the link
        // must be opened first, `verify_email` does it, for its owner only.
        if !self.config.require_verified_email {
            self.end_password_streak(request.realm_id, &user.email)
                .await;
        }
        let recipient_email = user.email.as_str().to_owned();
        Ok(Registration {
            user,
            verification: ChallengeDispatch {
                recipient_email,
                token,
                expires_at: now + self.config.email_verification_ttl,
            },
        })
    }

    /// Stages one UUID-preserving legacy account without accepting its password hash.
    ///
    /// This capability is intentionally absent from browser/BFF routes. It is
    /// for a drained, trusted migration process and is idempotent only when both
    /// the UUID and normalized email match the already staged record.
    #[tracing::instrument(name = "sdk_auth.import_legacy_user", skip_all)]
    pub async fn import_legacy_user(
        &self,
        request: ImportLegacyUserRequest,
    ) -> Result<LegacyUserImportOutcome, AuthError> {
        let email = EmailAddress::parse(request.email)?;
        let now = self.clock.now();
        if request.created_at > now {
            return Err(AuthError::invalid_input());
        }
        if let Some(existing) = self
            .resolve_existing_legacy_import(request.realm_id, request.user_id, &email)
            .await?
        {
            return Ok(LegacyUserImportOutcome::AlreadyPresent(existing));
        }

        // Hash an unrecoverable SDK-generated secret. A bcrypt/legacy PHC is
        // never parsed, copied, or accepted by this migration boundary.
        let unknown_password = self.token_generator.generate()?;
        let password_hash = self
            .hash_password(&SecretString::new(unknown_password.expose_secret()))
            .await?;
        let password_hash = self.seal_password(request.realm_id, request.user_id, password_hash)?;
        let verification_token = self.token_generator.generate()?;
        let challenge = OneTimeChallenge {
            digest: digest_token(&verification_token),
            kind: ChallengeKind::EmailVerification,
            user_id: request.user_id,
            expires_at: now + self.config.email_verification_ttl,
        };
        let user = User {
            realm_id: request.realm_id,
            id: request.user_id,
            email,
            email_verified: false,
            created_at: request.created_at,
            updated_at: now,
        };
        let created = self
            .store
            .create_user(CreateUser {
                user: user.clone(),
                password_hash,
                challenge,
                event: event(
                    request.realm_id,
                    user.id,
                    AuthEventKind::EmailVerificationRequested,
                    now,
                ),
            })
            .await;
        if let Err(error) = created {
            if error.code() == ErrorCode::Conflict
                && let Some(existing) = self
                    .resolve_existing_legacy_import(request.realm_id, request.user_id, &user.email)
                    .await?
            {
                return Ok(LegacyUserImportOutcome::AlreadyPresent(existing));
            }
            return Err(error);
        }
        let recipient_email = user.email.as_str().to_owned();
        Ok(LegacyUserImportOutcome::Imported(Registration {
            user,
            verification: ChallengeDispatch {
                recipient_email,
                token: verification_token,
                expires_at: now + self.config.email_verification_ttl,
            },
        }))
    }

    async fn resolve_existing_legacy_import(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        email: &EmailAddress,
    ) -> Result<Option<User>, AuthError> {
        let by_id = self.store.find_user_by_id(realm_id, user_id).await?;
        let by_email = self
            .store
            .find_user_by_email(realm_id, email.normalized())
            .await?;
        match (by_id, by_email) {
            (None, None) => Ok(None),
            (Some(id_match), Some(email_match))
                if id_match.user.id == user_id
                    && email_match.user.id == user_id
                    && id_match.user.email.normalized() == email.normalized() =>
            {
                Ok(Some(id_match.user))
            }
            _ => Err(AuthError::new(
                ErrorCode::Conflict,
                "legacy identity mapping conflicts with existing state",
                false,
            )),
        }
    }

    /// Requests an eight-digit email code without exposing account existence.
    #[tracing::instrument(name = "sdk_auth.request_email_otp", skip_all)]
    pub async fn request_email_otp(
        &self,
        request: RequestEmailOtpRequest,
    ) -> Result<RequestEmailOtpOutcome, AuthError> {
        self.require_email_otp()?;
        let email = EmailAddress::parse(request.email)?;
        validate_optional_fingerprint(
            request.network_hash.as_deref(),
            self.config.max_device_metadata_bytes,
        )?;
        validate_optional_fingerprint(
            request.device_hash.as_deref(),
            self.config.max_device_metadata_bytes,
        )?;
        let now = self.clock.now();
        let subject = email_otp_subject("request", email.normalized());
        if matches!(
            self.record_attempt(
                request.realm_id,
                &subject,
                request.network_hash.as_deref(),
                now,
                self.config.login_attempts,
            )
            .await?,
            AttemptDecision::BlockedUntil(_)
        ) {
            return Err(rate_limited());
        }
        if let Some(device_hash) = request.device_hash.as_deref() {
            let device_subject = email_otp_subject("device", device_hash);
            if matches!(
                self.record_attempt(
                    request.realm_id,
                    &device_subject,
                    None,
                    now,
                    self.config.login_attempts,
                )
                .await?,
                AttemptDecision::BlockedUntil(_)
            ) {
                return Err(rate_limited());
            }
        }

        let existing = self
            .store
            .find_user_by_email(request.realm_id, email.normalized())
            .await?;
        let engine = self.email_otp_engine.as_ref().ok_or_else(misconfigured)?;
        let code = engine.generate()?;
        let digest = engine.digest(request.realm_id, email.normalized(), &code);

        // The delivered code is the local proof that makes this address authoritative
        // at completion, so the shared resolver decides whether the account may be
        // created, must be proven, or must stay silent.
        let resolution = IdentityResolver::new(IdentityPolicy {
            allow_registration: self.config.email_otp_mode == EmailOtpMode::SignInOrSignUp,
        })
        .resolve(IdentityFacts {
            subject_owner: None,
            email_evidence: Some(EmailEvidenceGrade::Authoritative),
            email_owner: existing.as_ref().map(|stored| stored.user.id),
        });
        let unknown_existing_only = matches!(resolution, IdentityResolution::CompleteProfile);
        let mfa_blocks_email_otp = if let Some(stored) = &existing {
            self.store
                .find_totp_factor(request.realm_id, stored.user.id)
                .await?
                .is_some()
        } else {
            false
        };

        let user_id = existing
            .as_ref()
            .map_or_else(UserId::new, |stored| stored.user.id);
        let recipient_email = existing
            .as_ref()
            .map(|stored| stored.user.email.as_str().to_owned())
            .unwrap_or_else(|| email.as_str().to_owned());
        let expires_at = now + self.config.email_otp_ttl;
        let challenge = StoredEmailOtpChallenge {
            realm_id: request.realm_id,
            email,
            user_id,
            creates_user: matches!(resolution, IdentityResolution::RegistrationAllowed),
            digest,
            attempts: 0,
            max_attempts: self.config.max_email_otp_attempts,
            expires_at,
            created_at: now,
        };
        let decision = self
            .email_otp_store
            .as_ref()
            .ok_or_else(misconfigured)?
            .replace_email_otp(
                challenge,
                event(
                    request.realm_id,
                    user_id,
                    AuthEventKind::EmailOtpRequested,
                    now,
                ),
                now,
            )
            .await?;
        if matches!(decision, AttemptDecision::BlockedUntil(_)) {
            return Err(rate_limited());
        }
        Ok(RequestEmailOtpOutcome {
            delivery: if unknown_existing_only || mfa_blocks_email_otp {
                None
            } else {
                Some(EmailOtpDelivery {
                    recipient_email,
                    code,
                    expires_at,
                })
            },
        })
    }

    /// Consumes a code and atomically creates at most one user and one session.
    #[tracing::instrument(name = "sdk_auth.complete_email_otp", skip_all)]
    pub async fn complete_email_otp(
        &self,
        request: CompleteEmailOtpRequest,
    ) -> Result<Authentication, AuthError> {
        let result = self.complete_email_otp_attempt(request).await;
        self.note_refusal(result, Some(LoginFailureMethod::EmailOtp), false)
    }

    async fn complete_email_otp_attempt(
        &self,
        request: CompleteEmailOtpRequest,
    ) -> Result<Authentication, AuthError> {
        self.require_email_otp()?;
        if request.code.expose_secret().len() != 8
            || !request
                .code
                .expose_secret()
                .bytes()
                .all(|byte| byte.is_ascii_digit())
        {
            return Err(AuthError::invalid_credentials());
        }
        let email = EmailAddress::parse(request.email)?;
        let device = validate_device(
            request.device,
            self.config.max_device_name_chars,
            self.config.max_device_metadata_bytes,
        )?;
        let now = self.clock.now();
        // Per-challenge counters stop guessing one code. This key stops one
        // network from spreading guesses over many addresses.
        let network_subject = device
            .network_hash
            .as_deref()
            .map(|network| format!("otp:net:{network}"));
        let network_keys: Vec<AttemptKey<'_>> = network_subject
            .iter()
            .map(|subject| AttemptKey {
                subject,
                policy: self.config.network_attempts,
            })
            .collect();
        if !network_keys.is_empty()
            && matches!(
                self.record_keys(request.realm_id, &network_keys, now)
                    .await?,
                AttemptDecision::BlockedUntil(_)
            )
        {
            return Err(rate_limited());
        }
        let otp_store = self.email_otp_store.as_ref().ok_or_else(misconfigured)?;
        let challenge = match otp_store
            .load_email_otp(request.realm_id, email.normalized(), now)
            .await?
        {
            EmailOtpLookup::Active(challenge) => challenge,
            EmailOtpLookup::Invalid => return Err(AuthError::invalid_credentials()),
            EmailOtpLookup::Expired => return Err(token_expired("email OTP expired")),
            EmailOtpLookup::RateLimited => return Err(rate_limited()),
            EmailOtpLookup::Reused => {
                return Err(AuthError::new(
                    ErrorCode::TokenReused,
                    "email OTP was already used",
                    false,
                ));
            }
        };
        let existing = self
            .store
            .find_user_by_email(request.realm_id, email.normalized())
            .await?;
        let (user, new_user, consume_without_session) = match (challenge.creates_user, existing) {
            (true, None) => {
                let user = User {
                    realm_id: request.realm_id,
                    id: challenge.user_id,
                    email: challenge.email.clone(),
                    email_verified: true,
                    created_at: now,
                    updated_at: now,
                };
                (user.clone(), Some(user), false)
            }
            (false, Some(stored))
                if stored.user.id == challenge.user_id
                    && stored.user.email.normalized() == email.normalized() =>
            {
                let totp_enrolled = self
                    .store
                    .find_totp_factor(request.realm_id, stored.user.id)
                    .await?
                    .is_some();
                (stored.user, None, totp_enrolled)
            }
            _ => return Err(AuthError::invalid_credentials()),
        };
        let prepared = self.prepare_session(
            &user,
            device,
            request.remember_me,
            AuthenticationMethod::EmailOtp,
            None,
            now,
        )?;
        let session_tokens = prepared.tokens;
        let presented_digest = self
            .email_otp_engine
            .as_ref()
            .ok_or_else(misconfigured)?
            .digest(request.realm_id, email.normalized(), &request.code);
        let registration_event = if consume_without_session {
            None
        } else {
            new_user.as_ref().map(|created| {
                event(
                    request.realm_id,
                    created.id,
                    AuthEventKind::EmailOtpUserRegistered,
                    now,
                )
            })
        };
        let outcome = otp_store
            .complete_email_otp(CompleteEmailOtp {
                realm_id: request.realm_id,
                normalized_email: email.normalized().to_owned(),
                presented_digest,
                new_user: if consume_without_session {
                    None
                } else {
                    new_user
                },
                session: prepared.command,
                registration_event,
                consume_without_session,
                now,
            })
            .await?;
        if consume_without_session {
            return Err(AuthError::invalid_credentials());
        }
        match outcome {
            EmailOtpCompletionOutcome::Completed { user, session } => {
                self.clear_attempts(
                    request.realm_id,
                    &email_otp_subject("request", email.normalized()),
                )
                .await?;
                self.release_keys_after_success(request.realm_id, &network_keys, now)
                    .await;
                Ok(Authentication {
                    user,
                    session: *session,
                    tokens: session_tokens,
                    trusted_device_grant: None,
                })
            }
            EmailOtpCompletionOutcome::Invalid => Err(AuthError::invalid_credentials()),
            EmailOtpCompletionOutcome::Expired => Err(token_expired("email OTP expired")),
            EmailOtpCompletionOutcome::RateLimited => Err(rate_limited()),
            EmailOtpCompletionOutcome::Reused => Err(AuthError::new(
                ErrorCode::TokenReused,
                "email OTP was already used",
                false,
            )),
        }
    }

    fn require_email_otp(&self) -> Result<(), AuthError> {
        if self.config.email_otp_mode == EmailOtpMode::Disabled
            || self.email_otp_engine.is_none()
            || self.email_otp_store.is_none()
        {
            return Err(misconfigured());
        }
        Ok(())
    }

    /// Verifies the password and either authenticates or creates an MFA challenge.
    #[tracing::instrument(name = "sdk_auth.login", skip_all)]
    pub async fn login(&self, request: LoginRequest) -> Result<LoginOutcome, AuthError> {
        self.login_internal(request, None, None).await
    }

    /// Commits a password-only login and final `VerifyPrimary` Flow transition
    /// in one store transaction. A second-factor challenge advances the primary
    /// step only when its durable Flow binding is committed in that transaction.
    #[tracing::instrument(name = "sdk_auth.login_in_flow", skip_all)]
    pub async fn login_in_flow(
        &self,
        request: LoginRequest,
        flow_id: AuthFlowId,
        expected_revision: u64,
    ) -> Result<LoginOutcome, AuthError> {
        self.login_internal(request, Some((flow_id, expected_revision)), None)
            .await
    }

    /// Recovers a password Flow result after a response was lost following
    /// commit. The trusted host must keep `retry_key` in an HttpOnly Flow-bound
    /// cookie; this alpha method is not a browser-facing endpoint.
    #[tracing::instrument(name = "sdk_auth.login_in_flow_idempotent", skip_all)]
    pub async fn login_in_flow_idempotent(
        &self,
        request: LoginRequest,
        flow_id: AuthFlowId,
        expected_revision: u64,
        retry_key: &SecretString,
    ) -> Result<LoginOutcome, AuthError> {
        let realm_id = request.realm_id;
        let key_len = retry_key.expose_secret().len();
        if !(32..=256).contains(&key_len) {
            return Err(AuthError::invalid_input());
        }
        let input = fingerprint_login_input(&request)?;
        let key_digest = digest_token_text(retry_key);
        let context =
            flow_receipt_context(request.realm_id, flow_id, expected_revision, key_digest);
        if let Some(receipt) = self
            .store
            .find_flow_receipt(
                request.realm_id,
                flow_id,
                FlowReceiptOperation::PasswordPrimary,
            )
            .await?
        {
            return self
                .replay_flow_receipt(
                    receipt,
                    key_digest,
                    &input,
                    &context,
                    expected_revision,
                    FlowReceiptOperation::PasswordPrimary,
                )
                .await;
        }
        let request_fingerprint = self.secret_vault.fingerprint(None, &input, &context)?;
        let result = self
            .login_internal(
                request,
                Some((flow_id, expected_revision)),
                Some(PendingFlowReceipt {
                    key_digest,
                    request_fingerprint,
                }),
            )
            .await;
        if result
            .as_ref()
            .is_err_and(|error| error.code() == ErrorCode::Conflict)
            && let Some(receipt) = self
                .store
                .find_flow_receipt(realm_id, flow_id, FlowReceiptOperation::PasswordPrimary)
                .await?
        {
            return self
                .replay_flow_receipt(
                    receipt,
                    key_digest,
                    &input,
                    &context,
                    expected_revision,
                    FlowReceiptOperation::PasswordPrimary,
                )
                .await;
        }
        result
    }

    async fn replay_flow_receipt(
        &self,
        receipt: StoredFlowReceipt,
        key_digest: TokenDigest,
        input: &[u8],
        context: &[u8],
        expected_revision: u64,
        operation: FlowReceiptOperation,
    ) -> Result<LoginOutcome, AuthError> {
        if receipt.operation != operation || !receipt.key_digest.constant_time_eq(&key_digest) {
            return Err(flow_receipt_conflict());
        }
        let fingerprint = self.secret_vault.fingerprint(
            Some(receipt.request_fingerprint.key_id()),
            input,
            context,
        )?;
        if !receipt.request_fingerprint.constant_time_eq(&fingerprint) {
            return Err(flow_receipt_conflict());
        }
        let now = self.clock.now();
        if now >= receipt.expires_at {
            return Err(flow_receipt_reused());
        }
        let plaintext = self.secret_vault.open(
            &receipt.sealed_result,
            &flow_receipt_aad(
                receipt.realm_id,
                receipt.flow_id,
                receipt.operation,
                key_digest,
            ),
        )?;
        match receipt.grant {
            FlowReceiptGrant::Session(session_id) => {
                let opened: OpenedAuthentication =
                    serde_json::from_slice(plaintext.expose_secret())
                        .map_err(|_| AuthError::storage_unavailable())?;
                if opened.user.realm_id != receipt.realm_id
                    || opened.session.realm_id != receipt.realm_id
                    || opened.session.id != session_id
                    || opened.session.user_id != opened.user.id
                    || opened.session.expires_at != opened.session_expires_at
                {
                    return Err(AuthError::storage_unavailable());
                }
                let access = SecretString::new(opened.access_token);
                let refresh = SecretString::new(opened.refresh_token);
                let validation = self
                    .store
                    .authenticate_access(
                        receipt.realm_id,
                        digest_token_text(&access),
                        self.session_check(now),
                    )
                    .await?;
                if !validation.is_some_and(|value| value.session.id == session_id) {
                    return Err(flow_receipt_reused());
                }
                if !self
                    .store
                    .is_flow_receipt_refresh_active(
                        receipt.realm_id,
                        session_id,
                        digest_token_text(&refresh),
                        now,
                    )
                    .await?
                {
                    return Err(flow_receipt_reused());
                }
                Ok(LoginOutcome::Authenticated(Box::new(Authentication {
                    user: opened.user,
                    session: opened.session,
                    tokens: TokenPair {
                        access_token: OpaqueToken::new(access.expose_secret().to_owned()),
                        refresh_token: OpaqueToken::new(refresh.expose_secret().to_owned()),
                        access_expires_at: opened.access_expires_at,
                        session_expires_at: opened.session_expires_at,
                    },
                    trusted_device_grant: None,
                })))
            }
            FlowReceiptGrant::Challenge(challenge_digest) => {
                let token = SecretString::new(
                    String::from_utf8(plaintext.expose_secret().to_vec())
                        .map_err(|_| AuthError::storage_unavailable())?,
                );
                if !digest_token_text(&token).constant_time_eq(&challenge_digest) {
                    return Err(AuthError::storage_unavailable());
                }
                let expected_next = expected_revision
                    .checked_add(1)
                    .ok_or_else(AuthError::invalid_input)?;
                let lookup = self
                    .store
                    .load_mfa_login_challenge(receipt.realm_id, challenge_digest, now)
                    .await?;
                let MfaChallengeLookup::Active { challenge, .. } = lookup else {
                    return Err(flow_receipt_reused());
                };
                if challenge.realm_id != receipt.realm_id
                    || challenge.digest != challenge_digest
                    || challenge.flow_binding
                        != Some(MfaFlowBinding {
                            flow_id: receipt.flow_id,
                            expected_revision: expected_next,
                        })
                {
                    return Err(AuthError::storage_unavailable());
                }
                let flow = self
                    .store
                    .find_receipt_auth_flow(receipt.realm_id, receipt.flow_id)
                    .await?
                    .ok_or_else(flow_receipt_reused)?;
                let Some(crate::AuthFlowStep::VerifySecondFactor { methods }) = flow.current_step()
                else {
                    return Err(flow_receipt_reused());
                };
                if flow.revision() != expected_next
                    || flow.status() != crate::AuthFlowStatus::Pending
                {
                    return Err(flow_receipt_reused());
                }
                Ok(LoginOutcome::SecondFactorRequired(MfaLoginChallenge {
                    token: OpaqueToken::new(token.expose_secret().to_owned()),
                    methods: methods.clone(),
                    expires_at: challenge.expires_at.min(flow.expires_at()),
                }))
            }
        }
    }

    async fn login_internal(
        &self,
        request: LoginRequest,
        flow: Option<(AuthFlowId, u64)>,
        receipt: Option<PendingFlowReceipt>,
    ) -> Result<LoginOutcome, AuthError> {
        // Only an executor can wait; without one the clock is not read either.
        let timed = self
            .blocking
            .as_ref()
            .map(|executor| (executor, Instant::now()));
        let result = self.login_attempt(request, flow, receipt).await;
        let result = self.note_refusal(result, Some(LoginFailureMethod::Password), false);
        if let (Err(error), Some((executor, started))) = (&result, timed)
            // A route answers these alike. An unheld one would be a quick
            // refusal that says the password was right.
            && matches!(
                error.code(),
                ErrorCode::InvalidCredentials
                    | ErrorCode::AccountUnverified
                    | ErrorCode::AccountDisabled
                    | ErrorCode::Conflict
                    | ErrorCode::TokenInvalid
                    | ErrorCode::TokenExpired
            )
        {
            let natural = started.elapsed();
            let hold = self.failure_floor.hold(natural);
            if natural > hold {
                tracing::warn!(
                    natural_ms = natural.as_millis(),
                    floor_ms = hold.as_millis(),
                    "a refused sign-in outlasted the floor; raise login_failure_floor"
                );
            }
            // The refusal stands even when the wait is cut short.
            let _ = executor.wait_until(started + hold).await;
        }
        result
    }

    async fn login_attempt(
        &self,
        request: LoginRequest,
        flow: Option<(AuthFlowId, u64)>,
        receipt: Option<PendingFlowReceipt>,
    ) -> Result<LoginOutcome, AuthError> {
        let email = EmailAddress::parse(request.email)?;
        let device = validate_device(
            request.device,
            self.config.max_device_name_chars,
            self.config.max_device_metadata_bytes,
        )?;
        let now = self.clock.now();
        let vouched = self
            .trusted_device_vouches(
                request.realm_id,
                &email,
                request.trusted_device_token.as_ref(),
                now,
            )
            .await?;
        let known_device = match self
            .known_device(request.realm_id, &email, request.device_token.as_ref())
            .await?
        {
            None if vouched => request.trusted_device_token.as_ref().map(|token| {
                let digest = digest_token_text(token);
                let hex = digest.as_bytes().iter().map(|byte| format!("{byte:02x}"));
                hex.collect::<String>()
            }),
            known => known,
        };
        let subjects = PasswordAttemptSubjects::new(
            email.normalized(),
            device.network_hash.as_deref(),
            known_device.as_deref(),
        );
        let keys = subjects.keys(&self.config);
        let decision = self.record_keys(request.realm_id, &keys, now).await?;
        if let AttemptDecision::BlockedUntil(until) = decision {
            return Err(self.password_block(until, now));
        }
        let stored = self
            .store
            .find_password_user_by_email(request.realm_id, email.normalized())
            .await?;
        let Some(stored) = stored else {
            let checked = self.fake_verify_password(&request.password).await;
            self.unless_hashing_busy(request.realm_id, &keys, now, checked)
                .await?;
            return Err(AuthError::invalid_credentials());
        };
        // Keep the revision read with the verified hash, including across rehash.
        // Reading a newer revision here would authorize an obsolete password.
        let revision = stored.revision;
        let stored = stored.stored;
        let password_hash = stored.password_hash.as_deref();
        let opened = password_hash
            .and_then(|hash| self.open_password(request.realm_id, stored.user.id, hash));
        let (Some(password_hash), Some(opened)) = (password_hash, opened) else {
            let checked = self.fake_verify_password(&request.password).await;
            self.unless_hashing_busy(request.realm_id, &keys, now, checked)
                .await?;
            return Err(AuthError::invalid_credentials());
        };
        let phc = opened.phc.expose_secret();
        let checked = self.verify_password(&request.password, phc).await;
        if !self
            .unless_hashing_busy(request.realm_id, &keys, now, checked)
            .await?
        {
            return Err(AuthError::invalid_credentials());
        }
        // Before the counters: anyone can sign an address up, and a count that
        // starts again would tell them it had no account.
        if self.config.require_verified_email && !stored.user.email_verified {
            return Err(AuthError::new(
                ErrorCode::AccountUnverified,
                "email verification is required",
                false,
            ));
        }
        // A correct password is not a failure. The pair and device keys are
        // the owner's own budget, so they reset, and it ends the streak. The
        // network and account keys only drop this attempt and keep counting
        // failures someone else caused.
        self.settle_keys(
            request.realm_id,
            subjects.shared_keys(&keys),
            &subjects.ended_by_a_right_password(&self.config),
            now,
        )
        .await?;
        if let Some(stage) = &self.login_breach {
            let key = BreachMarkKey {
                realm_id: request.realm_id,
                user_id: stored.user.id,
                revision,
            };
            // Only an active account is told: a disabled one answers as a
            // wrong password does, whatever its password, at the commit. That
            // holds for what the stage refuses with as well as for the `403`:
            // marks that cannot be read under `require_change` fail the
            // sign-in of an active account, not of a disabled one. A store
            // that cannot say fails the sign-in: going on would open a
            // session with a password that may be breached.
            let verdict = stage
                .must_change(ProofStage::Login, key, &request.password, now)
                .await;
            if !matches!(verdict, Ok(false)) {
                let status = self
                    .store
                    .account_status(request.realm_id, stored.user.id)
                    .await?;
                if status.is_some_and(|status| status.disabled_at.is_none()) {
                    verdict?;
                    return Err(AuthError::password_change_required());
                }
            }
        }
        // A service that does not seal leaves a sealed hash alone: one without
        // its seal is refused where `require` is set.
        let keeps_seal = PasswordSealer::is_sealed(password_hash)
            && !self
                .password_sealer
                .as_deref()
                .is_some_and(PasswordSealer::seals);
        // The same hash under a new seal costs no second Argon2 run.
        let replacement = if keeps_seal {
            None
        } else if self.password_engine.needs_rehash(phc) {
            Some(self.hash_password(&request.password).await?)
        } else {
            opened.outdated.then(|| phc.to_owned())
        };
        if let Some(replacement) = replacement {
            // It is no failure when another sign-in or `reseal_passwords`
            // stored the same password first, and `guard` refuses the session
            // of a password replaced meanwhile.
            self.store
                .rehash_password(crate::RehashPassword {
                    realm_id: request.realm_id,
                    user_id: stored.user.id,
                    expected_password_hash: password_hash.to_owned(),
                    new_password_hash: self.seal_password(
                        request.realm_id,
                        stored.user.id,
                        replacement,
                    )?,
                    now,
                })
                .await?;
        }
        let factor = self
            .store
            .find_totp_factor(request.realm_id, stored.user.id)
            .await?;
        let guard = PasswordLoginGuard {
            realm_id: request.realm_id,
            user_id: stored.user.id,
            revision,
            expected_factor_id: factor.as_ref().map(|factor| factor.id),
        };
        if factor.is_none() {
            let prepared = self.prepare_session(
                &stored.user,
                device,
                request.remember_me,
                AuthenticationMethod::Password,
                None,
                now,
            )?;
            let session = prepared.command.session.clone();
            let sealed_receipt = match (flow, receipt) {
                (Some((flow_id, _)), Some(pending)) => {
                    let payload = Zeroizing::new(
                        serde_json::to_vec(&SealedAuthentication {
                            user: &stored.user,
                            session: &session,
                            access_token: prepared.tokens.access_token.expose_secret(),
                            refresh_token: prepared.tokens.refresh_token.expose_secret(),
                            access_expires_at: prepared.tokens.access_expires_at,
                            session_expires_at: prepared.tokens.session_expires_at,
                        })
                        .map_err(|_| AuthError::crypto_failure())?,
                    );
                    let sealed_result = self.secret_vault.seal(
                        &payload,
                        &flow_receipt_aad(
                            request.realm_id,
                            flow_id,
                            FlowReceiptOperation::PasswordPrimary,
                            pending.key_digest,
                        ),
                    )?;
                    Some(StoredFlowReceipt {
                        realm_id: request.realm_id,
                        flow_id,
                        operation: FlowReceiptOperation::PasswordPrimary,
                        key_digest: pending.key_digest,
                        request_fingerprint: pending.request_fingerprint,
                        sealed_result,
                        grant: FlowReceiptGrant::Session(session.id),
                        created_at: now,
                        expires_at: (now + Duration::minutes(5))
                            .min(prepared.tokens.access_expires_at)
                            .min(prepared.tokens.session_expires_at),
                    })
                }
                (None, Some(_)) => return Err(AuthError::invalid_input()),
                _ => None,
            };
            if let Some((flow_id, expected_revision)) = flow {
                let committed = self
                    .store
                    .commit_flow_password_login(FlowBoundPasswordLogin {
                        guard,
                        session: prepared.command,
                        flow: MutateAuthFlow {
                            realm_id: request.realm_id,
                            flow_id,
                            expected_revision,
                            mutation: AuthFlowMutation::Advance(
                                crate::AuthFlowStepKind::VerifyPrimary,
                            ),
                            now,
                        },
                        receipt: sealed_receipt,
                    })
                    .await;
                warn_if_clock_behind(&committed, FlowOperation::Password, request.realm_id);
                committed?;
            } else {
                match self
                    .store
                    .commit_password_login(
                        guard,
                        PasswordLoginGrant::Session(Box::new(prepared.command)),
                    )
                    .await?
                {
                    PasswordLoginCommit::Persisted => {}
                    _ => return Err(AuthError::storage_unavailable()),
                }
            }
            return Ok(LoginOutcome::Authenticated(Box::new(Authentication {
                user: stored.user,
                session,
                tokens: prepared.tokens,
                trusted_device_grant: None,
            })));
        }
        if let Some((flow_id, expected_revision)) = flow {
            let next_revision = expected_revision
                .checked_add(1)
                .ok_or_else(AuthError::invalid_input)?;
            let challenge_token = self.token_generator.generate()?;
            let expires_at = now + self.config.mfa_login_ttl;
            let mut command = FlowBoundPasswordChallenge {
                guard,
                challenge: StoredMfaLoginChallenge {
                    digest: digest_token(&challenge_token),
                    realm_id: request.realm_id,
                    user_id: stored.user.id,
                    device,
                    remember_me: request.remember_me,
                    attempts: 0,
                    max_attempts: self.config.max_mfa_attempts,
                    expires_at,
                    created_at: now,
                    flow_binding: Some(MfaFlowBinding {
                        flow_id,
                        expected_revision: next_revision,
                    }),
                },
                appended_second_factor: {
                    let loaded = self
                        .store
                        .find_receipt_auth_flow(request.realm_id, flow_id)
                        .await?
                        .ok_or_else(|| {
                            AuthError::new(
                                ErrorCode::TokenInvalid,
                                "authentication flow is invalid",
                                false,
                            )
                        })?;
                    let planned =
                        loaded.snapshot().steps.iter().any(|step| {
                            matches!(step, crate::AuthFlowStep::VerifySecondFactor { .. })
                        });
                    if planned {
                        None
                    } else {
                        Some(vec![
                            SecondFactorMethod::Totp,
                            SecondFactorMethod::RecoveryCode,
                        ])
                    }
                },
                flow: MutateAuthFlow {
                    realm_id: request.realm_id,
                    flow_id,
                    expected_revision,
                    mutation: AuthFlowMutation::Advance(crate::AuthFlowStepKind::VerifyPrimary),
                    now,
                },
                receipt: None,
            };
            if let Some(pending) = receipt {
                let current = self
                    .store
                    .find_receipt_auth_flow(request.realm_id, flow_id)
                    .await?
                    .ok_or_else(|| {
                        AuthError::new(
                            ErrorCode::TokenInvalid,
                            "authentication flow is invalid",
                            false,
                        )
                    })?;
                command.validate_flow(&current)?;
                let replay_expires_at = (now + Duration::minutes(5))
                    .min(expires_at)
                    .min(current.expires_at());
                let payload = Zeroizing::new(challenge_token.expose_secret().as_bytes().to_vec());
                let sealed_result = self.secret_vault.seal(
                    &payload,
                    &flow_receipt_aad(
                        request.realm_id,
                        flow_id,
                        FlowReceiptOperation::PasswordPrimary,
                        pending.key_digest,
                    ),
                )?;
                command.receipt = Some(StoredFlowReceipt {
                    realm_id: request.realm_id,
                    flow_id,
                    operation: FlowReceiptOperation::PasswordPrimary,
                    key_digest: pending.key_digest,
                    request_fingerprint: pending.request_fingerprint,
                    sealed_result,
                    grant: FlowReceiptGrant::Challenge(command.challenge.digest),
                    created_at: now,
                    expires_at: replay_expires_at,
                });
            }
            let committed = self.store.commit_flow_password_challenge(command).await;
            warn_if_clock_behind(&committed, FlowOperation::Password, request.realm_id);
            let committed = committed?;
            let Some(crate::AuthFlowStep::VerifySecondFactor { methods }) =
                committed.current_step()
            else {
                return Err(AuthError::storage_unavailable());
            };
            return Ok(LoginOutcome::SecondFactorRequired(MfaLoginChallenge {
                token: challenge_token,
                methods: methods.clone(),
                expires_at: expires_at.min(committed.expires_at()),
            }));
        }
        if let Some(presented) = request
            .trusted_device_token
            .as_ref()
            .filter(|token| !token.is_empty())
        {
            // A grant issued before the session floor is revoked here, so the
            // commit below finds it invalid and the second factor is asked.
            self.revoke_grants_before_floor(request.realm_id, stored.user.id, now)
                .await?;
            let prepared = self.prepare_session(
                &stored.user,
                device.clone(),
                request.remember_me,
                AuthenticationMethod::PasswordTrustedDevice,
                Some(now),
                now,
            )?;
            let replacement = self.token_generator.generate()?;
            let outcome = self
                .store
                .commit_password_login(
                    guard,
                    PasswordLoginGrant::Trusted(Box::new(RotateTrustedLogin {
                        realm_id: request.realm_id,
                        user_id: stored.user.id,
                        presented: digest_token_text(presented),
                        replacement: digest_token(&replacement),
                        session: prepared.command,
                        now,
                        replay_event: event(
                            request.realm_id,
                            stored.user.id,
                            AuthEventKind::TrustedDeviceReplayDetected,
                            now,
                        ),
                    })),
                )
                .await?;
            let PasswordLoginCommit::Trusted(outcome) = outcome else {
                return Err(AuthError::storage_unavailable());
            };
            let replayed = matches!(outcome, TrustedLoginOutcome::Reused);
            if let TrustedLoginOutcome::Authenticated {
                session,
                trusted_device,
            } = outcome
            {
                return Ok(LoginOutcome::Authenticated(Box::new(Authentication {
                    user: stored.user,
                    session: *session,
                    tokens: prepared.tokens,
                    trusted_device_grant: Some(TrustedDeviceGrant {
                        device: *trusted_device,
                        token: replacement,
                    }),
                })));
            }
            if replayed {
                self.raise(SecuritySignal::TrustedDeviceReplay);
            }
        }
        let challenge_token = self.token_generator.generate()?;
        let expires_at = now + self.config.mfa_login_ttl;
        let outcome = self
            .store
            .commit_password_login(
                guard,
                PasswordLoginGrant::Challenge(Box::new(StoredMfaLoginChallenge {
                    digest: digest_token(&challenge_token),
                    realm_id: request.realm_id,
                    user_id: stored.user.id,
                    device,
                    remember_me: request.remember_me,
                    attempts: 0,
                    max_attempts: self.config.max_mfa_attempts,
                    expires_at,
                    created_at: now,
                    flow_binding: None,
                })),
            )
            .await?;
        if !matches!(outcome, PasswordLoginCommit::Persisted) {
            return Err(AuthError::storage_unavailable());
        }
        Ok(LoginOutcome::SecondFactorRequired(MfaLoginChallenge {
            token: challenge_token,
            methods: vec![SecondFactorMethod::Totp, SecondFactorMethod::RecoveryCode],
            expires_at,
        }))
    }

    /// Completes a post-password login without creating partial sessions.
    #[tracing::instrument(name = "sdk_auth.complete_login", skip_all)]
    pub async fn complete_login(
        &self,
        request: CompleteLoginRequest,
    ) -> Result<Authentication, AuthError> {
        self.complete_login_internal(request, None, None).await
    }

    /// Completes a Flow-bound second factor, proof consumption and session in
    /// one store transaction. The legacy completion cannot consume this token.
    #[tracing::instrument(name = "sdk_auth.complete_login_in_flow", skip_all)]
    pub async fn complete_login_in_flow(
        &self,
        request: CompleteLoginRequest,
        flow_id: AuthFlowId,
        expected_revision: u64,
    ) -> Result<Authentication, AuthError> {
        self.complete_login_internal(request, Some((flow_id, expected_revision)), None)
            .await
    }

    /// Recovers the same MFA-created session after a trusted host loses the
    /// response. Trusted-device creation is not yet supported by this alpha
    /// method; it fails closed rather than returning an incomplete grant.
    #[tracing::instrument(name = "sdk_auth.complete_login_in_flow_idempotent", skip_all)]
    pub async fn complete_login_in_flow_idempotent(
        &self,
        request: CompleteLoginRequest,
        flow_id: AuthFlowId,
        expected_revision: u64,
        retry_key: &SecretString,
    ) -> Result<Authentication, AuthError> {
        if request.trust_device || !(32..=256).contains(&retry_key.expose_secret().len()) {
            return Err(AuthError::invalid_input());
        }
        let realm_id = request.realm_id;
        let input = fingerprint_completion_input(&request)?;
        let key_digest = digest_token_text(retry_key);
        let context = mfa_flow_receipt_context(realm_id, flow_id, expected_revision, key_digest);
        if let Some(receipt) = self
            .store
            .find_flow_receipt(realm_id, flow_id, FlowReceiptOperation::MfaCompletion)
            .await?
        {
            let outcome = self
                .replay_flow_receipt(
                    receipt,
                    key_digest,
                    &input,
                    &context,
                    expected_revision,
                    FlowReceiptOperation::MfaCompletion,
                )
                .await?;
            let LoginOutcome::Authenticated(authentication) = outcome else {
                return Err(AuthError::storage_unavailable());
            };
            return Ok(*authentication);
        }
        let request_fingerprint = self.secret_vault.fingerprint(None, &input, &context)?;
        let result = self
            .complete_login_internal(
                request,
                Some((flow_id, expected_revision)),
                Some(PendingFlowReceipt {
                    key_digest,
                    request_fingerprint,
                }),
            )
            .await;
        if result.is_err()
            && let Some(receipt) = self
                .store
                .find_flow_receipt(realm_id, flow_id, FlowReceiptOperation::MfaCompletion)
                .await?
        {
            let outcome = self
                .replay_flow_receipt(
                    receipt,
                    key_digest,
                    &input,
                    &context,
                    expected_revision,
                    FlowReceiptOperation::MfaCompletion,
                )
                .await?;
            let LoginOutcome::Authenticated(authentication) = outcome else {
                return Err(AuthError::storage_unavailable());
            };
            return Ok(*authentication);
        }
        result
    }

    async fn complete_login_internal(
        &self,
        request: CompleteLoginRequest,
        flow: Option<(AuthFlowId, u64)>,
        receipt: Option<PendingFlowReceipt>,
    ) -> Result<Authentication, AuthError> {
        let result = self.complete_login_attempt(request, flow, receipt).await;
        self.note_refusal(result, None, true)
    }

    async fn complete_login_attempt(
        &self,
        request: CompleteLoginRequest,
        flow: Option<(AuthFlowId, u64)>,
        receipt: Option<PendingFlowReceipt>,
    ) -> Result<Authentication, AuthError> {
        if request.challenge_token.is_empty() {
            return Err(second_factor_invalid());
        }
        let now = self.clock.now();
        let challenge_digest = digest_token_text(&request.challenge_token);
        let (challenge, factor, password_revision) = match self
            .store
            .load_mfa_login_challenge(request.realm_id, challenge_digest, now)
            .await?
        {
            MfaChallengeLookup::Active {
                challenge,
                factor,
                password_revision,
            } => (challenge, factor, password_revision),
            MfaChallengeLookup::Invalid => return Err(second_factor_invalid()),
            MfaChallengeLookup::Expired => return Err(token_expired("MFA challenge expired")),
            MfaChallengeLookup::RateLimited => return Err(rate_limited()),
        };
        let challenge = *challenge;
        let factor = *factor;
        match (flow, challenge.flow_binding) {
            (None, None) => {}
            (Some((flow_id, expected_revision)), Some(binding))
                if binding.flow_id == flow_id && binding.expected_revision == expected_revision => {
            }
            _ => return Err(second_factor_invalid()),
        }
        // Each password login opens a fresh challenge with its own counter,
        // so bound guesses per account across challenges as well.
        let second_factor_subject = format!("mfa:login:{}", challenge.user_id);
        let second_factor_keys = [AttemptKey {
            subject: &second_factor_subject,
            policy: self.config.second_factor_attempts,
        }];
        if matches!(
            self.record_keys(request.realm_id, &second_factor_keys, now)
                .await?,
            AttemptDecision::BlockedUntil(_)
        ) {
            return Err(rate_limited());
        }
        // The password behind the challenge may have been found breached
        // since it was typed. Under `require_change` that ends the sign-in
        // here, before the proof is checked: no code, counter or challenge
        // is spent. The attempt was counted by `record_keys` above, which
        // bounds retries, but it is not a second-factor failure: no
        // `record_mfa_failure` and no failure signal. Only whoever knew the
        // password reaches this, and a new sign-in tells them the same.
        // Nothing is queued: there is no password here, and the sign-in
        // queued it.
        //
        // The account's status is not read here, unlike the sign-in: a
        // disabled or deleted account has no active challenge, since
        // disabling and deleting consume them in the store (the
        // `disable_account` and `delete_account` contracts), so the lookup
        // above already answered `Invalid` and no mark is read for it.
        if let Some(stage) = &self.login_breach {
            let key = BreachMarkKey {
                realm_id: request.realm_id,
                user_id: challenge.user_id,
                revision: password_revision,
            };
            if stage.refuses(ProofStage::SecondFactor, key, now).await? {
                return Err(AuthError::password_change_required());
            }
        }
        let (verified_proof, method, recovery_used) = match request.proof {
            SecondFactorProof::Totp(code) => {
                let seed = self.open_factor_seed(&factor)?;
                let Some(counter) = matching_totp_counter(
                    seed.expose_secret(),
                    code.expose_secret(),
                    unix_seconds(now)?,
                    factor.last_accepted_counter,
                )?
                else {
                    self.raise(SecuritySignal::SecondFactorFailure {
                        method: SecondFactorKind::Totp,
                    });
                    self.record_mfa_failure(request.realm_id, challenge_digest, now)
                        .await?;
                    return Err(second_factor_invalid());
                };
                (
                    VerifiedMfaProof::Totp {
                        factor_id: factor.id,
                        counter,
                    },
                    AuthenticationMethod::PasswordTotp,
                    false,
                )
            }
            SecondFactorProof::RecoveryCode(code) => {
                // A mistyped code is a wrong code, as for TOTP.
                let Ok(normalized) = normalize_recovery_code(code.expose_secret()) else {
                    self.raise(SecuritySignal::SecondFactorFailure {
                        method: SecondFactorKind::RecoveryCode,
                    });
                    self.record_mfa_failure(request.realm_id, challenge_digest, now)
                        .await?;
                    return Err(second_factor_invalid());
                };
                (
                    VerifiedMfaProof::RecoveryCode(digest_token_text(&normalized)),
                    AuthenticationMethod::PasswordRecoveryCode,
                    true,
                )
            }
        };
        let stored = self
            .store
            .find_user_by_id(request.realm_id, challenge.user_id)
            .await?
            .ok_or_else(AuthError::invalid_credentials)?;
        let prepared = self.prepare_session(
            &stored.user,
            challenge.device.clone(),
            challenge.remember_me,
            method,
            Some(now),
            now,
        )?;
        let (trusted_command, trusted_token) = if request.trust_device {
            let (command, token) = self.prepare_trusted_device(
                request.realm_id,
                stored.user.id,
                challenge.device,
                now,
            )?;
            (Some(command), Some(token))
        } else {
            (None, None)
        };
        let mut events = Vec::with_capacity(2);
        if recovery_used {
            events.push(event(
                request.realm_id,
                stored.user.id,
                AuthEventKind::RecoveryCodeUsed,
                now,
            ));
        }
        if trusted_command.is_some() {
            events.push(event(
                request.realm_id,
                stored.user.id,
                AuthEventKind::TrustedDeviceCreated,
                now,
            ));
        }
        let completion = CompleteMfaLogin {
            challenge_digest,
            proof: verified_proof,
            session: prepared.command,
            trusted_device: trusted_command,
            events,
            now,
        };
        let sealed_receipt = match (flow, receipt) {
            (Some((flow_id, _)), Some(pending)) => {
                if completion.trusted_device.is_some() {
                    return Err(AuthError::invalid_input());
                }
                let payload = Zeroizing::new(
                    serde_json::to_vec(&SealedAuthentication {
                        user: &stored.user,
                        session: &completion.session.session,
                        access_token: prepared.tokens.access_token.expose_secret(),
                        refresh_token: prepared.tokens.refresh_token.expose_secret(),
                        access_expires_at: prepared.tokens.access_expires_at,
                        session_expires_at: prepared.tokens.session_expires_at,
                    })
                    .map_err(|_| AuthError::crypto_failure())?,
                );
                let sealed_result = self.secret_vault.seal(
                    &payload,
                    &flow_receipt_aad(
                        request.realm_id,
                        flow_id,
                        FlowReceiptOperation::MfaCompletion,
                        pending.key_digest,
                    ),
                )?;
                Some(StoredFlowReceipt {
                    realm_id: request.realm_id,
                    flow_id,
                    operation: FlowReceiptOperation::MfaCompletion,
                    key_digest: pending.key_digest,
                    request_fingerprint: pending.request_fingerprint,
                    sealed_result,
                    grant: FlowReceiptGrant::Session(completion.session.session.id),
                    created_at: now,
                    expires_at: (now + Duration::minutes(5))
                        .min(prepared.tokens.access_expires_at)
                        .min(prepared.tokens.session_expires_at),
                })
            }
            (None, Some(_)) => return Err(AuthError::invalid_input()),
            _ => None,
        };
        let outcome = if let Some((flow_id, expected_revision)) = flow {
            let completed = self
                .store
                .complete_flow_mfa_login(FlowBoundMfaCompletion {
                    completion,
                    flow: MutateAuthFlow {
                        realm_id: request.realm_id,
                        flow_id,
                        expected_revision,
                        mutation: AuthFlowMutation::Advance(
                            crate::AuthFlowStepKind::VerifySecondFactor,
                        ),
                        now,
                    },
                    receipt: sealed_receipt,
                })
                .await;
            warn_if_clock_behind(&completed, FlowOperation::SecondFactor, request.realm_id);
            completed?
        } else {
            self.store.complete_mfa_login(completion).await?
        };
        match outcome {
            MfaCompletionOutcome::Completed {
                session,
                trusted_device,
            } => {
                self.release_keys_after_success(request.realm_id, &second_factor_keys, now)
                    .await;
                Ok(Authentication {
                    user: stored.user,
                    session: *session,
                    tokens: prepared.tokens,
                    trusted_device_grant: trusted_device.zip(trusted_token).map(
                        |(device, token)| TrustedDeviceGrant {
                            device: *device,
                            token,
                        },
                    ),
                })
            }
            MfaCompletionOutcome::Invalid => {
                self.raise(SecuritySignal::SecondFactorFailure {
                    method: if recovery_used {
                        SecondFactorKind::RecoveryCode
                    } else {
                        SecondFactorKind::Totp
                    },
                });
                self.record_mfa_failure(request.realm_id, challenge_digest, now)
                    .await?;
                Err(second_factor_invalid())
            }
            MfaCompletionOutcome::Expired => Err(token_expired("MFA challenge expired")),
            MfaCompletionOutcome::RateLimited => Err(rate_limited()),
            MfaCompletionOutcome::Reused => Err(AuthError::new(
                ErrorCode::TokenReused,
                "second-factor proof was already used",
                false,
            )),
        }
    }

    /// Begins a password-reauthenticated TOTP enrollment.
    #[tracing::instrument(name = "sdk_auth.begin_totp_enrollment", skip_all)]
    pub async fn begin_totp_enrollment(
        &self,
        request: BeginTotpEnrollmentRequest,
    ) -> Result<TotpEnrollment, AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        // An account without a password proves itself with a fresh sign-in;
        // it sends an empty password.
        let passwordless = request.password.expose_secret().is_empty()
            && self
                .store
                .find_user_by_id(request.realm_id, validated.user.id)
                .await?
                .is_some_and(|stored| stored.password_hash.is_none());
        if passwordless {
            self.verify_authenticator_management(
                &validated,
                &crate::AuthenticatorManagementProof::RecentSignIn {
                    second_factor: None,
                },
                &self.config,
            )
            .await?;
        } else {
            self.verify_current_password(&validated, &request.password)
                .await?;
        }
        if self
            .store
            .find_totp_factor(request.realm_id, validated.user.id)
            .await?
            .is_some()
        {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "MFA is already enrolled",
                false,
            ));
        }
        self.create_pending_enrollment(validated.user, request.issuer, false)
            .await
    }

    /// Begins replacement after password and current-factor verification.
    #[tracing::instrument(name = "sdk_auth.begin_totp_replacement", skip_all)]
    pub async fn begin_totp_replacement(
        &self,
        request: BeginTotpReplacementRequest,
    ) -> Result<TotpEnrollment, AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        self.verify_management_proof(&validated, &request.proof)
            .await?;
        self.create_pending_enrollment(validated.user, request.issuer, true)
            .await
    }

    /// Confirms a pending TOTP enrollment and returns recovery codes once.
    #[tracing::instrument(name = "sdk_auth.confirm_totp_enrollment", skip_all)]
    pub async fn confirm_totp_enrollment(
        &self,
        request: ConfirmTotpEnrollmentRequest,
    ) -> Result<TotpActivation, AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        let now = self.clock.now();
        let Some(enrollment) = self
            .store
            .find_totp_enrollment(request.realm_id, validated.user.id, request.enrollment_id)
            .await?
        else {
            return Err(second_factor_invalid());
        };
        if enrollment.expires_at <= now {
            return Err(token_expired("MFA enrollment expired"));
        }
        if enrollment.attempts >= enrollment.max_attempts {
            return Err(rate_limited());
        }
        let seed = self.secret_vault.open(
            &enrollment.sealed_seed,
            &enrollment_aad(enrollment.realm_id, enrollment.user_id, enrollment.id),
        )?;
        let Some(counter) = matching_totp_counter(
            seed.expose_secret(),
            request.code.expose_secret(),
            unix_seconds(now)?,
            None,
        )?
        else {
            let decision = self
                .store
                .record_totp_enrollment_failure(
                    request.realm_id,
                    validated.user.id,
                    request.enrollment_id,
                    now,
                )
                .await?;
            return if matches!(decision, AttemptDecision::BlockedUntil(_)) {
                Err(rate_limited())
            } else {
                Err(second_factor_invalid())
            };
        };
        let factor_id = MfaFactorId::new();
        let sealed_seed = self.secret_vault.seal(
            seed.expose_secret(),
            &factor_aad(request.realm_id, validated.user.id, factor_id),
        )?;
        let recovery = generate_recovery_codes(self.config.recovery_code_count)?;
        let mut raw_codes = Vec::with_capacity(recovery.len());
        let mut recovery_digests = Vec::with_capacity(recovery.len());
        for code in recovery {
            let raw = SecretString::new(code.expose_secret());
            let normalized = normalize_recovery_code(raw.expose_secret())?;
            recovery_digests.push(digest_token_text(&normalized));
            raw_codes.push(raw);
        }
        let (trusted_command, trusted_token) = if request.trust_current_device {
            let (command, token) = self.prepare_trusted_device(
                request.realm_id,
                validated.user.id,
                validated.session.device.clone(),
                now,
            )?;
            (Some(command), Some(token))
        } else {
            (None, None)
        };
        let mut events = vec![event(
            request.realm_id,
            validated.user.id,
            if enrollment.replacing {
                AuthEventKind::MfaReplaced
            } else {
                AuthEventKind::MfaEnabled
            },
            now,
        )];
        if trusted_command.is_some() {
            events.push(event(
                request.realm_id,
                validated.user.id,
                AuthEventKind::TrustedDeviceCreated,
                now,
            ));
        }
        let trusted_public = trusted_command.as_ref().map(|value| value.device.clone());
        let outcome = self
            .store
            .activate_totp(ActivateTotp {
                enrollment_id: request.enrollment_id,
                factor: StoredTotpFactor {
                    id: factor_id,
                    realm_id: request.realm_id,
                    user_id: validated.user.id,
                    sealed_seed,
                    last_accepted_counter: Some(counter),
                    created_at: now,
                    updated_at: now,
                },
                current_session_id: validated.session.id,
                recovery_digests,
                trusted_device: trusted_command,
                events,
                now,
            })
            .await?;
        match outcome {
            MfaEnrollmentOutcome::Activated => Ok(TotpActivation {
                recovery_codes: raw_codes,
                trusted_device_grant: trusted_public
                    .zip(trusted_token)
                    .map(|(device, token)| TrustedDeviceGrant { device, token }),
            }),
            MfaEnrollmentOutcome::Invalid => Err(second_factor_invalid()),
            MfaEnrollmentOutcome::Expired => Err(token_expired("MFA enrollment expired")),
            MfaEnrollmentOutcome::RateLimited => Err(rate_limited()),
            MfaEnrollmentOutcome::Reused => Err(AuthError::new(
                ErrorCode::TokenReused,
                "TOTP counter was already used",
                false,
            )),
        }
    }

    /// Regenerates and returns a replacement recovery-code set once.
    #[tracing::instrument(name = "sdk_auth.regenerate_recovery_codes", skip_all)]
    pub async fn regenerate_recovery_codes(
        &self,
        request: ManageMfaRequest,
    ) -> Result<Vec<SecretString>, AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        let proof = self
            .prepare_management_proof(&validated, &request.proof)
            .await?;
        let codes = generate_recovery_codes(self.config.recovery_code_count)?;
        let mut raw = Vec::with_capacity(codes.len());
        let mut digests = Vec::with_capacity(codes.len());
        for code in codes {
            let value = SecretString::new(code.expose_secret());
            let normalized = normalize_recovery_code(value.expose_secret())?;
            digests.push(digest_token_text(&normalized));
            raw.push(value);
        }
        self.store
            .replace_recovery_codes(
                request.realm_id,
                validated.user.id,
                validated.session.id,
                proof,
                digests,
                event(
                    request.realm_id,
                    validated.user.id,
                    AuthEventKind::RecoveryCodesRegenerated,
                    self.clock.now(),
                ),
            )
            .await?;
        self.clear_management_attempts_after_commit(&validated)
            .await;
        Ok(raw)
    }

    /// Disables MFA and revokes sessions, recovery codes, and trusted devices.
    #[tracing::instrument(name = "sdk_auth.disable_mfa", skip_all)]
    pub async fn disable_mfa(&self, request: ManageMfaRequest) -> Result<(), AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        let proof = self
            .prepare_management_proof(&validated, &request.proof)
            .await?;
        let now = self.clock.now();
        let disabled = self
            .store
            .disable_mfa(
                request.realm_id,
                validated.user.id,
                validated.session.id,
                proof,
                now,
                event(
                    request.realm_id,
                    validated.user.id,
                    AuthEventKind::MfaDisabled,
                    now,
                ),
            )
            .await?;
        if !disabled {
            return Err(mfa_not_enrolled());
        }
        self.clear_management_attempts_after_commit(&validated)
            .await;
        Ok(())
    }

    /// Lists trusted-device grants owned by the authenticated user.
    #[tracing::instrument(name = "sdk_auth.list_trusted_devices", skip_all)]
    pub async fn list_trusted_devices(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<Vec<TrustedDevice>, AuthError> {
        let validated = self.validate_access(realm_id, access_token).await?;
        self.store
            .list_trusted_devices(realm_id, validated.user.id)
            .await
    }

    /// Revokes one trusted-device grant owned by the authenticated user.
    #[tracing::instrument(name = "sdk_auth.revoke_trusted_device", skip_all)]
    pub async fn revoke_trusted_device(
        &self,
        request: RevokeTrustedDeviceRequest,
    ) -> Result<bool, AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        let now = self.clock.now();
        self.store
            .revoke_trusted_device(
                request.realm_id,
                validated.user.id,
                request.trusted_device_id,
                now,
                event(
                    request.realm_id,
                    validated.user.id,
                    AuthEventKind::TrustedDeviceRevoked,
                    now,
                ),
            )
            .await
    }

    /// Re-encrypts a bounded batch of factors with the active vault key and
    /// returns how many moved: call it until it returns 0.
    ///
    /// A factor that no configured key opens stays as it is and does not stop
    /// the others. When only such factors are left in the realm, the call
    /// fails with `CRYPTO_FAILURE` and names the keys they are sealed under.
    #[tracing::instrument(name = "sdk_auth.rewrap_mfa_secrets", skip_all)]
    pub async fn rewrap_mfa_secrets(
        &self,
        realm_id: RealmId,
        limit: u32,
    ) -> Result<u32, AuthError> {
        if limit == 0 || limit > 1_000 {
            return Err(AuthError::invalid_input());
        }
        let mut updated = 0_u32;
        let mut unopened = 0_u32;
        let mut unopened_keys = BTreeSet::new();
        let mut after = None;
        while updated < limit {
            let page = self
                .store
                .factors_needing_rewrap(
                    realm_id,
                    self.secret_vault.active_key_id(),
                    after,
                    limit - updated,
                )
                .await?;
            let Some(last) = page.last() else { break };
            after = Some(last.id);
            for mut factor in page {
                let previous_key = factor.sealed_seed.key_id().to_owned();
                let aad = factor_aad(factor.realm_id, factor.user_id, factor.id);
                let Ok(seed) = self.secret_vault.open(&factor.sealed_seed, &aad) else {
                    unopened += 1;
                    unopened_keys.insert(previous_key);
                    continue;
                };
                factor.sealed_seed = self.secret_vault.seal(seed.expose_secret(), &aad)?;
                factor.updated_at = self.clock.now();
                if self
                    .store
                    .update_rewrapped_factor(factor, &previous_key)
                    .await?
                {
                    updated += 1;
                }
            }
        }
        if updated == 0 && unopened > 0 {
            let keys: Vec<_> = unopened_keys.into_iter().collect();
            return Err(AuthError::with_message(
                ErrorCode::CryptoFailure,
                format!(
                    "{unopened} second factors do not open with the configured keys; sealed under {}",
                    keys.join(", ")
                ),
                false,
            ));
        }
        Ok(updated)
    }

    /// Seals every password hash of the realm with the active root key: those
    /// without a seal, unless this service requires one, and those under an
    /// older generation. A service that does not seal moves none, and fails
    /// with `Misconfigured` if one is under a generation that is not active:
    /// that key cannot be removed.
    ///
    /// It hashes no password, is safe next to running servers, and can be
    /// called again after a failure. It vouches for what is stored: a hash
    /// someone planted before it is sealed like the others.
    #[tracing::instrument(name = "sdk_auth.reseal_passwords", skip_all)]
    pub async fn reseal_passwords(
        &self,
        realm_id: RealmId,
    ) -> Result<ResealedPasswords, AuthError> {
        let mut done = ResealedPasswords::default();
        let Some(sealer) = self.password_sealer.as_deref() else {
            return Ok(done);
        };
        let prefix = sealer.active_prefix();
        let mut after = None;
        loop {
            let page = self
                .store
                .password_hashes(realm_id, after, RESEAL_PAGE)
                .await?;
            let Some((last, _)) = page.last() else {
                return Ok(done);
            };
            after = Some(*last);
            for (user_id, stored) in page {
                if prefix
                    .as_ref()
                    .is_some_and(|prefix| stored.starts_with(prefix))
                {
                    continue;
                }
                let sealed = PasswordSealer::is_sealed(&stored);
                if !sealer.seals() {
                    if sealed {
                        return Err(AuthError::new(
                            ErrorCode::Misconfigured,
                            "passwords are sealed under a root key that is not active, and this service does not seal: activate the root key and set SDK_AUTH_PASSWORD_SEAL",
                            false,
                        ));
                    }
                    continue;
                }
                let Some(opened) = sealer.open(realm_id, user_id, &stored) else {
                    if sealed || stored.is_empty() {
                        tracing::warn!(%user_id, "no root key in use opens the password of this account");
                        done.unopened += 1;
                    } else {
                        done.unsealed += 1;
                    }
                    continue;
                };
                let phc = opened.phc.expose_secret().to_owned();
                // A password changed meanwhile was sealed by who changed it.
                let moved = self
                    .store
                    .rehash_password(crate::RehashPassword {
                        realm_id,
                        user_id,
                        expected_password_hash: stored,
                        new_password_hash: sealer.seal(realm_id, user_id, phc)?,
                        now: self.clock.now(),
                    })
                    .await?;
                done.moved += u64::from(moved);
            }
        }
    }

    /// Identifier of the vault key that seals now.
    #[must_use]
    pub fn active_vault_key_id(&self) -> &str {
        self.secret_vault.active_key_id()
    }

    /// Rotates a single-use refresh token and detects replay.
    #[tracing::instrument(name = "sdk_auth.refresh", skip_all)]
    pub async fn refresh(&self, request: RefreshRequest) -> Result<Authentication, AuthError> {
        if request.refresh_token.is_empty() {
            return Err(AuthError::new(
                ErrorCode::TokenInvalid,
                "refresh token is invalid",
                false,
            ));
        }
        let now = self.clock.now();
        let access_token = self.token_generator.generate()?;
        let refresh_token = self.token_generator.generate()?;
        let access = AccessTokenRecord {
            digest: digest_token(&access_token),
            expires_at: now + self.config.access_token_ttl,
        };
        let rotation = self
            .store
            .rotate_refresh(RotateRefresh {
                realm_id: request.realm_id,
                presented: digest_token_text(&request.refresh_token),
                replacement: digest_token(&refresh_token),
                access: access.clone(),
                check: self.session_check(now),
                reuse_grace: self.config.refresh_reuse_grace,
                reuse_event: event(
                    request.realm_id,
                    UserId::from_uuid(uuid_nil()),
                    AuthEventKind::RefreshTokenReuseDetected,
                    now,
                ),
            })
            .await?;
        let AccessValidation { session, user } = match rotation {
            RefreshRotation::Rotated(validation) => *validation,
            RefreshRotation::Reused => {
                self.raise(SecuritySignal::RefreshTokenReuse);
                return Err(AuthError::new(
                    ErrorCode::TokenReused,
                    "refresh token is invalid",
                    false,
                ));
            }
            RefreshRotation::Invalid => {
                return Err(AuthError::new(
                    ErrorCode::TokenInvalid,
                    "refresh token is invalid",
                    false,
                ));
            }
            RefreshRotation::Expired => return Err(token_expired("refresh token expired")),
            RefreshRotation::Revoked => {
                return Err(AuthError::new(
                    ErrorCode::SessionRevoked,
                    "session is revoked",
                    false,
                ));
            }
        };
        if let Some(floor) = self.config.session_issued_after
            && session.created_at < floor
        {
            let _revoked = self
                .store
                .revoke_session(
                    request.realm_id,
                    session.user_id,
                    session.id,
                    now,
                    AuditRecord::succeeded_system_action(
                        request.realm_id,
                        session.user_id,
                        AuthEventKind::SessionRevoked,
                        now,
                    ),
                )
                .await?;
            return Err(AuthError::new(
                ErrorCode::SessionRevoked,
                "session is revoked",
                false,
            ));
        }
        Ok(Authentication {
            user,
            tokens: TokenPair {
                access_token,
                refresh_token,
                access_expires_at: access.expires_at.min(session.expires_at),
                session_expires_at: session.expires_at,
            },
            session,
            trusted_device_grant: None,
        })
    }

    /// Validates an access token and resolves its user within one realm.
    #[tracing::instrument(name = "sdk_auth.validate_access", skip_all)]
    pub async fn validate_access(
        &self,
        realm_id: RealmId,
        token: &SecretString,
    ) -> Result<AccessValidation, AuthError> {
        if token.is_empty() {
            return Err(AuthError::new(
                ErrorCode::TokenInvalid,
                "access token is invalid",
                false,
            ));
        }
        let validation = self
            .store
            .authenticate_access(
                realm_id,
                digest_token_text(token),
                self.session_check(self.clock.now()),
            )
            .await?
            .ok_or_else(|| {
                AuthError::new(ErrorCode::TokenInvalid, "access token is invalid", false)
            })?;
        let session = &validation.session;
        if let Some(floor) = self.config.session_issued_after
            && session.created_at < floor
        {
            return Err(AuthError::new(
                ErrorCode::SessionRevoked,
                "session is revoked",
                false,
            ));
        }
        Ok(validation)
    }

    /// Deletes rows no request can use any more: sessions that ended more
    /// than `retention` ago with their tokens, expired tokens and challenges,
    /// and idle attempt counters. Removes at most `limit` rows per table;
    /// call again while the report is not empty. `retention` must cover the
    /// longest attempt window plus its lockout, and at least one hour.
    #[tracing::instrument(name = "sdk_auth.purge_expired", skip_all)]
    pub async fn purge_expired(
        &self,
        retention: Duration,
        limit: u32,
    ) -> Result<PurgeReport, AuthError> {
        if limit == 0 || limit > 10_000 || retention < self.minimum_purge_retention() {
            return Err(AuthError::invalid_input());
        }
        // The count of wrong passwords in a row outlives every other counter.
        let attempts = match self.config.max_consecutive_failures {
            Some(_) => retention.max(STREAK_WINDOW),
            None => retention,
        };
        let now = self.clock.now();
        self.store
            .purge_expired(PurgeExpired {
                before: now - retention,
                attempts_before: now - attempts,
                limit,
            })
            .await
    }

    /// The shortest retention [`Self::purge_expired`] takes: the longest
    /// attempt window plus its lockout. The count of
    /// `max_consecutive_failures` is kept for its own 30 days whatever the
    /// retention.
    #[must_use]
    pub fn minimum_purge_retention(&self) -> Duration {
        [
            self.config.login_attempts,
            self.config.network_attempts,
            self.config.account_attempts,
            self.config.second_factor_attempts,
            self.config.delivery_attempts,
            self.config.signup_network_attempts,
        ]
        .iter()
        .map(|policy| policy.window + policy.lockout)
        .fold(Duration::hours(1), Duration::max)
    }

    /// Idle and last-seen rules for a bearer check at `now`.
    fn session_check(&self, now: DateTime<Utc>) -> SessionCheck {
        SessionCheck {
            now,
            idle_cutoff: self.config.session_idle_timeout.map(|idle| now - idle),
            touch_before: now - self.config.session_touch_interval,
        }
    }

    /// Revokes the session associated with an access token.
    ///
    /// An access token that expired, or whose session went idle, still ends
    /// its session: a client that logs out late must not leave a live refresh
    /// token behind. An unknown token, one of another realm, or one whose
    /// session is already revoked or over stays `TOKEN_INVALID` and changes
    /// nothing.
    #[tracing::instrument(name = "sdk_auth.logout", skip_all)]
    pub async fn logout(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<(), AuthError> {
        let (user_id, session_id) = match self.validate_access(realm_id, access_token).await {
            Ok(validated) => (validated.user.id, validated.session.id),
            Err(error) if error.code() == ErrorCode::TokenInvalid && !access_token.is_empty() => {
                self.store
                    .find_access_session(
                        realm_id,
                        digest_token_text(access_token),
                        self.clock.now(),
                    )
                    .await?
                    .ok_or(error)?
            }
            Err(error) => return Err(error),
        };
        let now = self.clock.now();
        let _revoked = self
            .store
            .revoke_session(
                realm_id,
                user_id,
                session_id,
                now,
                AuditRecord::succeeded_user_action(
                    realm_id,
                    user_id,
                    AuthEventKind::SessionRevoked,
                    now,
                )
                .published(),
            )
            .await?;
        Ok(())
    }

    /// Lists sessions owned by the authenticated user.
    #[tracing::instrument(name = "sdk_auth.list_sessions", skip_all)]
    pub async fn list_sessions(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<Vec<Session>, AuthError> {
        let validated = self.validate_access(realm_id, access_token).await?;
        self.store.list_sessions(realm_id, validated.user.id).await
    }

    /// Revokes a selected session only when it belongs to the authenticated user.
    #[tracing::instrument(name = "sdk_auth.revoke_session", skip_all)]
    pub async fn revoke_session(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
        session_id: SessionId,
    ) -> Result<bool, AuthError> {
        let validated = self.validate_access(realm_id, access_token).await?;
        let now = self.clock.now();
        self.store
            .revoke_session(
                realm_id,
                validated.user.id,
                session_id,
                now,
                AuditRecord::succeeded_user_action(
                    realm_id,
                    validated.user.id,
                    AuthEventKind::SessionRevoked,
                    now,
                )
                .published(),
            )
            .await
    }

    /// Revokes all sessions owned by the authenticated user.
    #[tracing::instrument(name = "sdk_auth.revoke_all_sessions", skip_all)]
    pub async fn revoke_all_sessions(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<u64, AuthError> {
        let validated = self.validate_access(realm_id, access_token).await?;
        let now = self.clock.now();
        self.store
            .revoke_all_sessions(
                realm_id,
                validated.user.id,
                None,
                now,
                AuditRecord::succeeded_user_action(
                    realm_id,
                    validated.user.id,
                    AuthEventKind::SessionsRevoked,
                    now,
                )
                .published(),
            )
            .await
    }

    /// Revokes every other session of the account and keeps the current one.
    #[tracing::instrument(name = "sdk_auth.revoke_other_sessions", skip_all)]
    pub async fn revoke_other_sessions(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<u64, AuthError> {
        let validated = self.validate_access(realm_id, access_token).await?;
        let now = self.clock.now();
        self.store
            .revoke_all_sessions(
                realm_id,
                validated.user.id,
                Some(validated.session.id),
                now,
                AuditRecord::succeeded_user_action(
                    realm_id,
                    validated.user.id,
                    AuthEventKind::SessionsRevoked,
                    now,
                )
                .published(),
            )
            .await
    }

    /// Reads whether an account is disabled or scheduled for deletion.
    /// Trusted administrative code only.
    pub async fn account_status(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<AccountStatus>, AuthError> {
        self.store.account_status(realm_id, user_id).await
    }

    /// Blocks an account: revokes its sessions, trusted devices and pending
    /// challenges, and refuses every sign-in until [`Self::enable_account`].
    /// Credentials are kept. Trusted administrative code only; returns false
    /// for an unknown account.
    #[tracing::instrument(name = "sdk_auth.disable_account", skip_all)]
    pub async fn disable_account(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<bool, AuthError> {
        let now = self.clock.now();
        self.store
            .disable_account(DisableAccount {
                realm_id,
                user_id,
                session_id: None,
                at: now,
                delete_after: None,
                restore: None,
                event: event(realm_id, user_id, AuthEventKind::AccountDisabled, now),
            })
            .await
    }

    /// Lifts a block or cancels a scheduled deletion. Trusted administrative
    /// code only; returns false when the account is not disabled. Either way
    /// it starts the count of wrong passwords in a row again.
    #[tracing::instrument(name = "sdk_auth.enable_account", skip_all)]
    pub async fn enable_account(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<bool, AuthError> {
        let now = self.clock.now();
        let enabled = self
            .store
            .enable_account(EnableAccount {
                realm_id,
                user_id,
                at: now,
                event: event(realm_id, user_id, AuthEventKind::AccountEnabled, now),
            })
            .await?;
        self.end_password_streak_of(realm_id, user_id).await?;
        Ok(enabled)
    }

    /// Disables the account now and deletes it after
    /// `account_deletion_grace`. Requires fresh proof. Returns the restore
    /// link the host must send to the account address.
    #[tracing::instrument(name = "sdk_auth.request_account_deletion", skip_all)]
    pub async fn request_account_deletion(
        &self,
        request: crate::AccountDeletionRequest,
    ) -> Result<crate::ScheduledAccountDeletion, AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        self.verify_authenticator_management(&validated, &request.proof, &self.config)
            .await?;
        let now = self.clock.now();
        let delete_at = now + self.config.account_deletion_grace;
        let token = self.token_generator.generate()?;
        let disabled = self
            .store
            .disable_account(DisableAccount {
                realm_id: request.realm_id,
                user_id: validated.user.id,
                session_id: Some(validated.session.id),
                at: now,
                delete_after: Some(delete_at),
                restore: Some((digest_token(&token), delete_at)),
                event: event(
                    request.realm_id,
                    validated.user.id,
                    AuthEventKind::AccountDisabled,
                    now,
                ),
            })
            .await?;
        if !disabled {
            return Err(AuthError::invalid_credentials());
        }
        Ok(crate::ScheduledAccountDeletion {
            delete_at,
            restore: ChallengeDispatch {
                recipient_email: validated.user.email.as_str().to_owned(),
                token,
                expires_at: delete_at,
            },
        })
    }

    /// Undoes a self-service deletion with the emailed restore token. A
    /// restore token never lifts an administrator's block.
    #[tracing::instrument(name = "sdk_auth.restore_account", skip_all)]
    pub async fn restore_account(
        &self,
        realm_id: RealmId,
        restore_token: &SecretString,
    ) -> Result<(), AuthError> {
        let now = self.clock.now();
        let outcome = self
            .store
            .restore_account(
                realm_id,
                digest_token_text(restore_token),
                now,
                event(
                    realm_id,
                    UserId::from_uuid(uuid_nil()),
                    AuthEventKind::AccountEnabled,
                    now,
                ),
            )
            .await?;
        one_time_result(outcome)
    }

    /// Deletes up to `limit` accounts whose grace period ended, with
    /// everything that belongs to them, and clears the personal data in
    /// their audit and outbox rows. Trusted maintenance code only; returns
    /// how many were deleted.
    #[tracing::instrument(name = "sdk_auth.purge_deleted_accounts", skip_all)]
    pub async fn purge_deleted_accounts(&self, limit: u32) -> Result<u32, AuthError> {
        if limit == 0 || limit > 1_000 {
            return Err(AuthError::invalid_input());
        }
        let now = self.clock.now();
        let mut deleted = 0_u32;
        for (realm_id, user_id) in self.store.due_account_deletions(now, limit).await? {
            // The count is kept under the address, so it goes with the account.
            self.end_password_streak_of(realm_id, user_id).await?;
            let removed = self
                .store
                .delete_account(DeleteAccount {
                    realm_id,
                    user_id,
                    now,
                    event: event(realm_id, user_id, AuthEventKind::AccountDeleted, now),
                })
                .await?;
            if removed {
                deleted = deleted.saturating_add(1);
            }
        }
        Ok(deleted)
    }

    /// Starts moving the account to a new address. Requires fresh proof.
    /// Returns the confirmation the host must send to the new address, or
    /// `None` when another account already uses it (send nothing then: the
    /// response must not reveal it).
    #[tracing::instrument(name = "sdk_auth.request_email_change", skip_all)]
    pub async fn request_email_change(
        &self,
        request: crate::RequestEmailChangeRequest,
    ) -> Result<Option<ChallengeDispatch>, AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        let new_email = EmailAddress::parse(request.new_email)?;
        if new_email.normalized() == validated.user.email.normalized() {
            return Err(AuthError::invalid_input());
        }
        self.verify_authenticator_management(&validated, &request.proof, &self.config)
            .await?;
        self.throttle_delivery(request.realm_id, "email-change", new_email.normalized())
            .await?;
        if self
            .store
            .find_user_by_email(request.realm_id, new_email.normalized())
            .await?
            .is_some()
        {
            return Ok(None);
        }
        let now = self.clock.now();
        let token = self.token_generator.generate()?;
        let expires_at = now + self.config.email_change_ttl;
        self.store
            .replace_email_change(
                request.realm_id,
                validated.session.id,
                EmailChangeChallenge {
                    digest: digest_token(&token),
                    user_id: validated.user.id,
                    kind: EmailChangeKind::Confirm,
                    old_email: validated.user.email.clone(),
                    new_email: new_email.clone(),
                    expires_at,
                },
                event(
                    request.realm_id,
                    validated.user.id,
                    AuthEventKind::EmailChangeRequested,
                    now,
                ),
            )
            .await?;
        Ok(Some(ChallengeDispatch {
            recipient_email: new_email.as_str().to_owned(),
            token,
            expires_at,
        }))
    }

    /// Completes an email change with the token sent to the new address.
    /// Revokes every session. Returns the undo link the host must send to
    /// the previous address.
    #[tracing::instrument(name = "sdk_auth.confirm_email_change", skip_all)]
    pub async fn confirm_email_change(
        &self,
        realm_id: RealmId,
        token: &SecretString,
    ) -> Result<crate::EmailChangeConfirmation, AuthError> {
        let now = self.clock.now();
        let revert_token = self.token_generator.generate()?;
        let revert_expires = now + self.config.email_change_revert_ttl;
        let outcome = self
            .store
            .complete_email_change(CompleteEmailChange {
                realm_id,
                digest: digest_token_text(token),
                kind: EmailChangeKind::Confirm,
                now,
                revert: Some((digest_token(&revert_token), revert_expires)),
                event: event(
                    realm_id,
                    UserId::from_uuid(uuid_nil()),
                    AuthEventKind::EmailChanged,
                    now,
                ),
            })
            .await?;
        match outcome {
            EmailChangeOutcome::Changed {
                user,
                previous_email,
            } => {
                self.end_password_streak(realm_id, &user.email).await;
                self.end_password_streak(realm_id, &previous_email).await;
                Ok(crate::EmailChangeConfirmation {
                    user,
                    revert: ChallengeDispatch {
                        recipient_email: previous_email.as_str().to_owned(),
                        token: revert_token,
                        expires_at: revert_expires,
                    },
                })
            }
            EmailChangeOutcome::Invalid => Err(email_change_invalid()),
            EmailChangeOutcome::AddressTaken => Err(AuthError::new(
                ErrorCode::Conflict,
                "the address is already in use",
                false,
            )),
        }
    }

    /// Undoes an email change with the link sent to the previous address.
    /// Revokes every session and trusted device; the owner should reset the
    /// password next.
    #[tracing::instrument(name = "sdk_auth.revert_email_change", skip_all)]
    pub async fn revert_email_change(
        &self,
        realm_id: RealmId,
        token: &SecretString,
    ) -> Result<User, AuthError> {
        let now = self.clock.now();
        let outcome = self
            .store
            .complete_email_change(CompleteEmailChange {
                realm_id,
                digest: digest_token_text(token),
                kind: EmailChangeKind::Revert,
                now,
                revert: None,
                event: event(
                    realm_id,
                    UserId::from_uuid(uuid_nil()),
                    AuthEventKind::EmailChangeReverted,
                    now,
                ),
            })
            .await?;
        match outcome {
            EmailChangeOutcome::Changed { user, .. } => {
                self.end_password_streak(realm_id, &user.email).await;
                Ok(user)
            }
            EmailChangeOutcome::Invalid => Err(email_change_invalid()),
            EmailChangeOutcome::AddressTaken => Err(AuthError::new(
                ErrorCode::Conflict,
                "the address is already in use",
                false,
            )),
        }
    }

    /// Sets the first local password of an account that has none (for
    /// example, one created by social sign-in). Requires fresh proof.
    #[tracing::instrument(name = "sdk_auth.set_password", skip_all)]
    pub async fn set_password(&self, request: crate::SetPasswordRequest) -> Result<(), AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        self.check_new_password(Some(validated.user.email.as_str()), &request.new_password)?;
        self.verify_authenticator_management(&validated, &request.proof, &self.config)
            .await?;
        // After the proof: a caller who cannot prove anything gets no lookup.
        let holder = format!("user:{}", validated.user.id);
        self.check_breach(&request.new_password, Some(&holder))
            .await?;
        let now = self.clock.now();
        let password_hash = self.hash_password(&request.new_password).await?;
        let set = self
            .store
            .set_initial_password(SetInitialPassword {
                realm_id: request.realm_id,
                user_id: validated.user.id,
                session_id: validated.session.id,
                password_hash: self.seal_password(
                    request.realm_id,
                    validated.user.id,
                    password_hash,
                )?,
                at: now,
                event: event(
                    request.realm_id,
                    validated.user.id,
                    AuthEventKind::PasswordSet,
                    now,
                ),
            })
            .await?;
        if set {
            self.end_password_streak(request.realm_id, &validated.user.email)
                .await;
            Ok(())
        } else {
            Err(AuthError::new(
                ErrorCode::Conflict,
                "the account already has a password",
                false,
            ))
        }
    }

    /// Creates a new email verification challenge for an existing account.
    #[tracing::instrument(name = "sdk_auth.request_email_verification", skip_all)]
    pub async fn request_email_verification(
        &self,
        realm_id: RealmId,
        email: String,
    ) -> Result<Option<ChallengeDispatch>, AuthError> {
        let email = EmailAddress::parse(email)?;
        self.throttle_delivery(realm_id, "verify", email.normalized())
            .await?;
        let Some(stored) = self
            .store
            .find_user_by_email(realm_id, email.normalized())
            .await?
        else {
            return Ok(None);
        };
        if stored.user.email_verified {
            return Ok(None);
        }
        let recipient_email = stored.user.email.as_str().to_owned();
        self.issue_challenge(
            realm_id,
            stored.user.id,
            ChallengeKind::EmailVerification,
            self.config.email_verification_ttl,
            AuthEventKind::EmailVerificationRequested,
            recipient_email,
        )
        .await
        .map(Some)
    }

    /// Consumes a single-use email verification token.
    #[tracing::instrument(name = "sdk_auth.verify_email", skip_all)]
    pub async fn verify_email(
        &self,
        realm_id: RealmId,
        token: &SecretString,
    ) -> Result<(), AuthError> {
        let now = self.clock.now();
        let outcome = self
            .store
            .consume_email_verification(
                realm_id,
                digest_token_text(token),
                now,
                AuditRecord::succeeded_system_action(
                    realm_id,
                    UserId::from_uuid(uuid_nil()),
                    AuthEventKind::EmailVerified,
                    now,
                ),
            )
            .await?;
        // The link is spent, so a failure here must not look like a bad link.
        if let OneTimeOutcome::Consumed(user_id) = &outcome
            && let Err(error) = self.end_password_streak_of(realm_id, *user_id).await
        {
            tracing::warn!(code = ?error.code(), "the count of wrong passwords was not cleared");
        }
        one_time_result(outcome)
    }

    /// Creates a password reset challenge without revealing account existence.
    #[tracing::instrument(name = "sdk_auth.request_password_reset", skip_all)]
    pub async fn request_password_reset(
        &self,
        realm_id: RealmId,
        email: String,
    ) -> Result<Option<ChallengeDispatch>, AuthError> {
        let email = EmailAddress::parse(email)?;
        self.throttle_delivery(realm_id, "reset", email.normalized())
            .await?;
        let Some(stored) = self
            .store
            .find_user_by_email(realm_id, email.normalized())
            .await?
        else {
            return Ok(None);
        };
        self.issue_password_reset(realm_id, &stored).await.map(Some)
    }

    /// A reset link for the account behind a pending second-factor sign-in
    /// whose password was found breached after it was typed, for the host to
    /// send instead of a session. The address is read from the account, so
    /// the browser's sign-in state never holds it.
    ///
    /// `None`, issuing nothing, unless the challenge is active, the policy is
    /// `require_change` and its password is marked compromised: this never
    /// sends a reset link for any other reason. The link spends the same
    /// per-address budget as any other reset request. The challenge is not
    /// consumed; the reset closes it.
    ///
    /// # Errors
    ///
    /// `RATE_LIMITED` past the address's reset budget, and
    /// `DEPENDENCY_UNAVAILABLE` when the marks cannot be read.
    #[tracing::instrument(name = "sdk_auth.request_password_reset_for_challenge", skip_all)]
    pub async fn request_password_reset_for_challenge(
        &self,
        realm_id: RealmId,
        challenge_token: &SecretString,
    ) -> Result<Option<ChallengeDispatch>, AuthError> {
        let Some(stage) = &self.login_breach else {
            return Ok(None);
        };
        if challenge_token.is_empty() {
            return Ok(None);
        }
        let now = self.clock.now();
        let MfaChallengeLookup::Active {
            challenge,
            password_revision,
            ..
        } = self
            .store
            .load_mfa_login_challenge(realm_id, digest_token_text(challenge_token), now)
            .await?
        else {
            return Ok(None);
        };
        let key = BreachMarkKey {
            realm_id,
            user_id: challenge.user_id,
            revision: password_revision,
        };
        if !stage.refuses(ProofStage::SecondFactor, key, now).await? {
            return Ok(None);
        }
        let Some(stored) = self
            .store
            .find_user_by_id(realm_id, challenge.user_id)
            .await?
        else {
            return Ok(None);
        };
        self.throttle_delivery(realm_id, "reset", stored.user.email.normalized())
            .await?;
        self.issue_password_reset(realm_id, &stored).await.map(Some)
    }

    /// Issues a reset challenge to the account's stored address. The caller
    /// spends the delivery budget first.
    async fn issue_password_reset(
        &self,
        realm_id: RealmId,
        stored: &crate::StoredUser,
    ) -> Result<ChallengeDispatch, AuthError> {
        self.issue_challenge(
            realm_id,
            stored.user.id,
            ChallengeKind::PasswordReset,
            self.config.password_reset_ttl,
            AuthEventKind::PasswordResetRequested,
            stored.user.email.as_str().to_owned(),
        )
        .await
    }

    /// Checks fresh owner proof and reads the account, its sessions and its
    /// trusted devices for a data export.
    pub(crate) async fn export_base(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
        proof: &crate::AuthenticatorManagementProof,
    ) -> Result<
        (
            crate::ExportedAccount,
            Vec<Session>,
            Vec<TrustedDevice>,
            DateTime<Utc>,
        ),
        AuthError,
    > {
        let validated = self.validate_access(realm_id, access_token).await?;
        self.verify_authenticator_management(&validated, proof, &self.config)
            .await?;
        let user_id = validated.user.id;
        let stored = self
            .store
            .find_user_by_id(realm_id, user_id)
            .await?
            .ok_or_else(AuthError::invalid_credentials)?;
        let mfa_enabled = self
            .store
            .find_totp_factor(realm_id, user_id)
            .await?
            .is_some();
        let account = crate::ExportedAccount {
            id: user_id.to_string(),
            email: stored.user.email.as_str().to_owned(),
            email_verified: stored.user.email_verified,
            has_password: stored.password_hash.is_some(),
            mfa_enabled,
            created_at: stored.user.created_at,
            updated_at: stored.user.updated_at,
        };
        let sessions = self.store.list_sessions(realm_id, user_id).await?;
        let devices = self.store.list_trusted_devices(realm_id, user_id).await?;
        Ok((account, sessions, devices, self.clock.now()))
    }

    /// Returns actual account capabilities, never inferred from session assurance.
    #[tracing::instrument(name = "sdk_auth.account_security", skip_all)]
    pub async fn account_security(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
    ) -> Result<crate::AccountSecurityState, AuthError> {
        let validated = self.validate_access(realm_id, access_token).await?;
        let stored = self
            .store
            .find_user_by_id(realm_id, validated.user.id)
            .await?
            .ok_or_else(AuthError::invalid_credentials)?;
        Ok(crate::AccountSecurityState {
            email_verified: stored.user.email_verified,
            has_password: stored.password_hash.is_some(),
            mfa_enabled: self
                .store
                .find_totp_factor(realm_id, validated.user.id)
                .await?
                .is_some(),
        })
    }

    /// Replaces a password after fresh proof and invalidates existing sessions.
    #[tracing::instrument(name = "sdk_auth.change_password", skip_all)]
    pub async fn change_password(
        &self,
        request: crate::ChangePasswordRequest,
    ) -> Result<(), AuthError> {
        let validated = self
            .validate_access(request.realm_id, &request.access_token)
            .await?;
        self.check_new_password(Some(validated.user.email.as_str()), &request.new_password)?;
        // The source is asked only after the current password and the second
        // factor are proven: `reauth:{user}` limits the wrong guesses first.
        let expected_revision = self
            .verify_current_password(&validated, &request.current_password)
            .await?;
        let factor = self
            .store
            .find_totp_factor(request.realm_id, validated.user.id)
            .await?;
        match (factor.is_some(), request.second_factor.as_ref()) {
            (true, Some(proof)) => {
                self.verify_management_second_factor(&validated, proof)
                    .await?
            }
            (true, None) => return Err(second_factor_invalid()),
            (false, Some(_)) => return Err(AuthError::invalid_input()),
            (false, None) => {}
        }
        let holder = format!("user:{}", validated.user.id);
        self.check_breach(&request.new_password, Some(&holder))
            .await?;
        let now = self.clock.now();
        let new_password_hash = self.hash_password(&request.new_password).await?;
        let changed = self
            .store
            .change_password(crate::ChangePassword {
                realm_id: request.realm_id,
                user_id: validated.user.id,
                session_id: validated.session.id,
                expected_revision,
                expected_factor_id: factor.map(|factor| factor.id),
                new_password_hash: self.seal_password(
                    request.realm_id,
                    validated.user.id,
                    new_password_hash,
                )?,
                now,
                event: event(
                    request.realm_id,
                    validated.user.id,
                    AuthEventKind::PasswordChanged,
                    now,
                ),
            })
            .await?;
        if !changed {
            return Err(AuthError::invalid_credentials());
        }
        self.end_password_streak(request.realm_id, &validated.user.email)
            .await;
        Ok(())
    }

    /// Changes a password, closes pending MFA, revokes access, and preserves active MFA.
    ///
    /// The order is fixed: the rules that only look at the password, then
    /// the token, then the account's email, then the breach source, then the
    /// reset. A refusal before the token cannot tell whether the token is
    /// valid; the email check runs only for a live token and leaves it
    /// usable. The breach source runs for any token, so a breached password
    /// gets the same answer with a live and an unknown one. Routes that check
    /// a reset code before calling here rely on the same order.
    ///
    /// A network that sends a fingerprint spends `reset:net:{network}` of
    /// `AuthConfig::signup_network_attempts` for every call, whatever the
    /// token, before the breach source and the hash are asked; without a
    /// fingerprint there is no per-network limit.
    #[tracing::instrument(name = "sdk_auth.reset_password", skip_all)]
    pub async fn reset_password(&self, request: ResetPasswordRequest) -> Result<(), AuthError> {
        self.check_new_password(None, &request.new_password)?;
        let device = self.validate_external_device(request.device)?;
        let now = self.clock.now();
        let network = device
            .network_hash
            .as_deref()
            .map(|network| format!("reset:net:{network}"));
        let keys: Vec<AttemptKey<'_>> = network
            .iter()
            .map(|subject| AttemptKey {
                subject,
                policy: self.config.signup_network_attempts,
            })
            .collect();
        if !keys.is_empty() {
            let decision = self.record_keys(request.realm_id, &keys, now).await?;
            if matches!(decision, AttemptDecision::BlockedUntil(_)) {
                return Err(rate_limited());
            }
        }
        let digest = digest_token_text(&request.reset_token);
        let owner = self
            .store
            .find_password_reset_owner(request.realm_id, digest, now)
            .await?;
        // A token whose account is gone has no email to check; the reset
        // below decides on it.
        let email = match owner {
            Some(owner) => self.store.find_user_by_id(request.realm_id, owner).await?,
            None => None,
        }
        .map(|stored| stored.user.email);
        if let Some(email) = &email {
            self.check_new_password(Some(email.as_str()), &request.new_password)?;
        }
        // A source that could not answer, or a lookup refused as busy, checked
        // nothing, so the attempt is released, as for sign-up.
        let holder = device
            .network_hash
            .as_deref()
            .map(|network| format!("net:{network}"));
        let breach = self
            .check_breach(&request.new_password, holder.as_deref())
            .await;
        if let Err(error) = &breach
            && (error.is_breach_check_unavailable() || error.code() == ErrorCode::PoolExhausted)
            && let Err(release) = self.release_keys(request.realm_id, &keys, now).await
        {
            tracing::warn!(code = ?release.code(), "attempt release failed after a breach outage");
        }
        breach?;
        let hashed = self.hash_password(&request.new_password).await;
        let hash = self
            .unless_hashing_busy(request.realm_id, &keys, now, hashed)
            .await?;
        // Without an owner the token is not live, so the reset refuses it. A
        // seal for nobody keeps it that way: no account could open it.
        let hash = self.seal_password(
            request.realm_id,
            owner.unwrap_or_else(|| UserId::from_uuid(uuid_nil())),
            hash,
        )?;
        let outcome = self
            .store
            .reset_password(
                request.realm_id,
                digest,
                hash,
                now,
                event(
                    request.realm_id,
                    UserId::from_uuid(uuid_nil()),
                    AuthEventKind::PasswordChanged,
                    now,
                ),
            )
            .await?;
        one_time_result(outcome)?;
        if let Some(email) = &email {
            self.end_password_streak(request.realm_id, email).await;
        }
        Ok(())
    }

    /// Returns pending secret-free security and delivery events.
    #[tracing::instrument(name = "sdk_auth.pending_events", skip_all)]
    pub async fn pending_events(&self, limit: u32) -> Result<Vec<AuthEvent>, AuthError> {
        if limit == 0 || limit > 1_000 {
            return Err(AuthError::invalid_input());
        }
        self.store.pending_events(limit).await
    }

    /// Acknowledges one durable event idempotently.
    #[tracing::instrument(name = "sdk_auth.acknowledge_event", skip_all)]
    pub async fn acknowledge_event(&self, event_id: EventId) -> Result<bool, AuthError> {
        self.store
            .acknowledge_event(event_id, self.clock.now())
            .await
    }

    async fn create_pending_enrollment(
        &self,
        user: User,
        issuer: String,
        replacing: bool,
    ) -> Result<TotpEnrollment, AuthError> {
        let material = generate_totp_enrollment(&issuer, user.email.as_str())?;
        let now = self.clock.now();
        let id = MfaEnrollmentId::new();
        let expires_at = now + self.config.mfa_enrollment_ttl;
        let sealed_seed = self.secret_vault.seal(
            material.seed.expose_secret(),
            &enrollment_aad(user.realm_id, user.id, id),
        )?;
        self.store
            .replace_totp_enrollment(PendingTotpEnrollment {
                id,
                realm_id: user.realm_id,
                user_id: user.id,
                sealed_seed,
                replacing,
                attempts: 0,
                max_attempts: self.config.max_mfa_attempts,
                expires_at,
                created_at: now,
            })
            .await?;
        Ok(TotpEnrollment {
            id,
            base32_secret: material.base32_secret,
            provisioning_uri: material.provisioning_uri,
            expires_at,
        })
    }

    /// Returns the revision of the password that was proven.
    async fn verify_current_password(
        &self,
        validated: &AccessValidation,
        password: &SecretString,
    ) -> Result<u64, AuthError> {
        let realm_id = validated.user.realm_id;
        let subject = format!("reauth:{}", validated.user.id);
        // One session's wrong passwords in a row. A stolen session runs out
        // of guesses without stopping the owner's, and a reset ends it.
        let streak = format!("pw:reauth-streak:{}", validated.session.id);
        let now = self.clock.now();
        let mut keys = vec![AttemptKey {
            subject: &subject,
            policy: self.config.login_attempts,
        }];
        keys.extend(
            self.config
                .max_consecutive_failures
                .map(|limit| AttemptKey {
                    subject: &streak,
                    policy: streak_policy(limit),
                }),
        );
        let decision = self.record_keys(realm_id, &keys, now).await?;
        if let AttemptDecision::BlockedUntil(until) = decision {
            return Err(self.password_block(until, now));
        }
        // The hash and its revision come from one read, as at the sign-in:
        // the revision names the password the breach marks are about.
        let stored = self
            .store
            .find_password_user_by_email(realm_id, validated.user.email.normalized())
            .await?
            .filter(|stored| stored.stored.user.id == validated.user.id)
            .ok_or_else(AuthError::invalid_credentials)?;
        let revision = stored.revision;
        let opened = stored
            .stored
            .password_hash
            .and_then(|hash| self.open_password(realm_id, validated.user.id, &hash));
        let Some(opened) = opened else {
            let checked = self.fake_verify_password(password).await;
            self.unless_hashing_busy(realm_id, &keys, now, checked)
                .await?;
            return Err(AuthError::invalid_credentials());
        };
        let phc = opened.phc.expose_secret();
        let checked = self.verify_password(password, phc).await;
        if !self
            .unless_hashing_busy(realm_id, &keys, now, checked)
            .await?
        {
            return Err(AuthError::invalid_credentials());
        }
        for key in &keys {
            self.clear_attempts(realm_id, key.subject).await?;
        }
        // A right password that is marked compromised proves nothing under
        // `require_change`: whoever holds it and a live session could take
        // the account by changing its password or its address. Only a reset
        // replaces it. The refusal changes nothing: no session ends, no mail
        // goes out, and the second factor that follows is not spent. Without
        // a mark the password is queued for a lookup, as at the sign-in.
        if let Some(stage) = &self.login_breach {
            let key = BreachMarkKey {
                realm_id,
                user_id: validated.user.id,
                revision,
            };
            if stage
                .must_change(ProofStage::Reauth, key, password, now)
                .await?
            {
                return Err(AuthError::password_change_required());
            }
        }
        Ok(revision)
    }

    /// Under `require_change`: refuses a session opened with the account's
    /// password and a second factor once that password is marked
    /// compromised. A session proves nothing more than the password it came
    /// from.
    async fn refuse_compromised_session(
        &self,
        validated: &AccessValidation,
    ) -> Result<(), AuthError> {
        let Some(stage) = &self.login_breach else {
            return Ok(());
        };
        if stage.policy != crate::CompromisedPasswordPolicy::RequireChange {
            return Ok(());
        }
        let realm_id = validated.user.realm_id;
        let stored = self
            .store
            .find_password_user_by_email(realm_id, validated.user.email.normalized())
            .await?
            .filter(|stored| stored.stored.user.id == validated.user.id)
            .ok_or_else(AuthError::invalid_credentials)?;
        if stored.stored.password_hash.is_none() {
            return Ok(());
        }
        let key = BreachMarkKey {
            realm_id,
            user_id: validated.user.id,
            revision: stored.revision,
        };
        if stage
            .refuses(ProofStage::Reauth, key, self.clock.now())
            .await?
        {
            return Err(AuthError::password_change_required());
        }
        Ok(())
    }

    async fn verify_management_proof(
        &self,
        validated: &AccessValidation,
        proof: &MfaManagementProof,
    ) -> Result<(), AuthError> {
        self.verify_current_password(validated, &proof.password)
            .await?;
        self.verify_management_second_factor(validated, &proof.second_factor)
            .await
    }

    async fn prepare_management_proof(
        &self,
        validated: &AccessValidation,
        proof: &MfaManagementProof,
    ) -> Result<VerifiedManagementProof, AuthError> {
        self.verify_current_password(validated, &proof.password)
            .await?;
        let subject = format!("mfa-proof:{}", validated.user.id);
        let decision = self
            .record_attempt(
                validated.user.realm_id,
                &subject,
                None,
                self.clock.now(),
                self.config.login_attempts,
            )
            .await?;
        if matches!(decision, AttemptDecision::BlockedUntil(_)) {
            return Err(rate_limited());
        }
        let factor = self
            .store
            .find_totp_factor(validated.user.realm_id, validated.user.id)
            .await?
            .ok_or_else(mfa_not_enrolled)?;
        match &proof.second_factor {
            SecondFactorProof::Totp(code) => {
                let seed = self.open_factor_seed(&factor)?;
                let counter = matching_totp_counter(
                    seed.expose_secret(),
                    code.expose_secret(),
                    unix_seconds(self.clock.now())?,
                    factor.last_accepted_counter,
                )?
                .ok_or_else(second_factor_invalid)?;
                Ok(VerifiedManagementProof::Totp {
                    factor_id: factor.id,
                    counter,
                })
            }
            SecondFactorProof::RecoveryCode(code) => {
                let normalized = normalize_recovery_code(code.expose_secret())?;
                Ok(VerifiedManagementProof::RecoveryCode {
                    digest: digest_token_text(&normalized),
                    used_event: event(
                        validated.user.realm_id,
                        validated.user.id,
                        AuthEventKind::RecoveryCodeUsed,
                        self.clock.now(),
                    ),
                })
            }
        }
    }

    async fn clear_management_attempts_after_commit(&self, validated: &AccessValidation) {
        let subject = format!("mfa-proof:{}", validated.user.id);
        if let Err(error) = self.clear_attempts(validated.user.realm_id, &subject).await {
            tracing::warn!(error_code = ?error.code(), "could not clear MFA management attempts");
        }
    }

    async fn verify_management_second_factor(
        &self,
        validated: &AccessValidation,
        proof: &SecondFactorProof,
    ) -> Result<(), AuthError> {
        let subject = format!("mfa-proof:{}", validated.user.id);
        let decision = self
            .record_attempt(
                validated.user.realm_id,
                &subject,
                None,
                self.clock.now(),
                self.config.login_attempts,
            )
            .await?;
        if matches!(decision, AttemptDecision::BlockedUntil(_)) {
            return Err(rate_limited());
        }
        let Some(factor) = self
            .store
            .find_totp_factor(validated.user.realm_id, validated.user.id)
            .await?
        else {
            return Err(mfa_not_enrolled());
        };
        match proof {
            SecondFactorProof::Totp(code) => {
                let seed = self.open_factor_seed(&factor)?;
                let Some(counter) = matching_totp_counter(
                    seed.expose_secret(),
                    code.expose_secret(),
                    unix_seconds(self.clock.now())?,
                    factor.last_accepted_counter,
                )?
                else {
                    return Err(second_factor_invalid());
                };
                if !self
                    .store
                    .accept_management_totp(
                        validated.user.realm_id,
                        validated.user.id,
                        factor.id,
                        counter,
                    )
                    .await?
                {
                    return Err(second_factor_invalid());
                }
            }
            SecondFactorProof::RecoveryCode(code) => {
                let normalized = normalize_recovery_code(code.expose_secret())?;
                let now = self.clock.now();
                if !self
                    .store
                    .consume_management_recovery(
                        validated.user.realm_id,
                        validated.user.id,
                        digest_token_text(&normalized),
                        event(
                            validated.user.realm_id,
                            validated.user.id,
                            AuthEventKind::RecoveryCodeUsed,
                            now,
                        ),
                    )
                    .await?
                {
                    return Err(second_factor_invalid());
                }
            }
        }
        self.clear_attempts(validated.user.realm_id, &subject)
            .await?;
        Ok(())
    }

    pub(crate) async fn verify_authenticator_management(
        &self,
        validated: &AccessValidation,
        proof: &crate::AuthenticatorManagementProof,
        config: &AuthConfig,
    ) -> Result<(), AuthError> {
        match proof {
            crate::AuthenticatorManagementProof::CurrentPasskeySession => {
                let now = self.clock.now();
                if validated.session.authentication_method != AuthenticationMethod::Passkey
                    || validated.session.created_at + config.passkey_management_max_age < now
                {
                    return Err(AuthError::new(
                        ErrorCode::PermissionDenied,
                        "fresh authenticator proof is required",
                        false,
                    ));
                }
                Ok(())
            }
            crate::AuthenticatorManagementProof::CurrentMfaSession => {
                let now = self.clock.now();
                if !matches!(
                    validated.session.authentication_method,
                    AuthenticationMethod::PasswordTotp | AuthenticationMethod::PasswordRecoveryCode
                ) || validated.session.created_at + config.passkey_management_max_age < now
                {
                    return Err(AuthError::new(
                        ErrorCode::PermissionDenied,
                        "fresh MFA proof is required",
                        false,
                    ));
                }
                self.refuse_compromised_session(validated).await
            }
            crate::AuthenticatorManagementProof::RecentSignIn { second_factor } => {
                let now = self.clock.now();
                let stored = self
                    .store
                    .find_user_by_id(validated.user.realm_id, validated.user.id)
                    .await?
                    .ok_or_else(AuthError::invalid_credentials)?;
                if validated.session.created_at + config.passkey_management_max_age < now
                    || stored.password_hash.is_some()
                {
                    return Err(AuthError::new(
                        ErrorCode::PermissionDenied,
                        "fresh sign-in proof is required",
                        false,
                    ));
                }
                let factor = self
                    .store
                    .find_totp_factor(validated.user.realm_id, validated.user.id)
                    .await?;
                match (factor.is_some(), second_factor.as_ref()) {
                    (true, Some(second_factor)) => {
                        self.verify_management_second_factor(validated, second_factor)
                            .await
                    }
                    (true, None) => Err(second_factor_invalid()),
                    (false, None) => Ok(()),
                    (false, Some(_)) => Err(AuthError::invalid_input()),
                }
            }
            crate::AuthenticatorManagementProof::Password {
                password,
                second_factor,
            } => {
                self.verify_current_password(validated, password).await?;
                let factor = self
                    .store
                    .find_totp_factor(validated.user.realm_id, validated.user.id)
                    .await?;
                match (factor.is_some(), second_factor.as_ref()) {
                    (true, Some(second_factor)) => {
                        self.verify_management_second_factor(validated, second_factor)
                            .await
                    }
                    (true, None) => Err(AuthError::new(
                        ErrorCode::SecondFactorInvalid,
                        "second-factor proof is invalid",
                        false,
                    )),
                    (false, None) => Ok(()),
                    (false, Some(_)) => Err(AuthError::invalid_input()),
                }
            }
        }
    }

    pub(crate) async fn verify_federated_link_step_up(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
        proof: &crate::FederatedLinkProof,
    ) -> Result<UserId, AuthError> {
        let validated = self.validate_access(realm_id, access_token).await?;
        if !validated.user.email_verified {
            return Err(AuthError::new(
                ErrorCode::AccountUnverified,
                "the account must be verified",
                false,
            ));
        }
        self.verify_authenticator_management(&validated, proof, &self.config)
            .await?;
        Ok(validated.user.id)
    }

    pub(crate) async fn find_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<crate::StoredUser>, AuthError> {
        self.store
            .find_user_by_email(realm_id, normalized_email)
            .await
    }

    pub(crate) async fn find_user_by_id(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<crate::StoredUser>, AuthError> {
        self.store.find_user_by_id(realm_id, user_id).await
    }

    pub(crate) async fn clear_authentication_attempts(
        &self,
        realm_id: RealmId,
        subject: &str,
    ) -> Result<(), AuthError> {
        self.clear_attempts(realm_id, subject).await
    }

    async fn record_attempt(
        &self,
        realm_id: RealmId,
        subject: &str,
        network_hash: Option<&str>,
        now: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<AttemptDecision, AuthError> {
        if let Some(store) = &self.rate_limit_store {
            store
                .record_login_attempt(realm_id, subject, network_hash, now, policy)
                .await
        } else {
            self.store
                .record_login_attempt(realm_id, subject, network_hash, now, policy)
                .await
        }
    }

    async fn record_keys(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        if let Some(store) = &self.rate_limit_store {
            store.record_attempts(realm_id, keys, now).await
        } else {
            self.store.record_attempts(realm_id, keys, now).await
        }
    }

    async fn release_keys(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        if keys.is_empty() {
            return Ok(());
        }
        if let Some(store) = &self.rate_limit_store {
            store.release_attempts(realm_id, keys, attempted_at).await
        } else {
            self.store
                .release_attempts(realm_id, keys, attempted_at)
                .await
        }
    }

    /// A hash refused because every hashing slot stayed busy checked
    /// nothing, so it must not count as a failed attempt: releases this
    /// attempt from `keys` and returns `result` unchanged. If the release
    /// fails, the attempt stays counted, which is stricter but safe.
    async fn unless_hashing_busy<T>(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        attempted_at: DateTime<Utc>,
        result: Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        if let Err(error) = &result
            && error.code() == ErrorCode::PoolExhausted
            && let Err(release) = self.release_keys(realm_id, keys, attempted_at).await
        {
            tracing::warn!(code = ?release.code(), "attempt release failed after a busy hash");
        }
        result
    }

    /// Releases `release` and deletes `clear` in one store call.
    async fn settle_keys(
        &self,
        realm_id: RealmId,
        release: &[AttemptKey<'_>],
        clear: &[&str],
        attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        if let Some(store) = &self.rate_limit_store {
            store
                .settle_attempts(realm_id, release, clear, attempted_at)
                .await
        } else {
            self.store
                .settle_attempts(realm_id, release, clear, attempted_at)
                .await
        }
    }

    /// Releases keys after a session was already committed. Failing the
    /// request here would hide a live session from its owner, so a storage
    /// error only leaves the attempt counted.
    async fn release_keys_after_success(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        attempted_at: DateTime<Utc>,
    ) {
        if let Err(error) = self.release_keys(realm_id, keys, attempted_at).await {
            tracing::warn!(code = ?error.code(), "attempt release failed after success");
        }
    }

    /// Bounds verification and reset emails per address. It runs before the
    /// account lookup, so the answer is the same whether the account exists.
    /// Spends the network's sign-up budget for an account created outside
    /// `register` (a first federated login).
    pub(crate) async fn throttle_signup(
        &self,
        realm_id: RealmId,
        device: &DeviceContext,
    ) -> Result<(), AuthError> {
        let Some(network) = device.network_hash.as_deref() else {
            return Ok(());
        };
        let subject = format!("signup:net:{network}");
        let keys = [AttemptKey {
            subject: &subject,
            policy: self.config.signup_network_attempts,
        }];
        let decision = self.record_keys(realm_id, &keys, self.clock.now()).await?;
        if matches!(decision, AttemptDecision::BlockedUntil(_)) {
            return Err(rate_limited());
        }
        Ok(())
    }

    pub(crate) async fn throttle_delivery(
        &self,
        realm_id: RealmId,
        purpose: &str,
        normalized_email: &str,
    ) -> Result<(), AuthError> {
        let subject = format!("send:{purpose}:{normalized_email}");
        let keys = [AttemptKey {
            subject: &subject,
            policy: self.config.delivery_attempts,
        }];
        let decision = self.record_keys(realm_id, &keys, self.clock.now()).await?;
        if matches!(decision, AttemptDecision::BlockedUntil(_)) {
            return Err(rate_limited());
        }
        Ok(())
    }

    /// Whether the request carries an active trusted-device token owned by
    /// this email's account. Only then may the account-wide key be skipped.
    async fn trusted_device_vouches(
        &self,
        realm_id: RealmId,
        email: &EmailAddress,
        token: Option<&SecretString>,
        now: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        let Some(token) = token.filter(|token| !token.is_empty()) else {
            return Ok(false);
        };
        let Some(owner) = self
            .store
            .trusted_device_owner(realm_id, digest_token_text(token), now)
            .await?
        else {
            return Ok(false);
        };
        let stored = self
            .store
            .find_user_by_email(realm_id, email.normalized())
            .await?;
        if !stored.is_some_and(|stored| stored.user.id == owner) {
            return Ok(false);
        }
        if self.config.session_issued_after.is_none() {
            return Ok(true);
        }
        // A grant issued before the floor vouches for nothing.
        self.revoke_grants_before_floor(realm_id, owner, now)
            .await?;
        Ok(self
            .store
            .trusted_device_owner(realm_id, digest_token_text(token), now)
            .await?
            == Some(owner))
    }

    /// With a session floor set, revokes the user's trusted-device grants
    /// issued before it. Like sessions, they may predate a restore or a key
    /// compromise, so they must not skip the second factor.
    async fn revoke_grants_before_floor(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let Some(floor) = self.config.session_issued_after else {
            return Ok(());
        };
        for grant in self.store.list_trusted_devices(realm_id, user_id).await? {
            if grant.revoked_at.is_none() && grant.expires_at > now && grant.created_at < floor {
                self.store
                    .revoke_trusted_device(
                        realm_id,
                        user_id,
                        grant.id,
                        now,
                        event(realm_id, user_id, AuthEventKind::TrustedDeviceRevoked, now),
                    )
                    .await?;
            }
        }
        Ok(())
    }

    /// The refusal of a password sign-in blocked until `until`. Only the
    /// ceiling blocks for longer than the other keys can. The day of slack
    /// covers a block written by an instance whose clock runs ahead.
    fn password_block(&self, until: DateTime<Utc>, now: DateTime<Utc>) -> AuthError {
        let longest = [
            self.config.login_attempts,
            self.config.network_attempts,
            self.config.account_attempts,
            DEVICE_ATTEMPTS,
        ]
        .iter()
        .map(|policy| policy.lockout)
        .max()
        .unwrap_or_default();
        if self.config.max_consecutive_failures.is_some()
            && until - now > longest + Duration::days(1)
        {
            AuthError::password_reset_required()
        } else {
            rate_limited()
        }
    }

    /// Starts the count of wrong passwords in a row again, for a password
    /// just replaced or an account just enabled. The change is committed: a
    /// storage error here leaves the limit in place until the next reset.
    async fn end_password_streak(&self, realm_id: RealmId, email: &EmailAddress) {
        if self.config.max_consecutive_failures.is_none() {
            return;
        }
        let subject = password_streak(email.normalized());
        if let Err(error) = self.clear_attempts(realm_id, &subject).await {
            tracing::warn!(code = ?error.code(), "the count of wrong passwords was not cleared");
        }
    }

    /// [`Self::end_password_streak`] of an account known by its id.
    async fn end_password_streak_of(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<(), AuthError> {
        if self.config.max_consecutive_failures.is_some()
            && let Some(stored) = self.store.find_user_by_id(realm_id, user_id).await?
        {
            self.end_password_streak(realm_id, &stored.user.email).await;
        }
        Ok(())
    }

    /// Device tokens exist only while there is a limit they exempt from.
    fn device_key(&self) -> Option<&DeviceTokenKey> {
        self.config.max_consecutive_failures?;
        self.device_tokens.as_deref()
    }

    /// The browser that holds `token`, while the account still has the
    /// password it had then. Only a genuine token costs a lookup.
    async fn known_device(
        &self,
        realm_id: RealmId,
        email: &EmailAddress,
        token: Option<&SecretString>,
    ) -> Result<Option<String>, AuthError> {
        let Some((device, revision)) = self
            .device_key()
            .zip(token)
            .and_then(|(key, token)| key.verify(realm_id, email.normalized(), token))
        else {
            return Ok(None);
        };
        let stored = self
            .store
            .find_password_user_by_email(realm_id, email.normalized())
            .await?;
        Ok(stored
            .filter(|stored| stored.revision == revision)
            .map(|_| device))
    }

    /// A token for the browser where `user` just signed in, to come back as
    /// [`LoginRequest::device_token`]. `None` without a `device_token_key` or
    /// without `max_consecutive_failures`.
    ///
    /// It tells the owner's browsers from the ones that guess: it opens
    /// nothing, is never stored, and is good for this address and its current
    /// password only: a new password ends every token. Keep it in an
    /// `HttpOnly` cookie for about a year.
    pub async fn issue_device_token(
        &self,
        realm_id: RealmId,
        user: &User,
    ) -> Result<Option<SecretString>, AuthError> {
        let Some(key) = self.device_key() else {
            return Ok(None);
        };
        let email = user.email.normalized();
        self.store
            .find_password_user_by_email(realm_id, email)
            .await?
            .filter(|stored| stored.stored.user.id == user.id)
            .map(|stored| key.issue(realm_id, email, stored.revision))
            .transpose()
    }

    async fn clear_attempts(&self, realm_id: RealmId, subject: &str) -> Result<(), AuthError> {
        if let Some(store) = &self.rate_limit_store {
            store.clear_login_attempts(realm_id, subject).await
        } else {
            self.store.clear_login_attempts(realm_id, subject).await
        }
    }

    pub(crate) async fn verify_iam_step_up(
        &self,
        realm_id: RealmId,
        access_token: &SecretString,
        proof: &MfaManagementProof,
    ) -> Result<UserId, AuthError> {
        let validated = self.validate_access(realm_id, access_token).await?;
        if !validated.user.email_verified {
            return Err(AuthError::new(
                ErrorCode::AccountUnverified,
                "the account must be verified",
                false,
            ));
        }
        self.verify_management_proof(&validated, proof).await?;
        Ok(validated.user.id)
    }

    fn open_factor_seed(
        &self,
        factor: &StoredTotpFactor,
    ) -> Result<sdk_auth_types::SecretBytes, AuthError> {
        self.secret_vault.open(
            &factor.sealed_seed,
            &factor_aad(factor.realm_id, factor.user_id, factor.id),
        )
    }

    async fn record_mfa_failure(
        &self,
        realm_id: RealmId,
        digest: sdk_auth_crypto::TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let decision = self
            .store
            .record_mfa_login_failure(realm_id, digest, now)
            .await?;
        if matches!(decision, AttemptDecision::BlockedUntil(_)) {
            return Err(rate_limited());
        }
        Ok(())
    }

    /// Whether a login can ask to be remembered: false for the `aal2` and
    /// `aal3` presets, which take the request and ignore it.
    #[must_use]
    pub fn remember_me_available(&self) -> bool {
        self.config.session_preset.allows_remember_me()
    }

    fn prepare_session(
        &self,
        user: &User,
        device: DeviceContext,
        remember_me: bool,
        authentication_method: AuthenticationMethod,
        second_factor_verified_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<PreparedSession, AuthError> {
        let access_token = self.token_generator.generate()?;
        let refresh_token = self.token_generator.generate()?;
        let session_expires_at = now + self.config.session_lifetime(remember_me);
        let session = Session {
            realm_id: user.realm_id,
            id: SessionId::new(),
            user_id: user.id,
            device,
            authentication_method,
            second_factor_verified_at,
            created_at: now,
            last_seen_at: now,
            expires_at: session_expires_at,
            revoked_at: None,
        };
        let access = AccessTokenRecord {
            digest: digest_token(&access_token),
            expires_at: (now + self.config.access_token_ttl).min(session_expires_at),
        };
        let context = login_context(&session, remember_me);
        let mut audit = AuditRecord::succeeded_user_action(
            user.realm_id,
            user.id,
            AuthEventKind::LoginSucceeded,
            now,
        )
        .published();
        audit.metadata_json.clone_from(&context);
        let new_device = (session.device.user_agent.is_some()
            || session.device.network_hash.is_some())
        .then(|| AuthEvent {
            id: EventId::new(),
            realm_id: user.realm_id,
            user_id: user.id,
            kind: AuthEventKind::NewDeviceSignIn,
            payload: context,
            created_at: now,
        });
        Ok(PreparedSession {
            command: CreateSession {
                session,
                family_id: TokenFamilyId::new(),
                access: access.clone(),
                refresh_digest: digest_token(&refresh_token),
                audit,
                new_device,
            },
            tokens: TokenPair {
                access_token,
                refresh_token,
                access_expires_at: access.expires_at,
                session_expires_at,
            },
        })
    }

    pub(crate) fn prepare_external_session(
        &self,
        user: &User,
        device: DeviceContext,
        remember_me: bool,
        authentication_method: AuthenticationMethod,
        second_factor_verified_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<PreparedSession, AuthError> {
        self.prepare_session(
            user,
            device,
            remember_me,
            authentication_method,
            second_factor_verified_at,
            now,
        )
    }

    pub(crate) fn validate_external_device(
        &self,
        device: DeviceContext,
    ) -> Result<DeviceContext, AuthError> {
        validate_device(
            device,
            self.config.max_device_name_chars,
            self.config.max_device_metadata_bytes,
        )
    }

    pub(crate) async fn authenticate_external_user(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        device: DeviceContext,
        remember_me: bool,
        now: DateTime<Utc>,
    ) -> Result<Authentication, AuthError> {
        let stored = self
            .store
            .find_user_by_id(realm_id, user_id)
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        self.issue_session(
            stored.user,
            device,
            remember_me,
            AuthenticationMethod::Federated,
            None,
            now,
        )
        .await
    }

    async fn issue_session(
        &self,
        user: User,
        device: DeviceContext,
        remember_me: bool,
        method: AuthenticationMethod,
        verified_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<Authentication, AuthError> {
        let prepared =
            self.prepare_session(&user, device, remember_me, method, verified_at, now)?;
        let session = prepared.command.session.clone();
        self.store.create_session(prepared.command).await?;
        Ok(Authentication {
            user,
            session,
            tokens: prepared.tokens,
            trusted_device_grant: None,
        })
    }

    fn prepare_trusted_device(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        device: DeviceContext,
        now: DateTime<Utc>,
    ) -> Result<(CreateTrustedDevice, OpaqueToken), AuthError> {
        let token = self.token_generator.generate()?;
        Ok((
            CreateTrustedDevice {
                device: TrustedDevice {
                    realm_id,
                    id: TrustedDeviceId::new(),
                    user_id,
                    device,
                    created_at: now,
                    last_used_at: now,
                    expires_at: now + self.config.trusted_device_ttl,
                    revoked_at: None,
                },
                token_digest: digest_token(&token),
            },
            token,
        ))
    }

    async fn issue_challenge(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        kind: ChallengeKind,
        ttl: chrono::Duration,
        event_kind: AuthEventKind,
        recipient_email: String,
    ) -> Result<ChallengeDispatch, AuthError> {
        let now = self.clock.now();
        let token = self.token_generator.generate()?;
        let expires_at = now + ttl;
        self.store
            .replace_challenge(
                realm_id,
                OneTimeChallenge {
                    digest: digest_token(&token),
                    kind,
                    user_id,
                    expires_at,
                },
                event(realm_id, user_id, event_kind, now),
            )
            .await?;
        Ok(ChallengeDispatch {
            recipient_email,
            token,
            expires_at,
        })
    }
}

pub(crate) struct PreparedSession {
    pub(crate) command: CreateSession,
    pub(crate) tokens: TokenPair,
}

/// Builder for [`AuthService`].
#[derive(Default)]
pub struct AuthServiceBuilder {
    store: Option<Arc<dyn AuthStore>>,
    rate_limit_store: Option<Arc<dyn RateLimitStore>>,
    password_engine: Option<Arc<dyn PasswordEngine>>,
    blocking: Option<Arc<dyn BlockingExecutor>>,
    token_generator: Option<Arc<dyn TokenGenerator>>,
    email_otp_engine: Option<Arc<dyn EmailOtpCodeEngine>>,
    email_otp_store: Option<Arc<dyn EmailOtpStore>>,
    device_tokens: Option<Arc<DeviceTokenKey>>,
    password_sealer: Option<Arc<PasswordSealer>>,
    secret_vault: Option<Arc<dyn SecretVault>>,
    clock: Option<Arc<dyn Clock>>,
    config: Option<AuthConfig>,
    breach: Option<(Arc<dyn PasswordBreachChecker>, BreachCheckMode)>,
    login_breach: Option<LoginBreachCheck>,
    signals: Option<Arc<dyn SecuritySignals>>,
}

impl AuthServiceBuilder {
    /// Sends attack signals (reused tokens, failed sign-ins, wrong second
    /// factors, refusals by a limit) to `signals`. Without it they are only
    /// logged, on the target `sdk_auth::audit`.
    #[must_use]
    pub fn security_signals(mut self, signals: Arc<dyn SecuritySignals>) -> Self {
        self.signals = Some(signals);
        self
    }

    /// Looks every new password up in `checker` after the local rules and
    /// before hashing: sign-up, set, change and reset. `mode` decides what an
    /// outage of the source does. Without it, no breach lookup is made.
    #[must_use]
    pub fn password_breach_checker(
        mut self,
        checker: Arc<dyn PasswordBreachChecker>,
        mode: BreachCheckMode,
    ) -> Self {
        self.breach = Some((checker, mode));
        self
    }

    /// Also looks the account's password up after a correct password
    /// sign-in, with the source of [`Self::password_breach_checker`]; without
    /// that source, or with the policy `off`, nothing changes. The lookup is
    /// queued, never made on the sign-in path, and a breached password is
    /// marked: the next correct sign-in follows `check`'s policy. Under
    /// `require_change` the finding also revokes the account's open
    /// sessions.
    #[must_use]
    pub fn login_breach_check(mut self, check: LoginBreachCheck) -> Self {
        self.login_breach = Some(check);
        self
    }

    /// Supplies the composite persistence adapter.
    #[must_use]
    pub fn store(mut self, store: Arc<dyn AuthStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Overrides authentication throttling with a dedicated adapter.
    #[must_use]
    pub fn rate_limit_store(mut self, store: Arc<dyn RateLimitStore>) -> Self {
        self.rate_limit_store = Some(store);
        self
    }

    /// Supplies the password hashing engine.
    #[must_use]
    pub fn password_engine(mut self, engine: Arc<dyn PasswordEngine>) -> Self {
        self.password_engine = Some(engine);
        self
    }

    /// Runs password hashing on `executor` instead of the calling async task.
    #[must_use]
    pub fn blocking_executor(mut self, executor: Arc<dyn BlockingExecutor>) -> Self {
        self.blocking = Some(executor);
        self
    }

    /// Supplies the cryptographically secure token generator.
    #[must_use]
    pub fn token_generator(mut self, generator: Arc<dyn TokenGenerator>) -> Self {
        self.token_generator = Some(generator);
        self
    }

    /// Opens, and by its mode writes, password hashes sealed to their account.
    #[must_use]
    pub fn password_sealer(mut self, sealer: Arc<PasswordSealer>) -> Self {
        self.password_sealer = Some(sealer);
        self
    }

    /// Supplies the key of [`AuthService::issue_device_token`], the same on
    /// every instance. Required by [`AuthConfig::max_consecutive_failures`].
    #[must_use]
    pub fn device_token_key(mut self, key: Arc<DeviceTokenKey>) -> Self {
        self.device_tokens = Some(key);
        self
    }

    /// Supplies keyed email-code generation and digesting.
    #[must_use]
    pub fn email_otp_engine(mut self, engine: Arc<dyn EmailOtpCodeEngine>) -> Self {
        self.email_otp_engine = Some(engine);
        self
    }

    /// Supplies atomic storage for optional email OTP flows.
    #[must_use]
    pub fn email_otp_store(mut self, store: Arc<dyn EmailOtpStore>) -> Self {
        self.email_otp_store = Some(store);
        self
    }

    /// Supplies the versioned authenticated secret vault.
    #[must_use]
    pub fn secret_vault(mut self, vault: Arc<dyn SecretVault>) -> Self {
        self.secret_vault = Some(vault);
        self
    }

    /// Supplies a deterministic clock, primarily for tests.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Supplies validated authentication policy.
    #[must_use]
    pub fn config(mut self, config: AuthConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Validates dependencies and constructs the service.
    pub fn build(self) -> Result<AuthService, AuthError> {
        let config = self.config.unwrap_or_default();
        config.validate()?;
        let breach = self
            .breach
            .map(|(checker, mode)| Arc::new(BreachGuard::new(checker, mode)));
        let login_breach = match (&breach, self.login_breach) {
            (Some(guard), Some(check))
                if check.policy() != crate::CompromisedPasswordPolicy::Off =>
            {
                Some(Arc::new(LoginStage::new(
                    Arc::clone(guard),
                    check,
                    self.store.clone(),
                )))
            }
            _ => None,
        };
        if config.email_otp_mode != EmailOtpMode::Disabled
            && (self.email_otp_engine.is_none() || self.email_otp_store.is_none())
        {
            return Err(misconfigured());
        }
        if config.max_consecutive_failures.is_some() && self.device_tokens.is_none() {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "max_consecutive_failures needs a device token key: without device tokens a stranger could stop the owner's sign-in",
                false,
            ));
        }
        Ok(AuthService {
            store: self.store.ok_or_else(misconfigured)?,
            rate_limit_store: self.rate_limit_store,
            password_engine: self.password_engine.ok_or_else(misconfigured)?,
            blocking: self.blocking,
            token_generator: self.token_generator.ok_or_else(misconfigured)?,
            email_otp_engine: self.email_otp_engine,
            email_otp_store: self.email_otp_store,
            secret_vault: self.secret_vault.ok_or_else(misconfigured)?,
            device_tokens: self.device_tokens,
            password_sealer: self.password_sealer,
            clock: self.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            failure_floor: FailureFloor::new(
                config
                    .login_failure_floor
                    .to_std()
                    .map_err(|_| misconfigured())?,
            ),
            config,
            breach,
            login_breach,
            signals: self.signals.unwrap_or_else(|| Arc::new(NoSecuritySignals)),
        })
    }
}

/// Secret-free context of a sign-in, shared by its event and audit row.
fn login_context(session: &Session, remember_me: bool) -> String {
    serde_json::json!({
        "session_id": session.id.as_uuid().to_string(),
        "method": session.authentication_method,
        "second_factor": session.second_factor_verified_at.is_some(),
        "remember_me": remember_me,
        "device": {
            "name": session.device.name,
            "user_agent": session.device.user_agent,
            "network_hash": session.device.network_hash,
        },
    })
    .to_string()
}

pub(crate) fn event(
    realm_id: RealmId,
    user_id: UserId,
    kind: AuthEventKind,
    now: DateTime<Utc>,
) -> AuthEvent {
    AuthEvent {
        id: EventId::new(),
        realm_id,
        user_id,
        kind,
        payload: "{}".to_owned(),
        created_at: now,
    }
}

fn flow_receipt_context(
    realm_id: RealmId,
    flow_id: AuthFlowId,
    expected_revision: u64,
    key_digest: TokenDigest,
) -> Vec<u8> {
    let mut context = Vec::with_capacity(100);
    context.extend_from_slice(b"sdk-auth/flow-receipt/password-primary/input/v1\0");
    context.extend_from_slice(realm_id.as_uuid().as_bytes());
    context.extend_from_slice(flow_id.as_uuid().as_bytes());
    context.extend_from_slice(&expected_revision.to_be_bytes());
    context.extend_from_slice(key_digest.as_bytes());
    context
}

fn mfa_flow_receipt_context(
    realm_id: RealmId,
    flow_id: AuthFlowId,
    expected_revision: u64,
    key_digest: TokenDigest,
) -> Vec<u8> {
    let mut context = Vec::with_capacity(100);
    context.extend_from_slice(b"sdk-auth/flow-receipt/mfa-completion/input/v1\0");
    context.extend_from_slice(realm_id.as_uuid().as_bytes());
    context.extend_from_slice(flow_id.as_uuid().as_bytes());
    context.extend_from_slice(&expected_revision.to_be_bytes());
    context.extend_from_slice(key_digest.as_bytes());
    context
}

fn flow_receipt_aad(
    realm_id: RealmId,
    flow_id: AuthFlowId,
    operation: FlowReceiptOperation,
    key_digest: TokenDigest,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(100);
    aad.extend_from_slice(b"sdk-auth/flow-receipt/result/v1\0");
    aad.extend_from_slice(realm_id.as_uuid().as_bytes());
    aad.extend_from_slice(flow_id.as_uuid().as_bytes());
    aad.extend_from_slice(operation.as_str().as_bytes());
    aad.extend_from_slice(key_digest.as_bytes());
    aad
}

fn fingerprint_login_input(request: &LoginRequest) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    EmailAddress::parse(request.email.clone())?;
    let device = serde_json::to_vec(&request.device).map_err(|_| AuthError::invalid_input())?;
    let password = request.password.expose_secret().as_bytes();
    let trusted = request
        .trusted_device_token
        .as_ref()
        .map(|token| token.expose_secret().as_bytes());
    let size = request.email.len() + password.len() + device.len() + trusted.map_or(0, <[u8]>::len);
    if size > 16 * 1024 {
        return Err(AuthError::invalid_input());
    }
    let mut input = Zeroizing::new(Vec::with_capacity(size + 24));
    append_receipt_field(&mut input, request.email.as_bytes())?;
    append_receipt_field(&mut input, password)?;
    input.push(u8::from(request.remember_me));
    match trusted {
        Some(token) => {
            input.push(1);
            append_receipt_field(&mut input, token)?;
        }
        None => input.push(0),
    }
    append_receipt_field(&mut input, &device)?;
    Ok(input)
}

fn fingerprint_completion_input(
    request: &CompleteLoginRequest,
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let challenge = request.challenge_token.expose_secret().as_bytes();
    let (kind, proof) = match &request.proof {
        SecondFactorProof::Totp(code) => (1_u8, code.expose_secret().as_bytes()),
        SecondFactorProof::RecoveryCode(code) => (2_u8, code.expose_secret().as_bytes()),
    };
    if challenge.len().saturating_add(proof.len()) > 16 * 1024 {
        return Err(AuthError::invalid_input());
    }
    let mut input = Zeroizing::new(Vec::with_capacity(challenge.len() + proof.len() + 12));
    append_receipt_field(&mut input, challenge)?;
    input.push(kind);
    append_receipt_field(&mut input, proof)?;
    input.push(u8::from(request.trust_device));
    Ok(input)
}

fn append_receipt_field(buffer: &mut Vec<u8>, value: &[u8]) -> Result<(), AuthError> {
    let len = u32::try_from(value.len()).map_err(|_| AuthError::invalid_input())?;
    buffer.extend_from_slice(&len.to_be_bytes());
    buffer.extend_from_slice(value);
    Ok(())
}

fn flow_receipt_conflict() -> AuthError {
    AuthError::new(
        ErrorCode::Conflict,
        "authentication flow result conflicts",
        false,
    )
}

fn flow_receipt_reused() -> AuthError {
    AuthError::new(
        ErrorCode::TokenReused,
        "authentication flow result is unavailable",
        false,
    )
}

fn factor_aad(realm_id: RealmId, user_id: UserId, factor_id: MfaFactorId) -> Vec<u8> {
    format!("sdk-auth|totp-factor|{realm_id}|{user_id}|{factor_id}").into_bytes()
}

fn enrollment_aad(realm_id: RealmId, user_id: UserId, enrollment_id: MfaEnrollmentId) -> Vec<u8> {
    format!("sdk-auth|totp-enrollment|{realm_id}|{user_id}|{enrollment_id}").into_bytes()
}

fn unix_seconds(now: DateTime<Utc>) -> Result<u64, AuthError> {
    now.timestamp()
        .try_into()
        .map_err(|_| AuthError::crypto_failure())
}

fn email_change_invalid() -> AuthError {
    AuthError::new(
        ErrorCode::TokenInvalid,
        "email change token is invalid",
        false,
    )
}

fn one_time_result(outcome: OneTimeOutcome) -> Result<(), AuthError> {
    match outcome {
        OneTimeOutcome::Consumed(_) => Ok(()),
        OneTimeOutcome::Invalid => Err(AuthError::new(
            ErrorCode::TokenInvalid,
            "one-time token is invalid",
            false,
        )),
        OneTimeOutcome::Expired => Err(token_expired("one-time token expired")),
        OneTimeOutcome::Reused => Err(AuthError::new(
            ErrorCode::TokenReused,
            "one-time token was already used",
            false,
        )),
    }
}

fn second_factor_invalid() -> AuthError {
    AuthError::new(
        ErrorCode::SecondFactorInvalid,
        "second-factor verification failed",
        false,
    )
}

fn mfa_not_enrolled() -> AuthError {
    AuthError::new(ErrorCode::MfaNotEnrolled, "MFA is not enrolled", false)
}

pub(crate) fn rate_limited() -> AuthError {
    AuthError::new(
        ErrorCode::RateLimited,
        "authentication is temporarily rate limited",
        true,
    )
}

fn token_expired(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::TokenExpired, message, false)
}

fn misconfigured() -> AuthError {
    AuthError::new(
        ErrorCode::Misconfigured,
        "authentication service dependency is missing",
        false,
    )
}

fn email_otp_subject(scope: &str, value: &str) -> String {
    format!("email_otp:{scope}:{value}")
}

/// Throttling counters for one password attempt.
///
/// - `pair` (account, network): the hard lock. An attacker on another
///   network cannot spend it, so they cannot lock the owner out.
/// - `network`: one network across every account (credential stuffing).
/// - `account`: one account across every network, progressive, so a
///   distributed attack slows down without a fixed lockout.
/// - `streak`: wrong passwords in a row on one account, wherever they come
///   from (`max_consecutive_failures`). Stops the password until a reset.
/// - `device`: one browser with a device token or, without one, a trusted
///   device. It stands in for `account` and `streak`, which strangers drive,
///   so a stolen token guesses little.
///
/// Emails cannot contain a newline, so `pair` is unambiguous.
struct PasswordAttemptSubjects {
    pair: String,
    network: Option<String>,
    account: String,
    streak: String,
    device: Option<String>,
}

/// Wrong passwords of one browser the owner has used.
const DEVICE_ATTEMPTS: LoginAttemptPolicy = LoginAttemptPolicy {
    max_failures: 10,
    window: Duration::hours(1),
    lockout: Duration::hours(1),
    progressive: false,
};

/// How long a wrong password counts towards `max_consecutive_failures`.
const STREAK_WINDOW: Duration = Duration::days(30);
/// Accounts `reseal_passwords` reads at a time.
const RESEAL_PAGE: u32 = 500;

fn streak_policy(limit: u32) -> LoginAttemptPolicy {
    LoginAttemptPolicy {
        max_failures: limit,
        window: STREAK_WINDOW,
        lockout: Duration::days(400),
        progressive: false,
    }
}

fn password_streak(normalized_email: &str) -> String {
    format!("pw:streak:{normalized_email}")
}

impl PasswordAttemptSubjects {
    fn new(normalized_email: &str, network_hash: Option<&str>, device: Option<&str>) -> Self {
        Self {
            pair: format!(
                "pw:pair:{normalized_email}\n{}",
                network_hash.unwrap_or("-")
            ),
            network: network_hash.map(|network| format!("pw:net:{network}")),
            account: format!("pw:acct:{normalized_email}"),
            streak: password_streak(normalized_email),
            device: device.map(|device| format!("pw:device:{device}")),
        }
    }

    /// Keys in a fixed order: `pair` first, then the shared ones.
    fn keys(&self, config: &AuthConfig) -> Vec<AttemptKey<'_>> {
        let mut keys = Vec::with_capacity(4);
        keys.push(AttemptKey {
            subject: &self.pair,
            policy: config.login_attempts,
        });
        if let Some(network) = &self.network {
            keys.push(AttemptKey {
                subject: network,
                policy: config.network_attempts,
            });
        }
        if let Some(device) = &self.device {
            keys.push(AttemptKey {
                subject: device,
                policy: DEVICE_ATTEMPTS,
            });
        } else {
            keys.push(AttemptKey {
                subject: &self.account,
                policy: config.account_attempts,
            });
            if let Some(limit) = config.max_consecutive_failures {
                keys.push(AttemptKey {
                    subject: &self.streak,
                    policy: streak_policy(limit),
                });
            }
        }
        keys
    }

    /// The keys a right password starts again, `streak` also when this
    /// browser was exempt from it.
    fn ended_by_a_right_password(&self, config: &AuthConfig) -> Vec<&str> {
        let mut ended = vec![self.pair.as_str()];
        ended.extend(self.device.as_deref());
        if config.max_consecutive_failures.is_some() {
            ended.push(&self.streak);
        }
        ended
    }

    /// The keys other people can also drive: everything but `pair`.
    fn shared_keys<'k, 's>(&self, keys: &'k [AttemptKey<'s>]) -> &'k [AttemptKey<'s>] {
        keys.get(1..).unwrap_or_default()
    }
}

fn validate_optional_fingerprint(value: Option<&str>, max: usize) -> Result<(), AuthError> {
    if value.is_some_and(|value| {
        value.is_empty() || value.len() > max || value.chars().any(char::is_control)
    }) {
        return Err(AuthError::invalid_input());
    }
    Ok(())
}

const fn uuid_nil() -> uuid::Uuid {
    uuid::Uuid::nil()
}
