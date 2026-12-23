//! Top-level composition root for authentication, MFA, IAM and authorization.

use std::sync::Arc;

use sdk_auth_crypto::{
    CryptoProvider, CryptoProviderMetadata, DeviceTokenKey, EmailOtpCodeEngine, PasswordEngine,
    PasswordSealer, SecretVault, TokenGenerator,
};
use sdk_auth_error::{AuthError, ErrorCode};

use crate::{
    AuditService, AuditStore, AuthConfig, AuthFlowService, AuthFlowStore, AuthService, AuthStore,
    AuthenticationService, AuthenticatorService, AuthorizationConfig, AuthorizationService,
    BlockingExecutor, BreachCheckMode, Clock, EmailOtpStore, FederationConfig, FederationService,
    FederationStore, IamService, IamStore, IdentityService, LeasedEventStore, LoginBreachCheck,
    OutboxService, PasskeyService, PasskeyStore, PasswordBreachChecker, RateLimitStore,
    RecoveryService, RootKeyStore, SecuritySignals, SessionService, SystemClock,
    UnitOfWorkCapabilities, UnitOfWorkStore, WebAuthnEngine,
};

/// Composite adapter implemented by production and test storage crates.
pub trait SdkStore:
    AuthStore
    + AuthFlowStore
    + FederationStore
    + IamStore
    + AuditStore
    + LeasedEventStore
    + UnitOfWorkStore
    + RootKeyStore
{
}

impl<T> SdkStore for T where
    T: AuthStore
        + AuthFlowStore
        + FederationStore
        + IamStore
        + AuditStore
        + LeasedEventStore
        + UnitOfWorkStore
        + RootKeyStore
{
}

/// Composed SDK façade with explicit control-plane and data-plane services.
pub struct SdkAuth {
    legacy_authentication: Arc<AuthService>,
    identity: IdentityService,
    authentication: AuthenticationService,
    federation: FederationService,
    authenticators: AuthenticatorService,
    sessions: SessionService,
    recovery: RecoveryService,
    audit: AuditService,
    outbox: OutboxService,
    crypto_metadata: CryptoProviderMetadata,
    iam: IamService,
    authorization: AuthorizationService,
    passkeys: Option<PasskeyService>,
    flows: AuthFlowService,
}

impl SdkAuth {
    /// Starts a validated composition builder.
    #[must_use]
    pub fn builder() -> SdkAuthBuilder {
        SdkAuthBuilder::default()
    }

    /// Login, refresh and access-validation service.
    #[must_use]
    pub const fn authentication(&self) -> &AuthenticationService {
        &self.authentication
    }

    /// Federated login and explicit account-linking service.
    #[must_use]
    pub const fn federation(&self) -> &FederationService {
        &self.federation
    }

    /// MFA service. Kept as a distinct façade entry while legacy methods remain on `AuthService`.
    #[must_use]
    pub const fn mfa(&self) -> &AuthenticatorService {
        &self.authenticators
    }

    /// Identity registration and email-ownership service.
    #[must_use]
    pub const fn identity(&self) -> &IdentityService {
        &self.identity
    }

    /// MFA and trusted-device lifecycle service.
    #[must_use]
    pub const fn authenticators(&self) -> &AuthenticatorService {
        &self.authenticators
    }

    /// Session listing and revocation service.
    #[must_use]
    pub const fn sessions(&self) -> &SessionService {
        &self.sessions
    }

    /// Account-recovery service.
    #[must_use]
    pub const fn recovery(&self) -> &RecoveryService {
        &self.recovery
    }

    /// Durable audit and outbox service.
    #[must_use]
    pub const fn audit(&self) -> &AuditService {
        &self.audit
    }

    /// Trusted-host integration-event delivery service.
    #[must_use]
    pub const fn outbox(&self) -> &OutboxService {
        &self.outbox
    }

    /// Temporary compatibility surface for pre-0.4 bindings.
    ///
    /// New integrations must use capability-oriented facades. This method is
    /// scheduled for removal before the 1.0 API freeze.
    #[doc(hidden)]
    #[must_use]
    pub fn compatibility_auth_service(&self) -> &AuthService {
        &self.legacy_authentication
    }

    /// Cryptographic provider metadata captured at composition time.
    #[must_use]
    pub const fn crypto_provider_metadata(&self) -> CryptoProviderMetadata {
        self.crypto_metadata
    }

    /// IAM control-plane service.
    #[must_use]
    pub const fn iam(&self) -> &IamService {
        &self.iam
    }

    /// Credential-bound authorization data plane.
    #[must_use]
    pub const fn authorization(&self) -> &AuthorizationService {
        &self.authorization
    }

    /// WebAuthn/passkey capability when a provider and store were composed.
    #[must_use]
    pub const fn passkeys(&self) -> Option<&PasskeyService> {
        self.passkeys.as_ref()
    }

    /// Assembles everything the SDK stores about the signed-in account, for
    /// its owner: account, sessions, trusted devices, linked identities,
    /// passkeys and the most recent security events. Requires fresh proof.
    /// Never includes secrets, token digests or network fingerprints.
    #[tracing::instrument(name = "sdk_auth.export_account_data", skip_all)]
    pub async fn export_account_data(
        &self,
        realm_id: sdk_auth_types::RealmId,
        access_token: &sdk_auth_types::SecretString,
        proof: &crate::AuthenticatorManagementProof,
    ) -> Result<crate::AccountDataExport, sdk_auth_error::AuthError> {
        let (account, sessions, devices, now) = self
            .legacy_authentication
            .export_base(realm_id, access_token, proof)
            .await?;
        let user_id = sdk_auth_types::UserId::parse(&account.id)
            .map_err(|_| sdk_auth_error::AuthError::storage_unavailable())?;
        let identities = self
            .federation
            .list_identities(realm_id, access_token)
            .await?;
        let passkeys = match &self.passkeys {
            Some(passkeys) => passkeys.list(realm_id, access_token).await?,
            None => Vec::new(),
        };
        let mut audit = self
            .audit
            .user_records(realm_id, user_id, crate::EXPORT_AUDIT_LIMIT + 1)
            .await?;
        let audit_truncated = audit.len() > crate::EXPORT_AUDIT_LIMIT as usize;
        audit.truncate(crate::EXPORT_AUDIT_LIMIT as usize);
        Ok(crate::AccountDataExport {
            format_version: 1,
            generated_at: now,
            account,
            sessions: sessions.into_iter().map(Into::into).collect(),
            trusted_devices: devices.into_iter().map(Into::into).collect(),
            federated_identities: identities.into_iter().map(Into::into).collect(),
            passkeys: passkeys.into_iter().map(Into::into).collect(),
            audit: audit.into_iter().map(Into::into).collect(),
            audit_truncated,
        })
    }

    /// Resumable mechanism-neutral authentication flow service.
    #[must_use]
    pub const fn flows(&self) -> &AuthFlowService {
        &self.flows
    }
}

/// Builder for [`SdkAuth`].
#[derive(Default)]
pub struct SdkAuthBuilder {
    auth_store: Option<Arc<dyn AuthStore>>,
    auth_flow_store: Option<Arc<dyn AuthFlowStore>>,
    federation_store: Option<Arc<dyn FederationStore>>,
    iam_store: Option<Arc<dyn IamStore>>,
    audit_store: Option<Arc<dyn AuditStore>>,
    rate_limit_store: Option<Arc<dyn RateLimitStore>>,
    leased_event_store: Option<Arc<dyn LeasedEventStore>>,
    unit_of_work_capabilities: Option<UnitOfWorkCapabilities>,
    crypto_provider: Option<Arc<dyn CryptoProvider>>,
    password_engine: Option<Arc<dyn PasswordEngine>>,
    blocking: Option<Arc<dyn BlockingExecutor>>,
    token_generator: Option<Arc<dyn TokenGenerator>>,
    device_tokens: Option<Arc<DeviceTokenKey>>,
    password_sealer: Option<Arc<PasswordSealer>>,
    email_otp_engine: Option<Arc<dyn EmailOtpCodeEngine>>,
    email_otp_store: Option<Arc<dyn EmailOtpStore>>,
    secret_vault: Option<Arc<dyn SecretVault>>,
    clock: Option<Arc<dyn Clock>>,
    auth_config: Option<AuthConfig>,
    federation_config: Option<FederationConfig>,
    authorization_config: Option<AuthorizationConfig>,
    passkey_store: Option<Arc<dyn PasskeyStore>>,
    webauthn_engine: Option<Arc<dyn WebAuthnEngine>>,
    breach: Option<(Arc<dyn PasswordBreachChecker>, BreachCheckMode)>,
    login_breach: Option<LoginBreachCheck>,
    signals: Option<Arc<dyn SecuritySignals>>,
}

impl SdkAuthBuilder {
    /// Sends attack signals to `signals`; see
    /// [`AuthServiceBuilder::security_signals`](crate::AuthServiceBuilder::security_signals).
    #[must_use]
    pub fn security_signals(mut self, signals: Arc<dyn SecuritySignals>) -> Self {
        self.signals = Some(signals);
        self
    }

    /// Supplies one adapter implementing both authentication and IAM ports.
    #[must_use]
    pub fn store<T>(mut self, store: Arc<T>) -> Self
    where
        T: SdkStore + 'static,
    {
        self.unit_of_work_capabilities = Some(store.unit_of_work_capabilities());
        self.auth_store = Some(store.clone());
        self.auth_flow_store = Some(store.clone());
        self.federation_store = Some(store.clone());
        self.iam_store = Some(store.clone());
        self.audit_store = Some(store.clone());
        if self.rate_limit_store.is_none() {
            self.rate_limit_store = Some(store.clone());
        }
        self.leased_event_store = Some(store);
        self
    }

    /// Overrides authentication throttling with a dedicated adapter.
    #[must_use]
    pub fn rate_limit_store(mut self, store: Arc<dyn RateLimitStore>) -> Self {
        self.rate_limit_store = Some(store);
        self
    }

    /// Overrides resumable-flow persistence with a dedicated adapter.
    #[must_use]
    pub fn auth_flow_store(mut self, store: Arc<dyn AuthFlowStore>) -> Self {
        self.auth_flow_store = Some(store);
        self
    }

    /// Supplies one versioned provider for every cryptographic capability.
    ///
    /// A provider cannot be combined with the legacy per-capability builder
    /// methods because ambiguous precedence would make security configuration
    /// difficult to audit.
    #[must_use]
    pub fn crypto_provider(mut self, value: Arc<dyn CryptoProvider>) -> Self {
        self.crypto_provider = Some(value);
        self
    }

    /// Supplies the password hashing engine.
    #[must_use]
    pub fn password_engine(mut self, value: Arc<dyn PasswordEngine>) -> Self {
        self.password_engine = Some(value);
        self
    }

    /// Runs password hashing on `executor` instead of the calling async task.
    /// Hosts with a runtime should always set one; see [`BlockingExecutor`].
    #[must_use]
    pub fn blocking_executor(mut self, executor: Arc<dyn BlockingExecutor>) -> Self {
        self.blocking = Some(executor);
        self
    }

    /// Looks every new password up in `checker`; see
    /// [`AuthServiceBuilder::password_breach_checker`](crate::AuthServiceBuilder::password_breach_checker).
    #[must_use]
    pub fn password_breach_checker(
        mut self,
        checker: Arc<dyn PasswordBreachChecker>,
        mode: BreachCheckMode,
    ) -> Self {
        self.breach = Some((checker, mode));
        self
    }

    /// Also screens passwords after a correct sign-in; see
    /// [`AuthServiceBuilder::login_breach_check`](crate::AuthServiceBuilder::login_breach_check).
    /// A breached password found this way is recorded in this SDK's audit
    /// store unless `check` names another.
    #[must_use]
    pub fn login_breach_check(mut self, check: LoginBreachCheck) -> Self {
        self.login_breach = Some(check);
        self
    }

    /// Supplies the cryptographically secure token generator.
    #[must_use]
    pub fn token_generator(mut self, value: Arc<dyn TokenGenerator>) -> Self {
        self.token_generator = Some(value);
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
    pub fn device_token_key(mut self, value: Arc<DeviceTokenKey>) -> Self {
        self.device_tokens = Some(value);
        self
    }

    /// Supplies the keyed generator and verifier for passwordless email codes.
    #[must_use]
    pub fn email_otp_engine(mut self, value: Arc<dyn EmailOtpCodeEngine>) -> Self {
        self.email_otp_engine = Some(value);
        self
    }

    /// Supplies passwordless email-code persistence and atomic completion.
    #[must_use]
    pub fn email_otp_store(mut self, value: Arc<dyn EmailOtpStore>) -> Self {
        self.email_otp_store = Some(value);
        self
    }

    /// Supplies the versioned authenticated secret vault.
    #[must_use]
    pub fn secret_vault(mut self, value: Arc<dyn SecretVault>) -> Self {
        self.secret_vault = Some(value);
        self
    }

    /// Supplies a deterministic clock, primarily for tests.
    #[must_use]
    pub fn clock(mut self, value: Arc<dyn Clock>) -> Self {
        self.clock = Some(value);
        self
    }

    /// Supplies authentication policy.
    #[must_use]
    pub fn auth_config(mut self, value: AuthConfig) -> Self {
        self.auth_config = Some(value);
        self
    }

    /// Supplies federated registration and explicit account-link policy.
    #[must_use]
    pub fn federation_config(mut self, value: FederationConfig) -> Self {
        self.federation_config = Some(value);
        self
    }

    /// Supplies IAM and API-key policy.
    #[must_use]
    pub fn authorization_config(mut self, value: AuthorizationConfig) -> Self {
        self.authorization_config = Some(value);
        self
    }

    /// Supplies the server-side passkey persistence adapter.
    #[must_use]
    pub fn passkey_store(mut self, value: Arc<dyn PasskeyStore>) -> Self {
        self.passkey_store = Some(value);
        self
    }

    /// Supplies the WebAuthn relying-party implementation.
    #[must_use]
    pub fn webauthn_engine(mut self, value: Arc<dyn WebAuthnEngine>) -> Self {
        self.webauthn_engine = Some(value);
        self
    }

    /// Validates all dependencies and constructs the composed SDK.
    pub fn build(self) -> Result<SdkAuth, AuthError> {
        let auth_store = self.auth_store.ok_or_else(misconfigured)?;
        let auth_flow_store = self.auth_flow_store.ok_or_else(misconfigured)?;
        let federation_store = self.federation_store.ok_or_else(misconfigured)?;
        let iam_store = self.iam_store.ok_or_else(misconfigured)?;
        let audit_store = self.audit_store.ok_or_else(misconfigured)?;
        let rate_limit_store = self.rate_limit_store.ok_or_else(misconfigured)?;
        let leased_event_store = self.leased_event_store.ok_or_else(misconfigured)?;
        if self.unit_of_work_capabilities != Some(UnitOfWorkCapabilities::REQUIRED) {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "storage adapter lacks required atomic journal guarantees",
                false,
            ));
        }
        let (password_engine, token_generator, secret_vault, crypto_metadata) =
            if let Some(provider) = self.crypto_provider {
                if self.password_engine.is_some()
                    || self.token_generator.is_some()
                    || self.secret_vault.is_some()
                {
                    return Err(AuthError::new(
                        ErrorCode::Misconfigured,
                        "crypto provider conflicts with individual crypto capabilities",
                        false,
                    ));
                }
                (
                    provider.password_engine(),
                    provider.token_generator(),
                    provider.secret_vault(),
                    provider.metadata(),
                )
            } else {
                (
                    self.password_engine.ok_or_else(misconfigured)?,
                    self.token_generator.ok_or_else(misconfigured)?,
                    self.secret_vault.ok_or_else(misconfigured)?,
                    CryptoProviderMetadata {
                        provider_id: "legacy-capabilities-v1",
                        sealed_secret_format: 1,
                        fips_validated: false,
                    },
                )
            };
        if crypto_metadata.sealed_secret_format != 1 {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "crypto provider emits an unsupported sealed-secret format",
                false,
            ));
        }
        let clock = self.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let auth_config = self.auth_config.unwrap_or_default();
        auth_config.validate()?;
        let flows = AuthFlowService::new(
            auth_flow_store,
            Arc::clone(&clock),
            auth_config.auth_flow_ttl,
        )?;
        let mut authentication_builder = AuthService::builder()
            .store(auth_store)
            .rate_limit_store(rate_limit_store)
            .password_engine(password_engine)
            .token_generator(Arc::clone(&token_generator))
            .secret_vault(secret_vault)
            .clock(Arc::clone(&clock))
            .config(auth_config.clone());
        if let Some(executor) = self.blocking {
            authentication_builder = authentication_builder.blocking_executor(executor);
        }
        if let Some(sealer) = self.password_sealer {
            authentication_builder = authentication_builder.password_sealer(sealer);
        }
        if let Some(key) = self.device_tokens {
            authentication_builder = authentication_builder.device_token_key(key);
        }
        if let Some(engine) = self.email_otp_engine {
            authentication_builder = authentication_builder.email_otp_engine(engine);
        }
        if let Some(store) = self.email_otp_store {
            authentication_builder = authentication_builder.email_otp_store(store);
        }
        if let Some((checker, mode)) = self.breach {
            authentication_builder = authentication_builder.password_breach_checker(checker, mode);
        }
        if let Some(check) = self.login_breach {
            let check = if check.has_audit_store() {
                check
            } else {
                check.audit_store(Arc::clone(&audit_store))
            };
            authentication_builder = authentication_builder.login_breach_check(check);
        }
        if let Some(signals) = self.signals {
            authentication_builder = authentication_builder.security_signals(signals);
        }
        let legacy_authentication = Arc::new(authentication_builder.build()?);
        let federation = FederationService::with_clock(
            Arc::clone(&legacy_authentication),
            federation_store,
            Arc::clone(&token_generator),
            Arc::clone(&clock),
            self.federation_config.unwrap_or_default(),
        )?;
        let passkeys = match (self.passkey_store, self.webauthn_engine) {
            (Some(store), Some(engine)) => Some(PasskeyService::new(
                store,
                engine,
                Arc::clone(&legacy_authentication),
                Arc::clone(&token_generator),
                Arc::clone(&clock),
                auth_config,
            )?),
            (None, None) => None,
            _ => {
                return Err(AuthError::new(
                    ErrorCode::Misconfigured,
                    "passkey store and WebAuthn provider must be configured together",
                    false,
                ));
            }
        };
        let iam = IamService::new(
            Arc::clone(&iam_store),
            Arc::clone(&legacy_authentication),
            token_generator,
            Arc::clone(&clock),
            self.authorization_config.unwrap_or_default(),
        )?;
        let outbox = OutboxService::new(leased_event_store, Arc::clone(&clock));
        let authorization =
            AuthorizationService::new(iam_store, Arc::clone(&legacy_authentication), clock);
        Ok(SdkAuth {
            identity: IdentityService::new(Arc::clone(&legacy_authentication)),
            authentication: AuthenticationService::new(Arc::clone(&legacy_authentication)),
            federation,
            authenticators: AuthenticatorService::new(Arc::clone(&legacy_authentication)),
            sessions: SessionService::new(Arc::clone(&legacy_authentication)),
            recovery: RecoveryService::new(Arc::clone(&legacy_authentication)),
            audit: AuditService::new(audit_store, iam.clone()),
            outbox,
            crypto_metadata,
            legacy_authentication,
            iam,
            authorization,
            passkeys,
            flows,
        })
    }
}

fn misconfigured() -> AuthError {
    AuthError::new(
        ErrorCode::Misconfigured,
        "required SDK dependency is missing",
        false,
    )
}
