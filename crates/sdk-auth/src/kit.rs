//! Opinionated composition root with secure defaults.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use sdk_auth_core::{
    AuthConfig, AuthorizationConfig, BreachCheckMode, Clock, EmailOtpMode, EmailOtpStore,
    FederationConfig, PasskeyStore, PasswordBreachChecker, PasswordSeal, RateLimitStore,
    RootKeyStore, SdkAuth, SdkAuthBuilder, SdkStore, SecondFactorMethod, WebAuthnEngine,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, Argon2Settings, DeviceTokenKey, OsTokenGenerator, PasswordEngine,
    Purpose, RootKeyring, SoftwareCryptoProvider, VaultKey, XChaCha20Vault,
};
use sdk_auth_error::{AuthError, ErrorCode};
#[cfg(feature = "email-otp")]
use sdk_auth_types::SecretBytes;
#[cfg(any(
    feature = "google",
    feature = "microsoft",
    feature = "github",
    feature = "apple",
    feature = "linkedin"
))]
use sdk_auth_types::SecretString;
use serde::Serialize;

/// Primary sign-in method a deployment accepts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", content = "provider", rename_all = "snake_case")]
#[non_exhaustive]
pub enum LoginMethod {
    /// Email address and password.
    Password,
    /// Passwordless eight-digit code delivered by email.
    EmailOtp,
    /// WebAuthn passkey with mandatory user verification.
    Passkey,
    /// External OAuth 2.0 / OpenID Connect provider, by provider key.
    Provider(String),
}

/// Secret-free description of what this deployment can do.
///
/// Serve it to the login page so it renders only the buttons that work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct EnabledMethods {
    /// Primary sign-in methods, in display order.
    pub primary: Vec<LoginMethod>,
    /// Second factors that can complete an MFA challenge.
    pub second_factors: Vec<SecondFactorMethod>,
    /// Whether a first email code may create an account.
    pub email_otp_sign_up: bool,
}

impl EnabledMethods {
    /// Whether one primary method is enabled.
    #[must_use]
    pub fn allows(&self, method: &LoginMethod) -> bool {
        self.primary.contains(method)
    }

    /// Enabled external provider keys, in registration order.
    pub fn providers(&self) -> impl Iterator<Item = &str> {
        self.primary.iter().filter_map(|method| match method {
            LoginMethod::Provider(id) => Some(id.as_str()),
            _ => None,
        })
    }
}

/// A composed SDK plus the provider registry and method summary.
///
/// Dereferences to [`SdkAuth`], so `auth.identity()`, `auth.authentication()`,
/// `auth.sessions()` and the other façades work directly.
pub struct AuthKit {
    sdk: SdkAuth,
    methods: EnabledMethods,
    health: Vec<HealthProbe>,
    key_checks: Arc<dyn RootKeyStore>,
    counters: Arc<sdk_auth_core::AtomicSecurityCounters>,
    #[cfg(feature = "oauth")]
    providers: sdk_auth_oauth::ProviderRegistry,
    /// The login stage's lookups, stopped with the kit.
    #[cfg(any(feature = "tokio", feature = "breach-check"))]
    _breach_workers: Option<LoginBreachTasks>,
}

/// How many lookups the login stage runs at once.
#[cfg(any(feature = "tokio", feature = "breach-check"))]
const LOGIN_BREACH_WORKERS: usize = 4;

/// The tasks that drain the login stage's queue; aborted on drop, each with
/// the run it has in flight.
#[cfg(any(feature = "tokio", feature = "breach-check"))]
struct LoginBreachTasks {
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// Aborts a run when the task that waits for it ends, so a kit that is
/// dropped leaves no lookup, mark or revocation running behind it.
#[cfg(any(feature = "tokio", feature = "breach-check"))]
struct AbortWithTask(tokio::task::AbortHandle);

#[cfg(any(feature = "tokio", feature = "breach-check"))]
impl Drop for AbortWithTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(any(feature = "tokio", feature = "breach-check"))]
impl LoginBreachTasks {
    fn spawn(
        runtime: &tokio::runtime::Handle,
        worker: &sdk_auth_core::LoginBreachWorker,
        notify: &Arc<tokio::sync::Notify>,
    ) -> Self {
        let tasks = (0..LOGIN_BREACH_WORKERS)
            .map(|_| {
                let worker = worker.clone();
                let notify = Arc::clone(notify);
                let runtime = runtime.clone();
                runtime.clone().spawn(async move {
                    loop {
                        // Each run in a task of its own: a lookup that panics
                        // (a host's own checker) ends that run, not the
                        // worker, and the password is queued again by its
                        // next sign-in.
                        let run = worker.clone();
                        let handle = runtime.spawn(async move {
                            run.run_queued().await;
                        });
                        let _abort = AbortWithTask(handle.abort_handle());
                        if handle.await.is_err_and(|error| error.is_panic()) {
                            // Said without the panic's message, which may
                            // carry what the host's checker was given.
                            tracing::warn!(
                                stage = "login",
                                "a breach lookup panicked and was dropped; the password is queued again by its next sign-in"
                            );
                            // The lookups that were queued behind it have not
                            // run: take them now, not at the next sign-in.
                            continue;
                        }
                        // A wake that came while the queue was drained is
                        // kept as a permit, so no queued lookup waits.
                        notify.notified().await;
                    }
                })
            })
            .collect();
        Self { tasks }
    }
}

#[cfg(any(feature = "tokio", feature = "breach-check"))]
impl Drop for LoginBreachTasks {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl AuthKit {
    /// Records that `backup` holds the root key `generation`, so start-up
    /// stops warning about it. See [`sdk_auth_core::verify_root_key_backup`].
    pub async fn verify_root_key_backup(
        &self,
        backup: &RootKeyring,
        generation: sdk_auth_crypto::Generation,
    ) -> Result<(), AuthError> {
        let now = chrono::Utc::now();
        sdk_auth_core::verify_root_key_backup(self.key_checks.as_ref(), backup, generation, now)
            .await
    }

    /// Starts a builder with secure defaults.
    pub fn builder() -> AuthKitBuilder {
        AuthKitBuilder::default()
    }

    /// Readiness: runs every registered probe, in order, and returns the
    /// first failure. `from_env` registers the PostgreSQL pool and Redis;
    /// add others with [`AuthKitBuilder::health_probe`]. A kit without
    /// probes (memory, SQLite) is always ready. Liveness needs no call.
    pub async fn health_check(&self) -> Result<(), AuthError> {
        for probe in &self.health {
            probe().await?;
        }
        Ok(())
    }

    /// The attack-signal counters of this kit: reused refresh tokens and
    /// trusted-device tokens, failed sign-ins, wrong second factors and
    /// refusals by a limit. See [`Self::security_metrics`].
    #[must_use]
    pub fn security_counters(&self) -> &Arc<sdk_auth_core::AtomicSecurityCounters> {
        &self.counters
    }

    /// The signal counters and the breach check's, in the Prometheus text
    /// format. Closed label values only: no address, email or session.
    #[must_use]
    pub fn security_metrics(&self) -> String {
        self.counters.render(self.sdk.recovery().breach_metrics())
    }

    /// The composed capability façades.
    #[must_use]
    pub const fn sdk(&self) -> &SdkAuth {
        &self.sdk
    }

    /// Consumes the kit and returns the composed SDK.
    #[must_use]
    pub fn into_sdk(self) -> SdkAuth {
        self.sdk
    }

    /// Enabled primary methods and second factors.
    #[must_use]
    pub const fn methods(&self) -> &EnabledMethods {
        &self.methods
    }

    /// Discovered and validated external providers.
    #[cfg(feature = "oauth")]
    #[must_use]
    pub const fn providers(&self) -> &sdk_auth_oauth::ProviderRegistry {
        &self.providers
    }

    /// Adapter for one provider key, used by the server-side callback handler.
    #[cfg(feature = "oauth")]
    #[must_use]
    pub fn provider(&self, id: &str) -> Option<&dyn sdk_auth_oauth::ProviderAdapter> {
        self.providers.adapter(id)
    }
}

/// Background task started by [`AuthKit::spawn_maintenance`] or
/// [`AuthKit::spawn_account_purge`]. Dropping it stops the task.
#[cfg(feature = "tokio")]
#[derive(Debug)]
pub struct MaintenanceHandle {
    task: tokio::task::JoinHandle<()>,
}

#[cfg(feature = "tokio")]
impl MaintenanceHandle {
    /// Stops the task. A batch in flight is cancelled at its next await;
    /// each batch commits on its own, so nothing is left half done.
    pub fn stop(self) {
        drop(self);
    }
}

#[cfg(feature = "tokio")]
impl Drop for MaintenanceHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(feature = "tokio")]
impl AuthKit {
    /// Runs [`SessionService::purge_expired`](sdk_auth_core::SessionService::purge_expired)
    /// every `every`, in batches of 1000 rows per table, until a pass
    /// removes nothing (at most 100 batches per pass). Errors wait for the
    /// next pass. With several replicas, one is enough; two only share the work.
    ///
    /// Fails with `InvalidInput` outside a Tokio runtime, for a zero
    /// interval, or for a retention below `minimum_purge_retention()`.
    pub fn spawn_maintenance(
        &self,
        every: std::time::Duration,
        retention: chrono::Duration,
    ) -> Result<MaintenanceHandle, AuthError> {
        let sessions = self.sdk.sessions().clone();
        if every.is_zero() || retention < sessions.minimum_purge_retention() {
            return Err(AuthError::invalid_input());
        }
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| AuthError::invalid_input())?;
        let task = runtime.spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                for _ in 0..100 {
                    match sessions.purge_expired(retention, 1_000).await {
                        Ok(report) if report.total() > 0 => tokio::task::yield_now().await,
                        _ => break,
                    }
                }
            }
        });
        Ok(MaintenanceHandle { task })
    }

    /// Deletes for good, every `every`, the accounts whose grace period
    /// ended ([`IdentityService::purge_deleted`](sdk_auth_core::IdentityService::purge_deleted)).
    /// A host that lets people delete their account needs this or a schedule
    /// of its own: nothing else removes the data. Errors wait for the next
    /// pass.
    ///
    /// Fails with `InvalidInput` outside a Tokio runtime or for a zero interval.
    pub fn spawn_account_purge(
        &self,
        every: std::time::Duration,
    ) -> Result<MaintenanceHandle, AuthError> {
        if every.is_zero() {
            return Err(AuthError::invalid_input());
        }
        let identity = self.sdk.identity().clone();
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| AuthError::invalid_input())?;
        let task = runtime.spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                for _ in 0..100 {
                    match identity.purge_deleted(100).await {
                        Ok(deleted) if deleted > 0 => tokio::task::yield_now().await,
                        Ok(_) => break,
                        Err(error) => {
                            tracing::warn!(code = ?error.code(), "account purge failed");
                            break;
                        }
                    }
                }
            }
        });
        Ok(MaintenanceHandle { task })
    }
}

#[cfg(feature = "webhooks")]
impl AuthKit {
    /// Delivers outbox events to the configured endpoints in the background:
    /// a pass every `every`, repeated right away while passes make progress
    /// (at most 100 in a row). Several replicas may each run one; outbox
    /// leases keep every event with one of them at a time.
    ///
    /// Fails with `InvalidInput` outside a Tokio runtime or for a zero interval.
    pub fn spawn_webhooks(
        &self,
        config: crate::webhook::WebhookConfig,
        every: std::time::Duration,
    ) -> Result<MaintenanceHandle, AuthError> {
        if every.is_zero() {
            return Err(AuthError::invalid_input());
        }
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| AuthError::invalid_input())?;
        let dispatcher = crate::webhook::WebhookDispatcher::new(self.sdk.outbox().clone(), config);
        let task = runtime.spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                for _ in 0..100 {
                    match dispatcher.dispatch_once().await {
                        Ok(report) if report.delivered + report.dead_lettered > 0 => {
                            tokio::task::yield_now().await;
                        }
                        _ => break,
                    }
                }
            }
        });
        Ok(MaintenanceHandle { task })
    }
}

impl Deref for AuthKit {
    type Target = SdkAuth;

    fn deref(&self) -> &SdkAuth {
        &self.sdk
    }
}

impl fmt::Debug for AuthKit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthKit")
            .field("methods", &self.methods)
            .finish_non_exhaustive()
    }
}

/// Microsoft account audience accepted by the `microsoft` profile.
#[cfg(feature = "microsoft")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MicrosoftAudience {
    /// Personal accounts only (Outlook, Hotmail, Xbox, Skype).
    Consumers,
    /// Any work or school (Entra ID) tenant, never personal accounts.
    Organizations,
    /// Every Entra tenant and personal accounts. Opt in deliberately.
    Common,
    /// Exactly one Entra tenant, by tenant ID.
    Tenant(String),
}

#[cfg(feature = "oauth")]
enum PendingProvider {
    Oidc(Box<sdk_auth_oauth::OidcProviderConfig>),
    #[cfg(feature = "github")]
    GitHub(sdk_auth_oauth::GitHubProviderConfig),
    Custom(
        sdk_auth_oauth::ProviderDescriptor,
        Arc<dyn sdk_auth_oauth::ProviderAdapter>,
    ),
}

type ApplyStore = Box<dyn FnOnce(SdkAuthBuilder) -> SdkAuthBuilder + Send>;

struct StoreParts {
    apply: ApplyStore,
    key_checks: Arc<dyn RootKeyStore>,
    email_otp: Option<Arc<dyn EmailOtpStore>>,
    passkey: Option<Arc<dyn PasskeyStore>>,
}

/// Readiness check registered with [`AuthKitBuilder::health_probe`].
pub type HealthProbe = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AuthError>> + Send>>
        + Send
        + Sync,
>;

/// The breach source a kit gets: the default of its features, none, or the
/// host's.
#[derive(Default)]
enum BreachSetting {
    /// HIBP Pwned Passwords in `api` mode with the feature `breach-check`;
    /// none without it.
    #[default]
    Default,
    Off,
    Source(Arc<dyn PasswordBreachChecker>, BreachCheckMode),
}

type BreachSource = (Arc<dyn PasswordBreachChecker>, BreachCheckMode);

impl BreachSetting {
    /// The checker and mode to inject, if any. Makes no request.
    fn resolve(self) -> Result<Option<BreachSource>, AuthError> {
        Ok(match self {
            Self::Off => None,
            Self::Source(checker, mode) => Some((checker, mode)),
            #[cfg(feature = "breach-check")]
            Self::Default => {
                let checker: Arc<dyn PasswordBreachChecker> =
                    Arc::new(crate::breach::HibpBreachChecker::new()?);
                Some((checker, BreachCheckMode::Api))
            }
            #[cfg(not(feature = "breach-check"))]
            Self::Default => None,
        })
    }
}

/// Builder for [`AuthKit`].
///
/// Required: one vault key ([`Self::vault_key`], [`Self::keyring`] or
/// [`Self::ephemeral_dev_keys`]) and one store ([`Self::store`]). Everything
/// else has a secure default.
#[must_use]
#[derive(Default)]
pub struct AuthKitBuilder {
    store: Option<StoreParts>,
    active_vault_key: Option<VaultKey>,
    retired_vault_keys: Vec<VaultKey>,
    keyring: Option<Arc<RootKeyring>>,
    password_seal: Option<PasswordSeal>,
    dev_keys: bool,
    argon2: Option<Argon2Settings>,
    password_engine: Option<Arc<dyn PasswordEngine>>,
    auth_config: AuthConfig,
    federation_config: Option<FederationConfig>,
    authorization_config: Option<AuthorizationConfig>,
    rate_limit_store: Option<Arc<dyn RateLimitStore>>,
    email_otp_store: Option<Arc<dyn EmailOtpStore>>,
    passkey_store: Option<Arc<dyn PasskeyStore>>,
    clock: Option<Arc<dyn Clock>>,
    session_issued_after: Option<chrono::DateTime<chrono::Utc>>,
    password_min_length: Option<usize>,
    password_context_words: Vec<String>,
    app_name: Option<String>,
    breach_check: BreachSetting,
    /// `None` until [`AuthKitBuilder::compromised_password`] names one:
    /// `require_change`, where it can run.
    #[cfg(any(feature = "tokio", feature = "breach-check"))]
    compromised_password: Option<sdk_auth_core::CompromisedPasswordPolicy>,
    #[cfg(any(feature = "tokio", feature = "breach-check"))]
    breach_recheck_after: Option<chrono::Duration>,
    #[cfg(any(feature = "tokio", feature = "breach-check"))]
    breach_marks: Option<Arc<dyn sdk_auth_core::BreachMarks>>,
    deferred_error: Option<AuthError>,
    health: Vec<HealthProbe>,
    #[cfg(feature = "email-otp")]
    email_otp_mode: Option<EmailOtpMode>,
    #[cfg(feature = "email-otp")]
    email_otp_key: Option<SecretBytes>,
    passkey_engine: Option<Arc<dyn WebAuthnEngine>>,
    #[cfg(feature = "passkey")]
    passkey_realms: Vec<sdk_auth_webauthn::WebAuthnRealmConfig>,
    #[cfg(feature = "oauth")]
    providers: Vec<PendingProvider>,
    #[cfg(feature = "tokio")]
    inline_hashing: bool,
    #[cfg(feature = "tokio")]
    max_concurrent_hashes: Option<std::num::NonZeroUsize>,
    #[cfg(feature = "tokio")]
    hash_queue_timeout: Option<std::time::Duration>,
}

impl AuthKitBuilder {
    // ----- keys -----------------------------------------------------------

    /// Sets the active vault key that seals MFA seeds and idempotency receipts.
    pub fn vault_key(mut self, key: VaultKey) -> Self {
        self.active_vault_key = Some(key);
        self
    }

    /// Adds an older key that may still open existing ciphertexts during rotation.
    ///
    /// Remove it only after `mfa().rewrap_mfa_secrets` has moved every
    /// ciphertext to the active key.
    pub fn retired_vault_key(mut self, key: VaultKey) -> Self {
        self.retired_vault_keys.push(key);
        self
    }

    /// Derives the vault key, and the email-code pepper when
    /// `email_otp_key` was not called, from a root keyring.
    ///
    /// With an active generation, its key seals; the other generations, the
    /// key of [`Self::vault_key`] and the retired ones only open, so data
    /// sealed before the root existed stays readable. With every root on
    /// standby, [`Self::vault_key`] is still required and still seals.
    ///
    /// For any other purpose take [`RootKeyring::active_subkey`].
    pub fn keyring(mut self, keyring: Arc<RootKeyring>) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Seals each password hash to its account with the active key of
    /// [`Self::keyring`], so a hash copied from another account, or written
    /// by someone without the root key, signs nobody in. Without this call
    /// sealed passwords open and none is sealed.
    ///
    /// Start with [`PasswordSeal::AcceptLegacy`] on every instance, call
    /// `mfa().reseal_passwords` until it moves none, then change to
    /// [`PasswordSeal::Require`]. A version before 0.11 cannot read a sealed
    /// password.
    pub fn password_seal(mut self, seal: PasswordSeal) -> Self {
        self.password_seal = Some(seal);
        self
    }

    /// Generates random keys for every key that was not supplied.
    ///
    /// **Development and tests only.** Secrets sealed with these keys cannot be
    /// opened after the process restarts.
    pub fn ephemeral_dev_keys(mut self) -> Self {
        self.dev_keys = true;
        self
    }

    /// Adds a readiness probe run by [`AuthKit::health_check`], for a store
    /// or dependency the kit cannot reach through its ports.
    pub fn health_probe(mut self, probe: HealthProbe) -> Self {
        self.health.push(probe);
        self
    }

    // ----- storage --------------------------------------------------------

    /// Uses one built-in store (memory, SQLite or PostgreSQL) for every port,
    /// including email-OTP and passkey persistence.
    pub fn store<T>(mut self, store: Arc<T>) -> Self
    where
        T: SdkStore + EmailOtpStore + PasskeyStore + 'static,
    {
        let email_otp: Arc<dyn EmailOtpStore> = store.clone();
        let passkey: Arc<dyn PasskeyStore> = store.clone();
        self.store = Some(StoreParts {
            key_checks: store.clone(),
            apply: Box::new(move |builder| builder.store(store)),
            email_otp: Some(email_otp),
            passkey: Some(passkey),
        });
        self
    }

    /// Uses a third-party store that implements only the mandatory ports.
    ///
    /// Email OTP and passkeys then need [`Self::email_otp_store`] and
    /// [`Self::passkey_store`].
    pub fn custom_store<T>(mut self, store: Arc<T>) -> Self
    where
        T: SdkStore + 'static,
    {
        self.store = Some(StoreParts {
            key_checks: store.clone(),
            apply: Box::new(move |builder| builder.store(store)),
            email_otp: None,
            passkey: None,
        });
        self
    }

    /// Overrides email-OTP persistence.
    pub fn email_otp_store(mut self, store: Arc<dyn EmailOtpStore>) -> Self {
        self.email_otp_store = Some(store);
        self
    }

    /// Overrides passkey persistence.
    pub fn passkey_store(mut self, store: Arc<dyn PasskeyStore>) -> Self {
        self.passkey_store = Some(store);
        self
    }

    /// Uses a dedicated, shared rate limiter (for example Redis) for login throttling.
    pub fn rate_limit_store(mut self, store: Arc<dyn RateLimitStore>) -> Self {
        self.rate_limit_store = Some(store);
        self
    }

    // ----- policy ---------------------------------------------------------

    /// Replaces the whole authentication policy.
    pub fn auth_config(mut self, config: AuthConfig) -> Self {
        self.auth_config = config;
        self
    }

    /// Adjusts the default policy in place.
    ///
    /// ```no_run
    /// # use sdk_auth::prelude::*;
    /// let builder = AuthKit::builder().configure(|policy| {
    ///     policy.session_ttl = sdk_auth::chrono::Duration::days(1);
    ///     policy.require_verified_email = true;
    /// });
    /// ```
    pub fn configure(mut self, adjust: impl FnOnce(&mut AuthConfig)) -> Self {
        adjust(&mut self.auth_config);
        self
    }

    /// Federated registration and account-link policy.
    pub fn federation_config(mut self, config: FederationConfig) -> Self {
        self.federation_config = Some(config);
        self
    }

    /// API-key and IAM policy.
    pub fn authorization_config(mut self, config: AuthorizationConfig) -> Self {
        self.authorization_config = Some(config);
        self
    }

    /// Custom Argon2id cost. Values below the OWASP minimum are rejected.
    pub fn argon2(mut self, settings: Argon2Settings) -> Self {
        self.argon2 = Some(settings);
        self
    }

    /// Replaces the password engine entirely (for example an HSM-backed one).
    pub fn password_engine(mut self, engine: Arc<dyn PasswordEngine>) -> Self {
        self.password_engine = Some(engine);
        self
    }

    /// Refuses sessions created before `floor`, even ones the database still
    /// marks active. Set it to the restore time after restoring a backup, or
    /// to now after a key compromise. Keep it outside the database. Survives
    /// a later [`Self::auth_config`]; when both set a floor, the later wins.
    pub fn session_issued_after(mut self, floor: chrono::DateTime<chrono::Utc>) -> Self {
        self.session_issued_after = Some(floor);
        self
    }

    /// The fewest characters, counted as Unicode scalar values, a new
    /// password may have: 8 to 64, default 12. Otherwise [`Self::build`]
    /// fails with `MISCONFIGURED`. Survives a later [`Self::auth_config`].
    pub fn password_min_length(mut self, chars: usize) -> Self {
        self.password_min_length = Some(chars);
        self
    }

    /// Words a new password must not be, besides the account's email: the
    /// product, company or brand names users would reach for. Compared whole
    /// after case, separators and up to four digits and four symbols at each
    /// end are set aside. At most 100 words, each of 3 to 64 characters;
    /// otherwise [`Self::build`] fails with `MISCONFIGURED`. Survives a later
    /// [`Self::auth_config`].
    pub fn password_context_words<I, S>(mut self, words: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.password_context_words
            .extend(words.into_iter().map(Into::into));
        self
    }

    /// The name users see for the service, which a new password must not be
    /// either. Survives a later [`Self::auth_config`].
    pub fn app_name(mut self, name: impl Into<String>) -> Self {
        self.app_name = Some(name.into());
        self
    }

    /// Looks every new password up in `checker` (sign-up, set, change and
    /// reset), after the local rules and before hashing, so a breached
    /// password is refused with `password_rejected:compromised`. `mode`
    /// decides what an outage of the source does: [`BreachCheckMode::Api`]
    /// accepts the password, [`BreachCheckMode::Strict`] refuses it with the
    /// retryable `DEPENDENCY_UNAVAILABLE`.
    ///
    /// Without this call, a kit built with the feature `breach-check` (a
    /// default feature) uses `sdk_auth::breach::HibpBreachChecker` against
    /// the Pwned Passwords API in `api` mode; without the feature, it makes
    /// no lookup. [`Self::breach_check_off`] turns the lookup off.
    pub fn breach_check(
        mut self,
        checker: Arc<dyn PasswordBreachChecker>,
        mode: BreachCheckMode,
    ) -> Self {
        self.breach_check = BreachSetting::Source(checker, mode);
        self
    }

    /// Looks no password up: no request leaves for a breach source. Tests
    /// and hosts without internet access use it, or point
    /// [`Self::breach_check`] at a local source.
    pub fn breach_check_off(mut self) -> Self {
        self.breach_check = BreachSetting::Off;
        self
    }

    /// What a correct password sign-in does when the account's password is
    /// known to be breached; [`RequireChange`](sdk_auth_core::CompromisedPasswordPolicy::RequireChange)
    /// by default. Given a breach source and a Tokio runtime, the kit looks
    /// the account's password up after each correct sign-in (once per
    /// password and recheck period, in four background tasks) and marks a
    /// breached one. [`Off`](sdk_auth_core::CompromisedPasswordPolicy::Off)
    /// turns that stage off; new passwords are still looked up.
    ///
    /// Naming `RequireChange` or `Flag` is a promise that the stage runs:
    /// `build` stops with `MISCONFIGURED` when there is no breach source
    /// ([`Self::breach_check`], or the default of the feature `breach-check`)
    /// or no Tokio runtime to run the lookups in. Without this call the
    /// default, `RequireChange`, only logs a warning when the stage cannot
    /// run for want of a runtime.
    #[cfg(any(feature = "tokio", feature = "breach-check"))]
    pub fn compromised_password(
        mut self,
        policy: sdk_auth_core::CompromisedPasswordPolicy,
    ) -> Self {
        self.compromised_password = Some(policy);
        self
    }

    /// How long a sign-in's breach mark is trusted before the password is
    /// looked up again: 1 to 90 days, 30 by default.
    #[cfg(any(feature = "tokio", feature = "breach-check"))]
    pub fn breach_recheck_after(mut self, period: chrono::Duration) -> Self {
        self.breach_recheck_after = Some(period);
        self
    }

    /// Where sign-in breach marks are kept; in process memory (100 000 at
    /// most) by default. Give replicas one shared store, such as the Redis
    /// rate limiter, so a password is looked up once, not once per replica.
    #[cfg(any(feature = "tokio", feature = "breach-check"))]
    pub fn breach_marks(mut self, marks: Arc<dyn sdk_auth_core::BreachMarks>) -> Self {
        self.breach_marks = Some(marks);
        self
    }

    /// Deterministic clock for tests.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Enables or disables moving Argon2 off Tokio worker threads (default on).
    #[cfg(feature = "tokio")]
    pub fn offload_hashing(mut self, enabled: bool) -> Self {
        self.inline_hashing = !enabled;
        self
    }

    /// Caps concurrent Argon2 calls (default: one per CPU, at least two;
    /// at most 256). Each call holds ~19 MiB, so the cap bounds hashing
    /// memory; extra logins wait without holding a thread.
    #[cfg(feature = "tokio")]
    pub fn max_concurrent_hashes(mut self, limit: std::num::NonZeroUsize) -> Self {
        self.max_concurrent_hashes = Some(limit);
        self
    }

    /// How long a login waits for a hashing slot (default 2 s, 100 ms to
    /// 30 s). Past it the call fails with the retryable `POOL_EXHAUSTED`
    /// error, which HTTP adapters answer with `503`.
    #[cfg(feature = "tokio")]
    pub fn hash_queue_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.hash_queue_timeout = Some(timeout);
        self
    }

    // ----- login methods --------------------------------------------------

    /// Enables passwordless email codes.
    ///
    /// [`EmailOtpMode::ExistingUsersOnly`] signs in existing accounts only;
    /// [`EmailOtpMode::SignInOrSignUp`] also creates accounts.
    #[cfg(feature = "email-otp")]
    pub fn email_otp(mut self, mode: EmailOtpMode) -> Self {
        self.email_otp_mode = Some(mode);
        self
    }

    /// Dedicated 32-byte pepper for email codes. Keep it apart from the vault key.
    #[cfg(feature = "email-otp")]
    pub fn email_otp_key(mut self, key: SecretBytes) -> Self {
        self.email_otp_key = Some(key);
        self
    }

    /// Enables passkeys with a verifier of your own, instead of the built-in
    /// one of [`Self::passkey_realm`] (feature `passkey`, native OpenSSL).
    /// Give one or the other.
    pub fn passkey_engine(mut self, engine: Arc<dyn WebAuthnEngine>) -> Self {
        self.passkey_engine = Some(engine);
        self
    }

    /// Adds one WebAuthn relying party (one per realm).
    #[cfg(feature = "passkey")]
    pub fn passkey_realm(mut self, config: sdk_auth_webauthn::WebAuthnRealmConfig) -> Self {
        self.passkey_realms.push(config);
        self
    }

    /// Adds "Sign in with Google" (OpenID Connect).
    #[cfg(feature = "google")]
    pub fn google(
        self,
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let config =
            sdk_auth_oauth::OidcProviderConfig::google(client_id, client_secret, redirect_uri);
        self.push_oidc(config)
    }

    /// Adds "Sign in with Microsoft" for the chosen audience.
    #[cfg(feature = "microsoft")]
    pub fn microsoft(
        self,
        audience: MicrosoftAudience,
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Self {
        use sdk_auth_oauth::OidcProviderConfig as Config;
        let config = match audience {
            MicrosoftAudience::Consumers => {
                Config::microsoft_consumers(client_id, client_secret, redirect_uri)
            }
            MicrosoftAudience::Organizations => {
                Config::microsoft_organizations(client_id, client_secret, redirect_uri)
            }
            MicrosoftAudience::Common => {
                Config::microsoft_common(client_id, client_secret, redirect_uri)
            }
            MicrosoftAudience::Tenant(tenant) => {
                Config::microsoft_tenant(&tenant, client_id, client_secret, redirect_uri)
            }
        };
        self.push_oidc(config)
    }

    /// Adds "Sign in with GitHub" (OAuth App, minimal `read:user user:email` scopes).
    ///
    /// GitHub requires a `User-Agent`; use your application name.
    #[cfg(feature = "github")]
    pub fn github(
        mut self,
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
        user_agent: impl Into<String>,
    ) -> Self {
        match sdk_auth_oauth::GitHubProviderConfig::new(
            client_id,
            client_secret,
            redirect_uri,
            user_agent,
        ) {
            Ok(config) => self.providers.push(PendingProvider::GitHub(config)),
            Err(error) => self.defer(error),
        }
        self
    }

    /// Adds "Sign in with Apple".
    ///
    /// `client_secret` is the ES256 JWT that Apple requires, generated and
    /// rotated by the host from its Apple private key.
    #[cfg(feature = "apple")]
    pub fn apple(
        self,
        client_id: impl Into<String>,
        client_secret_jwt: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let config =
            sdk_auth_oauth::OidcProviderConfig::apple(client_id, client_secret_jwt, redirect_uri);
        self.push_oidc(config)
    }

    /// Adds "Sign in with LinkedIn" (OpenID Connect).
    #[cfg(feature = "linkedin")]
    pub fn linkedin(
        self,
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let config =
            sdk_auth_oauth::OidcProviderConfig::linkedin(client_id, client_secret, redirect_uri);
        self.push_oidc(config)
    }

    /// Adds any OpenID Connect issuer (Keycloak, Okta, Auth0, Zitadel,
    /// Authentik, GitLab, a corporate IdP, ...).
    #[cfg(feature = "oauth")]
    pub fn oidc(mut self, config: sdk_auth_oauth::OidcProviderConfig) -> Self {
        self.providers.push(PendingProvider::Oidc(Box::new(config)));
        self
    }

    /// Adds a host-implemented provider adapter.
    #[cfg(feature = "oauth")]
    pub fn provider(
        mut self,
        descriptor: sdk_auth_oauth::ProviderDescriptor,
        adapter: Arc<dyn sdk_auth_oauth::ProviderAdapter>,
    ) -> Self {
        self.providers
            .push(PendingProvider::Custom(descriptor, adapter));
        self
    }

    #[cfg(any(
        feature = "google",
        feature = "microsoft",
        feature = "apple",
        feature = "linkedin"
    ))]
    fn push_oidc(mut self, config: Result<sdk_auth_oauth::OidcProviderConfig, AuthError>) -> Self {
        match config {
            Ok(config) => self.providers.push(PendingProvider::Oidc(Box::new(config))),
            Err(error) => self.defer(error),
        }
        self
    }

    #[cfg(any(
        feature = "google",
        feature = "microsoft",
        feature = "github",
        feature = "apple",
        feature = "linkedin"
    ))]
    fn defer(&mut self, error: AuthError) {
        if self.deferred_error.is_none() {
            self.deferred_error = Some(error);
        }
    }

    // ----- build ----------------------------------------------------------

    /// Validates the configuration, discovers OIDC providers and composes the SDK.
    ///
    /// Provider discovery performs network requests. With a root keyring, the
    /// store is asked whether it knows these root keys, and a different key
    /// under a known generation fails with `Misconfigured`.
    pub async fn build(self) -> Result<AuthKit, AuthError> {
        if let Some(error) = self.deferred_error {
            return Err(error);
        }
        let store = self
            .store
            .ok_or_else(|| misconfigured("a store is required"))?;
        let (root_key_id, mut keys) = match &self.keyring {
            Some(keyring) => {
                if keyring.is_published_test() {
                    tracing::warn!(
                        "the root keyring holds the published test keys: anyone can derive every key of this deployment"
                    );
                }
                keyring.vault_keys(Purpose::Vault)?
            }
            None => (None, Vec::new()),
        };
        let now = self
            .clock
            .as_ref()
            .map_or_else(chrono::Utc::now, |clock| clock.now());
        if let Some(keyring) = &self.keyring {
            let vault_keys = self.active_vault_key.iter().chain(&self.retired_vault_keys);
            let same = vault_keys
                .into_iter()
                .any(|key| keyring.matches_vault_key(key));
            #[cfg(feature = "email-otp")]
            let same = same
                || self
                    .email_otp_key
                    .as_ref()
                    .is_some_and(|key| keyring.matches(key.expose_secret()));
            if same {
                return Err(misconfigured("every key must differ from the root keys"));
            }
        }
        let keyring = self.keyring.as_deref();
        let password_sealer = sdk_auth_core::password_sealer(keyring, self.password_seal, now)?;
        let key_checks = Arc::clone(&store.key_checks);
        let configured = match (self.active_vault_key, &root_key_id, self.dev_keys) {
            (Some(key), _, _) => Some(key),
            (None, Some(_), _) => None,
            (None, None, true) => Some(crate::keys::ephemeral_vault_key()?),
            (None, None, false) => return Err(misconfigured("a vault key is required")),
        };
        // An active root seals; the configured key then only opens.
        let active_key_id = root_key_id
            .or_else(|| configured.as_ref().map(|key| key.id().to_owned()))
            .ok_or_else(|| misconfigured("a vault key is required"))?;
        keys.extend(configured);
        keys.extend(self.retired_vault_keys);
        let vault = XChaCha20Vault::new(active_key_id, keys)?;

        let password_engine: Arc<dyn PasswordEngine> = match self.password_engine {
            Some(engine) => engine,
            None => Arc::new(match self.argon2 {
                Some(settings) => Argon2PasswordEngine::new(settings)?,
                None => Argon2PasswordEngine::recommended()?,
            }),
        };
        let crypto = SoftwareCryptoProvider::new(
            password_engine,
            Arc::new(OsTokenGenerator),
            Arc::new(vault),
        );

        let device_key = match &self.keyring {
            Some(keyring) => keyring.active_subkey(Purpose::DeviceCookie)?,
            None => None,
        };
        let mut auth_config = self.auth_config;
        if let Some(chars) = self.password_min_length {
            auth_config.password_policy = auth_config
                .password_policy
                .with_min_chars(chars)
                .map_err(|_| {
                    misconfigured(
                        "password minimum length (SDK_AUTH_PASSWORD_MIN_LENGTH) must be 8 to 64",
                    )
                })?;
        }
        if !self.password_context_words.is_empty() {
            auth_config.password_policy = auth_config
                .password_policy
                .with_context_words(&self.password_context_words)
                .map_err(|_| {
                    misconfigured(
                        "password context words (SDK_AUTH_PASSWORD_CONTEXT_WORDS): at most 100, each of 3 to 64 characters",
                    )
                })?;
        }
        if let Some(name) = &self.app_name {
            auth_config.password_policy = auth_config.password_policy.with_app_name(name);
        }
        if let Some(floor) = self.session_issued_after {
            auth_config.session_issued_after = Some(
                auth_config
                    .session_issued_after
                    .map_or(floor, |configured| configured.max(floor)),
            );
        }
        #[cfg(feature = "email-otp")]
        if let Some(mode) = self.email_otp_mode {
            auth_config.email_otp_mode = mode;
        }
        let email_otp_mode = auth_config.email_otp_mode;
        let email_otp_store = self.email_otp_store.or(store.email_otp);
        let passkey_store = self.passkey_store.or(store.passkey);

        let mut builder = (store.apply)(SdkAuth::builder())
            .crypto_provider(Arc::new(crypto))
            .auth_config(auth_config);
        if let Some(sealer) = password_sealer {
            builder = builder.password_sealer(sealer);
        }
        if let Some(key) = device_key {
            builder = builder.device_token_key(Arc::new(DeviceTokenKey::new(&key)?));
        }
        if let Some(rate_limit_store) = self.rate_limit_store {
            builder = builder.rate_limit_store(rate_limit_store);
        }
        if let Some(config) = self.federation_config {
            builder = builder.federation_config(config);
        }
        if let Some(config) = self.authorization_config {
            builder = builder.authorization_config(config);
        }
        if let Some(clock) = self.clock {
            builder = builder.clock(clock);
        }
        let breach = self.breach_check.resolve()?;
        // The login stage needs a source and a runtime for its tasks. Its
        // settings are checked either way.
        #[cfg(any(feature = "tokio", feature = "breach-check"))]
        let login_breach = {
            let notify = Arc::new(tokio::sync::Notify::new());
            let wake = {
                let notify = Arc::clone(&notify);
                Arc::new(move || notify.notify_one())
            };
            let named = self.compromised_password;
            let policy = named.unwrap_or_default();
            let mut check = sdk_auth_core::LoginBreachCheck::new(policy, wake)
                .revoke_pause(Arc::new(|pause| Box::pin(tokio::time::sleep(pause))));
            if let Some(period) = self.breach_recheck_after {
                check = check.recheck_after(period)?;
            }
            if let Some(marks) = self.breach_marks {
                check = check.marks(marks);
            }
            match (&breach, tokio::runtime::Handle::try_current()) {
                (Some(_), Ok(runtime))
                    if policy != sdk_auth_core::CompromisedPasswordPolicy::Off =>
                {
                    builder = builder.login_breach_check(check);
                    Some((runtime, notify, policy))
                }
                (source, runtime) => {
                    // A policy that was named is a promise that the check
                    // runs; the default is not, so it only says why it does
                    // not.
                    if policy != sdk_auth_core::CompromisedPasswordPolicy::Off {
                        if named.is_some() && source.is_none() {
                            return Err(misconfigured(
                                "compromised password policy (SDK_AUTH_COMPROMISED_PASSWORD) needs a breach source: call breach_check, or name the policy off",
                            ));
                        }
                        if runtime.is_err() && source.is_some() {
                            if named.is_some() {
                                return Err(misconfigured(
                                    "compromised password policy (SDK_AUTH_COMPROMISED_PASSWORD) needs a Tokio runtime for its lookups: build the kit inside one, or name the policy off",
                                ));
                            }
                            #[cfg(feature = "breach-check")]
                            tracing::warn!(
                                "the password check after a sign-in is off: the kit was built outside a Tokio runtime, which its lookups need; build it inside one, or name the policy off"
                            );
                        }
                    }
                    None
                }
            }
        };
        // One line at startup: the mode, the source's host (never a URL) and
        // what a correct sign-in with a breached password does.
        #[cfg(feature = "breach-check")]
        match &breach {
            Some((checker, mode)) => tracing::info!(
                mode = mode.as_str(),
                source = checker.source_host().unwrap_or("custom"),
                after_sign_in = login_breach
                    .as_ref()
                    .map_or("off", |(_, _, policy)| policy.as_str()),
                "password breach check"
            ),
            None => tracing::info!(mode = "off", "password breach check"),
        }
        if let Some((checker, mode)) = breach {
            builder = builder.password_breach_checker(checker, mode);
        }
        #[cfg(feature = "tokio")]
        if !self.inline_hashing {
            let mut executor = match self.max_concurrent_hashes {
                Some(limit) if !sdk_auth_crypto::CONCURRENT_HASHES.contains(&limit.get()) => {
                    return Err(misconfigured("max_concurrent_hashes must be 1 to 256"));
                }
                Some(limit) => sdk_auth_crypto::TokioBlockingExecutor::new(limit),
                None => sdk_auth_crypto::TokioBlockingExecutor::recommended(),
            };
            if let Some(timeout) = self.hash_queue_timeout {
                let millis = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                if !sdk_auth_crypto::HASH_QUEUE_TIMEOUT_MS.contains(&millis) {
                    return Err(misconfigured("hash_queue_timeout must be 100 ms to 30 s"));
                }
                executor = executor.with_queue_timeout(timeout);
            }
            builder = builder.blocking_executor(Arc::new(executor));
        }

        if email_otp_mode != EmailOtpMode::Disabled {
            #[cfg(feature = "email-otp")]
            {
                let derived = match (&self.email_otp_key, &self.keyring) {
                    (None, Some(keyring)) => keyring.active_subkey(Purpose::EmailOtp)?,
                    _ => None,
                };
                let key = match (self.email_otp_key.or(derived), self.dev_keys) {
                    (Some(key), _) => key,
                    (None, true) => crate::keys::random_secret(),
                    (None, false) => return Err(misconfigured("email OTP requires a 32-byte key")),
                };
                let otp_store = email_otp_store
                    .ok_or_else(|| misconfigured("the store cannot persist email codes"))?;
                builder = builder
                    .email_otp_engine(Arc::new(sdk_auth_crypto::Blake3EmailOtpEngine::new(key)?))
                    .email_otp_store(otp_store);
            }
            #[cfg(not(feature = "email-otp"))]
            {
                let _ = email_otp_store;
                return Err(misconfigured(
                    "email OTP is configured but the `email-otp` feature is disabled",
                ));
            }
        }

        #[cfg(feature = "passkey")]
        let passkey_engine = match (self.passkey_engine, self.passkey_realms.is_empty()) {
            (engine, true) => engine,
            (None, false) => Some(Arc::new(sdk_auth_webauthn::WebAuthnRegistry::new(
                self.passkey_realms,
            )?) as Arc<dyn WebAuthnEngine>),
            (Some(_), false) => {
                return Err(misconfigured(
                    "give passkey_engine or passkey_realm, not both",
                ));
            }
        };
        #[cfg(not(feature = "passkey"))]
        let passkey_engine = self.passkey_engine;
        let passkeys_enabled = passkey_engine.is_some();
        if let Some(engine) = passkey_engine {
            let store =
                passkey_store.ok_or_else(|| misconfigured("the store cannot persist passkeys"))?;
            builder = builder.passkey_store(store).webauthn_engine(engine);
        }

        #[cfg(feature = "oauth")]
        let providers = register_providers(self.providers).await?;

        let counters = Arc::new(sdk_auth_core::AtomicSecurityCounters::new());
        let sdk = builder.security_signals(counters.clone()).build()?;
        // Last: a configuration refused above must not leave its key recorded.
        sdk_auth_core::check_root_keys(key_checks.as_ref(), self.keyring.as_deref(), now).await?;
        #[cfg(any(feature = "tokio", feature = "breach-check"))]
        let breach_workers = login_breach.and_then(|(runtime, notify, _)| {
            let worker = sdk.authentication().login_breach_worker()?;
            Some(LoginBreachTasks::spawn(&runtime, &worker, &notify))
        });

        let mut primary = vec![LoginMethod::Password];
        if email_otp_mode != EmailOtpMode::Disabled {
            primary.push(LoginMethod::EmailOtp);
        }
        if passkeys_enabled {
            primary.push(LoginMethod::Passkey);
        }
        #[cfg(feature = "oauth")]
        primary.extend(
            providers
                .descriptors()
                .map(|descriptor| LoginMethod::Provider(descriptor.id().as_str().to_owned())),
        );
        Ok(AuthKit {
            sdk,
            counters,
            health: self.health,
            key_checks: store.key_checks,
            methods: EnabledMethods {
                primary,
                second_factors: vec![SecondFactorMethod::Totp, SecondFactorMethod::RecoveryCode],
                email_otp_sign_up: email_otp_mode == EmailOtpMode::SignInOrSignUp,
            },
            #[cfg(feature = "oauth")]
            providers,
            #[cfg(any(feature = "tokio", feature = "breach-check"))]
            _breach_workers: breach_workers,
        })
    }
}

#[cfg(feature = "oauth")]
async fn register_providers(
    pending: Vec<PendingProvider>,
) -> Result<sdk_auth_oauth::ProviderRegistry, AuthError> {
    let mut registry = sdk_auth_oauth::ProviderRegistry::new();
    for provider in pending {
        match provider {
            PendingProvider::Oidc(config) => {
                let descriptor = config.descriptor().clone();
                let adapter = sdk_auth_oauth::OidcProvider::discover(*config).await?;
                registry.register(descriptor, Arc::new(adapter))?;
            }
            #[cfg(feature = "github")]
            PendingProvider::GitHub(config) => {
                let descriptor =
                    sdk_auth_oauth::built_in_provider(sdk_auth_oauth::BuiltInProvider::GitHub);
                let adapter = sdk_auth_oauth::GitHubProvider::new(config)?;
                registry.register(descriptor, Arc::new(adapter))?;
            }
            PendingProvider::Custom(descriptor, adapter) => {
                registry.register(descriptor, adapter)?;
            }
        }
    }
    Ok(registry)
}

fn misconfigured(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

#[cfg(test)]
mod breach_default_tests {
    use super::*;

    /// Without `.breach_check(...)`, the feature `breach-check` gives the kit
    /// HIBP Pwned Passwords at the default URL in `api` mode. Resolving it
    /// makes no request.
    #[cfg(feature = "breach-check")]
    #[test]
    fn the_default_source_is_hibp_in_api_mode() -> Result<(), AuthError> {
        let builder = AuthKitBuilder::default();
        assert!(matches!(builder.breach_check, BreachSetting::Default));
        let (checker, mode) = builder
            .breach_check
            .resolve()?
            .ok_or_else(|| misconfigured("no default breach source"))?;
        assert_eq!(mode, BreachCheckMode::Api);
        assert_eq!(checker.source_host(), Some("api.pwnedpasswords.com"));
        assert_eq!(
            crate::breach::DEFAULT_BREACH_CHECK_URL,
            "https://api.pwnedpasswords.com/range/"
        );
        Ok(())
    }

    #[cfg(not(feature = "breach-check"))]
    #[test]
    fn without_the_feature_there_is_no_default_source() -> Result<(), AuthError> {
        assert!(BreachSetting::Default.resolve()?.is_none());
        Ok(())
    }

    #[test]
    fn off_turns_the_source_off() -> Result<(), AuthError> {
        let builder = AuthKitBuilder::default().breach_check_off();
        assert!(builder.breach_check.resolve()?.is_none());
        Ok(())
    }

    /// The built kit has the default source and has not used it.
    #[cfg(all(feature = "breach-check", feature = "memory"))]
    #[tokio::test]
    async fn a_kit_starts_with_the_source_unused() -> Result<(), AuthError> {
        let kit = AuthKit::builder()
            .ephemeral_dev_keys()
            .store(crate::storage::memory())
            .build()
            .await?;
        assert_eq!(
            kit.recovery().breach_check_counts(),
            Some(sdk_auth_core::BreachCheckCounts::default())
        );
        let off = AuthKit::builder()
            .ephemeral_dev_keys()
            .store(crate::storage::memory())
            .breach_check_off()
            .build()
            .await?;
        assert_eq!(off.recovery().breach_check_counts(), None);
        Ok(())
    }
}
