//! Builder options of `AuthKit` that the quick-start tests leave out:
//! readiness probes, policy overrides, custom engines, clocks and rate
//! limiters, provider profiles validated before discovery, and the guards of
//! the background workers.
#![cfg(feature = "memory")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sdk_auth::chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth::crypto::{Argon2PasswordEngine, Argon2Settings, PasswordEngine, VaultKey};
use sdk_auth::prelude::*;
use sdk_auth::{
    AttemptDecision, AuthorizationConfig, Clock, FederationConfig, HealthProbe, LoginAttemptPolicy,
    RateLimitStore,
};

const PASSWORD: &str = "a long and unique passphrase 42";

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

fn harness_failure() -> AuthError {
    AuthError::new(
        ErrorCode::Internal,
        "kit builder test harness failed",
        false,
    )
}

async fn register_verified(sdk: &SdkAuth, realm: RealmId, email: &str) -> Result<(), AuthError> {
    let registration = sdk
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    let token = SecretString::new(registration.verification.token.expose_secret());
    sdk.identity().verify_email(realm, &token).await
}

async fn login_with(
    sdk: &SdkAuth,
    realm: RealmId,
    email: &str,
    password: &str,
) -> Result<Authentication, AuthError> {
    match sdk
        .authentication()
        .login(LoginRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(password),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?
    {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(harness_failure()),
    }
}

async fn login(sdk: &SdkAuth, realm: RealmId, email: &str) -> Result<Authentication, AuthError> {
    login_with(sdk, realm, email, PASSWORD).await
}

fn access(authentication: &Authentication) -> SecretString {
    SecretString::new(authentication.tokens.access_token.expose_secret())
}

fn dev_builder() -> AuthKitBuilder {
    AuthKit::builder()
        .breach_check_off()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
}

fn counting_probe(calls: &Arc<AtomicUsize>, healthy: bool) -> HealthProbe {
    let calls = Arc::clone(calls);
    Arc::new(move || {
        calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if healthy {
                Ok(())
            } else {
                Err(AuthError::dependency_unavailable())
            }
        })
    })
}

#[tokio::test]
async fn health_check_runs_probes_in_order_and_stops_at_the_first_failure() -> Result<(), AuthError>
{
    let first = Arc::new(AtomicUsize::new(0));
    let failing = Arc::new(AtomicUsize::new(0));
    let after = Arc::new(AtomicUsize::new(0));
    let auth = dev_builder()
        .health_probe(counting_probe(&first, true))
        .health_probe(counting_probe(&failing, false))
        .health_probe(counting_probe(&after, true))
        .build()
        .await?;

    assert_eq!(
        code(auth.health_check().await),
        Some(ErrorCode::DependencyUnavailable)
    );
    assert_eq!(first.load(Ordering::SeqCst), 1);
    assert_eq!(failing.load(Ordering::SeqCst), 1);
    assert_eq!(
        after.load(Ordering::SeqCst),
        0,
        "probes after a failure must not run"
    );

    let healthy = Arc::new(AtomicUsize::new(0));
    let ready = dev_builder()
        .health_probe(counting_probe(&healthy, true))
        .health_probe(counting_probe(&healthy, true))
        .build()
        .await?;
    ready.health_check().await?;
    assert_eq!(healthy.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn the_kit_hands_over_the_sdk_it_dereferences_to() -> Result<(), AuthError> {
    let auth = dev_builder().build().await?;
    assert_eq!(
        auth.sdk().crypto_provider_metadata().provider_id,
        auth.crypto_provider_metadata().provider_id
    );

    let sdk = auth.into_sdk();
    let realm = RealmId::new();
    register_verified(&sdk, realm, "owner@example.com").await?;
    let session = login(&sdk, realm, "owner@example.com").await?;
    sdk.authentication()
        .validate_access(realm, &access(&session))
        .await?;
    Ok(())
}

#[tokio::test]
async fn debug_output_lists_methods_and_never_key_material() -> Result<(), AuthError> {
    let auth = AuthKit::builder()
        .breach_check_off()
        .vault_key(VaultKey::new(
            "debug-key",
            SecretBytes::new(vec![0x42_u8; 32]),
        )?)
        .store(sdk_auth::storage::memory())
        .build()
        .await?;
    let rendered = format!("{auth:?}");
    assert!(rendered.starts_with("AuthKit {"), "{rendered}");
    assert!(rendered.contains("Password"), "{rendered}");
    assert!(rendered.ends_with(".. }"), "{rendered}");
    // Neither the raw bytes nor their base64 form appear.
    assert!(!rendered.contains("QkJC"), "{rendered}");
    assert!(!rendered.contains("66, 66"), "{rendered}");
    assert!(!rendered.contains("debug-key"), "{rendered}");
    Ok(())
}

#[tokio::test]
async fn enabled_methods_serialize_for_the_login_page() -> Result<(), AuthError> {
    let auth = dev_builder().build().await?;
    assert_eq!(auth.methods().providers().count(), 0);
    let json = serde_json::to_value(auth.methods()).map_err(|_| harness_failure())?;
    assert_eq!(json["primary"], serde_json::json!([{ "kind": "password" }]));
    assert_eq!(json["email_otp_sign_up"], serde_json::json!(false));
    assert_eq!(
        json["second_factors"].as_array().map(Vec::len),
        Some(2),
        "{json}"
    );

    let provider = serde_json::to_value(LoginMethod::Provider("github".to_owned()))
        .map_err(|_| harness_failure())?;
    assert_eq!(
        provider,
        serde_json::json!({ "kind": "provider", "provider": "github" })
    );
    let passkey = serde_json::to_value(LoginMethod::Passkey).map_err(|_| harness_failure())?;
    assert_eq!(passkey, serde_json::json!({ "kind": "passkey" }));
    let otp = serde_json::to_value(LoginMethod::EmailOtp).map_err(|_| harness_failure())?;
    assert_eq!(otp, serde_json::json!({ "kind": "email_otp" }));
    Ok(())
}

/// Delegates to a memory store and counts the attempts it records.
struct CountingLimiter {
    inner: Arc<sdk_auth::memory::MemoryAuthStore>,
    recorded: AtomicUsize,
}

#[async_trait::async_trait]
impl RateLimitStore for CountingLimiter {
    async fn record_login_attempt(
        &self,
        realm_id: RealmId,
        subject: &str,
        network_hash: Option<&str>,
        now: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<AttemptDecision, AuthError> {
        self.recorded.fetch_add(1, Ordering::SeqCst);
        self.inner
            .record_login_attempt(realm_id, subject, network_hash, now, policy)
            .await
    }

    async fn clear_login_attempts(
        &self,
        realm_id: RealmId,
        subject: &str,
    ) -> Result<(), AuthError> {
        self.inner.clear_login_attempts(realm_id, subject).await
    }

    async fn release_network_attempt(
        &self,
        realm_id: RealmId,
        network_hash: &str,
        attempted_at: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<(), AuthError> {
        self.inner
            .release_network_attempt(realm_id, network_hash, attempted_at, policy)
            .await
    }
}

#[tokio::test]
async fn a_dedicated_rate_limit_store_receives_the_login_attempts() -> Result<(), AuthError> {
    let limiter = Arc::new(CountingLimiter {
        inner: Arc::new(sdk_auth::memory::MemoryAuthStore::new()),
        recorded: AtomicUsize::new(0),
    });
    let auth = dev_builder()
        .rate_limit_store(Arc::clone(&limiter) as Arc<dyn RateLimitStore>)
        .build()
        .await?;
    let realm = RealmId::new();
    register_verified(&auth, realm, "limited@example.com").await?;

    let before = limiter.recorded.load(Ordering::SeqCst);
    let wrong = login_with(&auth, realm, "limited@example.com", "not the passphrase 42").await;
    assert_eq!(code(wrong), Some(ErrorCode::InvalidCredentials));
    assert!(
        limiter.recorded.load(Ordering::SeqCst) > before,
        "a failed password must be throttled by the configured limiter"
    );
    login(&auth, realm, "limited@example.com").await?;
    Ok(())
}

async fn session_lifetime(builder: AuthKitBuilder) -> Result<Duration, AuthError> {
    let auth = builder.build().await?;
    let realm = RealmId::new();
    register_verified(&auth, realm, "policy@example.com").await?;
    let session = login(&auth, realm, "policy@example.com").await?;
    let sessions = auth.sessions().list(realm, &access(&session)).await?;
    let only = sessions.first().ok_or_else(harness_failure)?;
    Ok(only.expires_at - only.created_at)
}

#[tokio::test]
async fn a_replaced_or_adjusted_policy_shapes_the_sessions() -> Result<(), AuthError> {
    let replaced = dev_builder().auth_config(AuthConfig {
        session_ttl: Duration::days(1),
        ..AuthConfig::default()
    });
    assert_eq!(session_lifetime(replaced).await?, Duration::days(1));

    let adjusted = dev_builder().configure(|policy| policy.session_ttl = Duration::hours(12));
    assert_eq!(session_lifetime(adjusted).await?, Duration::hours(12));
    Ok(())
}

#[tokio::test]
async fn unsafe_policies_fail_closed_at_build() {
    let auth_policy = dev_builder()
        .auth_config(AuthConfig {
            access_token_ttl: Duration::zero(),
            ..AuthConfig::default()
        })
        .build()
        .await;
    assert_eq!(code(auth_policy), Some(ErrorCode::Misconfigured));

    let federation = dev_builder()
        .federation_config(FederationConfig {
            link_challenge_ttl: Duration::seconds(5),
            allow_registration: true,
        })
        .build()
        .await;
    assert_eq!(code(federation), Some(ErrorCode::Misconfigured));

    let authorization = dev_builder()
        .authorization_config(AuthorizationConfig {
            api_key_ttl: Duration::zero(),
            ..AuthorizationConfig::default()
        })
        .build()
        .await;
    assert_eq!(code(authorization), Some(ErrorCode::Misconfigured));
}

#[tokio::test]
async fn bounded_federation_and_authorization_policies_are_accepted() -> Result<(), AuthError> {
    let auth = dev_builder()
        .federation_config(FederationConfig {
            link_challenge_ttl: Duration::minutes(15),
            allow_registration: false,
        })
        .authorization_config(AuthorizationConfig {
            api_key_ttl: Duration::days(30),
            ..AuthorizationConfig::default()
        })
        .build()
        .await?;
    assert_eq!(auth.methods().primary, vec![LoginMethod::Password]);
    Ok(())
}

#[tokio::test]
async fn argon2_settings_below_the_floor_fail_closed() -> Result<(), AuthError> {
    let weak = dev_builder()
        .argon2(Argon2Settings {
            memory_kib: 1_024,
            iterations: 1,
            parallelism: 1,
        })
        .build()
        .await;
    assert_eq!(code(weak), Some(ErrorCode::Misconfigured));

    let stronger = dev_builder()
        .argon2(Argon2Settings {
            iterations: 3,
            ..Argon2Settings::default()
        })
        .build()
        .await?;
    let realm = RealmId::new();
    register_verified(&stronger, realm, "argon@example.com").await?;
    login(&stronger, realm, "argon@example.com").await?;
    Ok(())
}

/// Argon2 underneath, with every call counted.
struct CountingEngine {
    inner: Argon2PasswordEngine,
    hashes: AtomicUsize,
    verifications: AtomicUsize,
}

impl PasswordEngine for CountingEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        self.hashes.fetch_add(1, Ordering::SeqCst);
        self.inner.hash(password)
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        self.verifications.fetch_add(1, Ordering::SeqCst);
        self.inner.verify(password, encoded)
    }

    fn fake_verify(&self, password: &SecretString) -> Result<(), AuthError> {
        self.inner.fake_verify(password)
    }

    fn needs_rehash(&self, encoded: &str) -> bool {
        self.inner.needs_rehash(encoded)
    }
}

#[tokio::test]
async fn a_custom_password_engine_handles_every_password() -> Result<(), AuthError> {
    let engine = Arc::new(CountingEngine {
        inner: Argon2PasswordEngine::recommended()?,
        hashes: AtomicUsize::new(0),
        verifications: AtomicUsize::new(0),
    });
    let auth = dev_builder()
        .password_engine(Arc::clone(&engine) as Arc<dyn PasswordEngine>)
        .build()
        .await?;
    let realm = RealmId::new();
    register_verified(&auth, realm, "engine@example.com").await?;
    assert_eq!(engine.hashes.load(Ordering::SeqCst), 1);
    login(&auth, realm, "engine@example.com").await?;
    assert_eq!(engine.verifications.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_custom_store_can_borrow_the_optional_ports() -> Result<(), AuthError> {
    let ports = sdk_auth::storage::memory();
    let builder = AuthKit::builder()
        .breach_check_off()
        .ephemeral_dev_keys()
        .custom_store(sdk_auth::storage::memory())
        .email_otp_store(Arc::clone(&ports) as Arc<dyn sdk_auth::EmailOtpStore>)
        .passkey_store(Arc::clone(&ports) as Arc<dyn sdk_auth::PasskeyStore>);
    #[cfg(feature = "email-otp")]
    let builder = builder.email_otp(EmailOtpMode::ExistingUsersOnly);
    let auth = builder.build().await?;
    // A passkey store alone enables nothing: passkeys also need a relying party.
    assert!(!auth.methods().allows(&LoginMethod::Passkey));
    // `custom_store` alone cannot persist email codes; the borrowed port can.
    #[cfg(feature = "email-otp")]
    assert!(auth.methods().allows(&LoginMethod::EmailOtp));
    Ok(())
}

struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

#[tokio::test]
async fn the_clock_override_stamps_sessions() -> Result<(), AuthError> {
    let at = Utc
        .with_ymd_and_hms(2026, 12, 7, 12, 0, 0)
        .single()
        .ok_or_else(harness_failure)?;
    let auth = dev_builder()
        .clock(Arc::new(FixedClock(at)))
        .build()
        .await?;
    let realm = RealmId::new();
    register_verified(&auth, realm, "clock@example.com").await?;
    let session = login(&auth, realm, "clock@example.com").await?;
    let sessions = auth.sessions().list(realm, &access(&session)).await?;
    let only = sessions.first().ok_or_else(harness_failure)?;
    assert_eq!(only.created_at, at);
    assert_eq!(only.expires_at, at + AuthConfig::default().session_ttl);
    Ok(())
}

#[cfg(feature = "tokio")]
mod hashing {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inline_hashing_still_signs_in() -> Result<(), AuthError> {
        let auth = dev_builder().offload_hashing(false).build().await?;
        let realm = RealmId::new();
        register_verified(&auth, realm, "inline@example.com").await?;
        login(&auth, realm, "inline@example.com").await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hashing_cap_of_one_queues_concurrent_logins() -> Result<(), AuthError> {
        let limit = std::num::NonZeroUsize::new(1).ok_or_else(harness_failure)?;
        let auth = dev_builder().max_concurrent_hashes(limit).build().await?;
        let realm = RealmId::new();
        register_verified(&auth, realm, "first@example.com").await?;
        register_verified(&auth, realm, "second@example.com").await?;
        let (first, second) = tokio::join!(
            login(&auth, realm, "first@example.com"),
            login(&auth, realm, "second@example.com"),
        );
        assert_eq!(first?.user.email.as_str(), "first@example.com");
        assert_eq!(second?.user.email.as_str(), "second@example.com");
        Ok(())
    }

    #[test]
    fn background_workers_need_a_tokio_runtime() -> Result<(), AuthError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| harness_failure())?;
        let auth = runtime.block_on(dev_builder().build())?;
        let minimum = auth.sessions().minimum_purge_retention();
        // Called outside the runtime: no task can be spawned.
        let maintenance = auth.spawn_maintenance(std::time::Duration::from_secs(60), minimum);
        assert_eq!(code(maintenance), Some(ErrorCode::InvalidInput));

        #[cfg(feature = "webhooks")]
        {
            use sdk_auth::webhook::{WebhookConfig, WebhookEndpoint, WebhookSecret};
            let config = WebhookConfig::new(vec![WebhookEndpoint::new(
                "https://hooks.example.com/auth",
                WebhookSecret::from_bytes(&[5_u8; 32])?,
            )?])?;
            let outside = auth.spawn_webhooks(config.clone(), std::time::Duration::from_secs(60));
            assert_eq!(code(outside), Some(ErrorCode::InvalidInput));
            let zero =
                runtime.block_on(async { auth.spawn_webhooks(config, std::time::Duration::ZERO) });
            assert_eq!(code(zero), Some(ErrorCode::InvalidInput));
        }
        Ok(())
    }
}

#[cfg(feature = "oauth")]
mod providers {
    use super::*;
    #[cfg(feature = "microsoft")]
    use sdk_auth::MicrosoftAudience;

    const SECRET: &str = "client-secret-for-tests";
    const REDIRECT: &str = "https://app.example.com/auth/oauth/callback";
    #[cfg(any(feature = "apple", feature = "github"))]
    const PLAINTEXT_REDIRECT: &str = "http://app.example.com/auth/oauth/callback";

    /// A builder without a store: a provider that passed validation lets the
    /// build reach the store check, before any discovery request.
    fn storeless() -> AuthKitBuilder {
        AuthKit::builder().breach_check_off().ephemeral_dev_keys()
    }

    async fn accepted(builder: AuthKitBuilder) -> Option<ErrorCode> {
        code(builder.build().await)
    }

    #[tokio::test]
    async fn custom_oidc_issuers_are_accepted_before_discovery() -> Result<(), AuthError> {
        let config = sdk_auth::oauth::OidcProviderConfig::new(
            "corporate",
            "https://sso.example.com/realms/main",
            "client-id",
            SecretString::new(SECRET),
            REDIRECT,
            vec!["email".to_owned()],
        )?;
        assert_eq!(
            accepted(storeless().oidc(config)).await,
            Some(ErrorCode::Misconfigured)
        );
        Ok(())
    }

    #[cfg(feature = "google")]
    #[tokio::test]
    async fn a_valid_google_profile_is_accepted_before_discovery() {
        let builder = storeless().google("client-id", SecretString::new(SECRET), REDIRECT);
        assert_eq!(accepted(builder).await, Some(ErrorCode::Misconfigured));
    }

    #[cfg(feature = "microsoft")]
    #[tokio::test]
    async fn every_microsoft_audience_is_accepted_before_discovery() {
        for audience in [
            MicrosoftAudience::Consumers,
            MicrosoftAudience::Organizations,
            MicrosoftAudience::Common,
            MicrosoftAudience::Tenant("3f2504e0-4f89-11d3-9a0c-0305e82c3301".to_owned()),
        ] {
            let builder = storeless().microsoft(
                audience.clone(),
                "client-id",
                SecretString::new(SECRET),
                REDIRECT,
            );
            assert_eq!(
                accepted(builder).await,
                Some(ErrorCode::Misconfigured),
                "{audience:?}"
            );
        }
    }

    #[cfg(feature = "microsoft")]
    #[tokio::test]
    async fn a_malformed_microsoft_tenant_is_refused_before_the_store_check() {
        let builder = storeless().microsoft(
            MicrosoftAudience::Tenant("contoso.example.com".to_owned()),
            "client-id",
            SecretString::new(SECRET),
            REDIRECT,
        );
        assert_eq!(accepted(builder).await, Some(ErrorCode::InvalidInput));
    }

    #[cfg(feature = "apple")]
    #[tokio::test]
    async fn apple_profiles_are_validated_while_building() {
        let valid = storeless().apple("com.example.app", SecretString::new(SECRET), REDIRECT);
        assert_eq!(accepted(valid).await, Some(ErrorCode::Misconfigured));
        let plaintext = storeless().apple(
            "com.example.app",
            SecretString::new(SECRET),
            PLAINTEXT_REDIRECT,
        );
        assert_eq!(accepted(plaintext).await, Some(ErrorCode::InvalidInput));
    }

    #[cfg(feature = "linkedin")]
    #[tokio::test]
    async fn linkedin_profiles_are_validated_while_building() {
        let valid = storeless().linkedin("client-id", SecretString::new(SECRET), REDIRECT);
        assert_eq!(accepted(valid).await, Some(ErrorCode::Misconfigured));
        let empty_secret = storeless().linkedin("client-id", SecretString::new(""), REDIRECT);
        assert_eq!(accepted(empty_secret).await, Some(ErrorCode::InvalidInput));
    }

    #[cfg(feature = "github")]
    #[tokio::test]
    async fn invalid_github_apps_fail_the_build_before_the_store_check() {
        let builder = storeless()
            .github(
                "client-id",
                SecretString::new(SECRET),
                PLAINTEXT_REDIRECT,
                "sdk-auth-kit-test",
            )
            .github(
                "client-id",
                SecretString::new(""),
                REDIRECT,
                "sdk-auth-kit-test",
            );
        assert_eq!(accepted(builder).await, Some(ErrorCode::InvalidInput));
    }

    #[cfg(feature = "github")]
    #[tokio::test]
    async fn the_registry_holds_every_registered_provider() -> Result<(), AuthError> {
        let auth = dev_builder()
            .github(
                "client-id",
                SecretString::new(SECRET),
                REDIRECT,
                "sdk-auth-kit-test",
            )
            .build()
            .await?;
        let ids: Vec<String> = auth
            .providers()
            .descriptors()
            .map(|descriptor| descriptor.id().as_str().to_owned())
            .collect();
        assert_eq!(ids, ["github"]);
        assert!(auth.providers().adapter("github").is_some());
        assert!(auth.provider("google").is_none());
        Ok(())
    }
}
