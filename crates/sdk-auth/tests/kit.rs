//! Composition contract for the `AuthKit` quick-start builder.
//!
//! Every test needs a store, so the file compiles only when one is enabled.
#![cfg(any(feature = "memory", feature = "sqlite"))]

use sdk_auth::prelude::*;

const PASSWORD: &str = "a long and unique passphrase 42";

fn device() -> DeviceContext {
    DeviceContext {
        name: Some("kit test".to_owned()),
        ..DeviceContext::default()
    }
}

async fn register_verified(auth: &AuthKit, realm: RealmId, email: &str) -> Result<(), AuthError> {
    let registration = auth
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: Default::default(),
        })
        .await?;
    let token = SecretString::new(registration.verification.token.expose_secret());
    auth.identity().verify_email(realm, &token).await
}

async fn login(auth: &AuthKit, realm: RealmId, email: &str) -> Result<Authentication, AuthError> {
    match auth
        .authentication()
        .login(LoginRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: device(),
            trusted_device_token: None,
        })
        .await?
    {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(AuthError::new(
            ErrorCode::Misconfigured,
            "unexpected second factor in kit test",
            false,
        )),
    }
}

#[cfg(feature = "memory")]
fn code(error: Result<AuthKit, AuthError>) -> Option<ErrorCode> {
    error.err().map(|error| error.code())
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_kit_runs_the_full_account_lifecycle() -> Result<(), AuthError> {
    let auth = AuthKit::builder()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
        .build()
        .await?;
    assert_eq!(auth.methods().primary, vec![LoginMethod::Password]);
    assert!(auth.methods().allows(&LoginMethod::Password));
    assert!(!auth.methods().allows(&LoginMethod::EmailOtp));

    let realm = RealmId::new();
    register_verified(&auth, realm, "ada@example.com").await?;
    let first = login(&auth, realm, "ada@example.com").await?;
    let second = login(&auth, realm, "ada@example.com").await?;
    let first_access = SecretString::new(first.tokens.access_token.expose_secret());
    let second_access = SecretString::new(second.tokens.access_token.expose_secret());

    assert_eq!(auth.sessions().list(realm, &first_access).await?.len(), 2);

    auth.sessions().logout(realm, &first_access).await?;
    assert!(
        auth.authentication()
            .validate_access(realm, &first_access)
            .await
            .is_err()
    );
    // Logging out one device leaves the other signed in.
    auth.authentication()
        .validate_access(realm, &second_access)
        .await?;

    assert_eq!(auth.sessions().revoke_all(realm, &second_access).await?, 1);
    assert!(
        auth.authentication()
            .validate_access(realm, &second_access)
            .await
            .is_err()
    );
    Ok(())
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn keys_and_store_are_required() {
    let without_store = AuthKit::builder().ephemeral_dev_keys().build().await;
    assert_eq!(code(without_store), Some(ErrorCode::Misconfigured));

    let without_key = AuthKit::builder()
        .store(sdk_auth::storage::memory())
        .build()
        .await;
    assert_eq!(code(without_key), Some(ErrorCode::Misconfigured));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn an_explicit_vault_key_is_accepted() -> Result<(), AuthError> {
    let key = sdk_auth::crypto::VaultKey::new("auth-2026-12", sdk_auth::keys::random_secret())?;
    let auth = AuthKit::builder()
        .vault_key(key)
        .retired_vault_key(sdk_auth::crypto::VaultKey::new(
            "auth-2026-06",
            sdk_auth::keys::random_secret(),
        )?)
        .store(sdk_auth::storage::memory())
        .build()
        .await?;
    assert_eq!(auth.methods().primary, vec![LoginMethod::Password]);
    Ok(())
}

#[cfg(all(feature = "memory", not(feature = "email-otp")))]
#[tokio::test]
async fn email_otp_policy_without_the_feature_fails_closed() {
    let result = AuthKit::builder()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
        .configure(|policy| policy.email_otp_mode = EmailOtpMode::ExistingUsersOnly)
        .build()
        .await;
    assert_eq!(code(result), Some(ErrorCode::Misconfigured));
}

#[cfg(all(feature = "memory", feature = "email-otp"))]
mod email_otp {
    use super::*;
    use sdk_auth::{CompleteEmailOtpRequest, RequestEmailOtpRequest};

    #[tokio::test]
    async fn email_codes_sign_in_existing_accounts() -> Result<(), AuthError> {
        let auth = AuthKit::builder()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .email_otp(EmailOtpMode::ExistingUsersOnly)
            .build()
            .await?;
        assert_eq!(
            auth.methods().primary,
            vec![LoginMethod::Password, LoginMethod::EmailOtp]
        );
        assert!(!auth.methods().email_otp_sign_up);

        let realm = RealmId::new();
        register_verified(&auth, realm, "grace@example.com").await?;
        let delivery = auth
            .authentication()
            .request_email_otp(RequestEmailOtpRequest {
                realm_id: realm,
                email: "grace@example.com".to_owned(),
                network_hash: None,
                device_hash: None,
            })
            .await?
            .delivery
            .ok_or_else(|| AuthError::new(ErrorCode::Misconfigured, "no delivery", false))?;
        assert_eq!(delivery.recipient_email, "grace@example.com");

        let authentication = auth
            .authentication()
            .complete_email_otp(CompleteEmailOtpRequest {
                realm_id: realm,
                email: "grace@example.com".to_owned(),
                code: delivery.code,
                remember_me: false,
                device: device(),
            })
            .await?;
        assert_eq!(authentication.user.email.as_str(), "grace@example.com");
        Ok(())
    }

    #[tokio::test]
    async fn email_codes_need_a_key_outside_development() {
        let result = AuthKit::builder()
            .vault_key(match sdk_auth::keys::ephemeral_vault_key() {
                Ok(key) => key,
                Err(_) => return,
            })
            .store(sdk_auth::storage::memory())
            .email_otp(EmailOtpMode::SignInOrSignUp)
            .build()
            .await;
        assert_eq!(code(result), Some(ErrorCode::Misconfigured));
    }

    #[tokio::test]
    async fn a_store_without_email_otp_capability_is_rejected() {
        let result = AuthKit::builder()
            .ephemeral_dev_keys()
            .custom_store(sdk_auth::storage::memory())
            .email_otp(EmailOtpMode::ExistingUsersOnly)
            .build()
            .await;
        assert_eq!(code(result), Some(ErrorCode::Misconfigured));
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_kit_signs_in_and_out() -> Result<(), AuthError> {
    let auth = AuthKit::builder()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::sqlite_in_memory()?)
        .build()
        .await?;
    let realm = RealmId::new();
    register_verified(&auth, realm, "linus@example.com").await?;
    let session = login(&auth, realm, "linus@example.com").await?;
    let access = SecretString::new(session.tokens.access_token.expose_secret());
    auth.sessions().logout(realm, &access).await?;
    assert!(
        auth.authentication()
            .validate_access(realm, &access)
            .await
            .is_err()
    );
    Ok(())
}

#[cfg(all(feature = "memory", feature = "oauth"))]
mod providers {
    use super::*;
    use sdk_auth::oauth::{
        BuiltInProvider, ProviderAdapter, ProviderAuthorizationRequest, ProviderCodeExchange,
        built_in_provider,
    };
    use std::sync::Arc;

    struct OfflineProvider;

    #[async_trait::async_trait]
    impl ProviderAdapter for OfflineProvider {
        fn provider_id(&self) -> &str {
            "google"
        }

        fn authorization_url(
            &self,
            _request: ProviderAuthorizationRequest,
        ) -> Result<url::Url, AuthError> {
            url::Url::parse("https://accounts.example.test/authorize")
                .map_err(|_| AuthError::invalid_input())
        }

        async fn exchange_code(
            &self,
            _request: ProviderCodeExchange,
        ) -> Result<sdk_auth::VerifiedFederatedClaims, AuthError> {
            Err(AuthError::invalid_input())
        }
    }

    #[tokio::test]
    async fn registered_providers_are_listed_as_login_methods() -> Result<(), AuthError> {
        let auth = AuthKit::builder()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .provider(
                built_in_provider(BuiltInProvider::Google),
                Arc::new(OfflineProvider),
            )
            .build()
            .await?;
        assert_eq!(
            auth.methods().primary,
            vec![
                LoginMethod::Password,
                LoginMethod::Provider("google".to_owned())
            ]
        );
        assert_eq!(auth.methods().providers().collect::<Vec<_>>(), ["google"]);
        assert!(auth.provider("google").is_some());
        assert!(auth.provider("github").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn a_provider_key_cannot_be_registered_twice() {
        let result = AuthKit::builder()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .provider(
                built_in_provider(BuiltInProvider::Google),
                Arc::new(OfflineProvider),
            )
            .provider(
                built_in_provider(BuiltInProvider::Google),
                Arc::new(OfflineProvider),
            )
            .build()
            .await;
        assert_eq!(code(result), Some(ErrorCode::InvalidInput));
    }

    #[cfg(feature = "google")]
    #[tokio::test]
    async fn invalid_provider_settings_fail_before_any_network_call() {
        // A plaintext non-loopback redirect URI is rejected while building.
        let result = AuthKit::builder()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .google(
                "client-id",
                SecretString::new("client-secret"),
                "http://app.example.com/callback",
            )
            .build()
            .await;
        assert_eq!(code(result), Some(ErrorCode::InvalidInput));
    }

    #[cfg(feature = "github")]
    #[tokio::test]
    async fn github_needs_no_discovery() -> Result<(), AuthError> {
        let auth = AuthKit::builder()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .github(
                "client-id",
                SecretString::new("client-secret"),
                "https://app.example.com/auth/oauth/github/callback",
                "sdk-auth-kit-test",
            )
            .build()
            .await?;
        assert!(
            auth.methods()
                .allows(&LoginMethod::Provider("github".to_owned()))
        );
        Ok(())
    }
}

#[cfg(all(feature = "memory", feature = "tokio"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_refuses_unsafe_settings_and_stops_on_drop() -> Result<(), AuthError> {
    let auth = AuthKit::builder()
        .ephemeral_dev_keys()
        .store(sdk_auth::storage::memory())
        .build()
        .await?;
    let minimum = auth.sessions().minimum_purge_retention();
    let every = std::time::Duration::from_millis(10);
    let short = auth.spawn_maintenance(every, minimum - chrono::Duration::seconds(1));
    assert_eq!(
        short.err().map(|error| error.code()),
        Some(ErrorCode::InvalidInput)
    );
    let zero = auth.spawn_maintenance(std::time::Duration::ZERO, minimum);
    assert_eq!(
        zero.err().map(|error| error.code()),
        Some(ErrorCode::InvalidInput)
    );

    let handle = auth.spawn_maintenance(every, minimum)?;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    handle.stop();
    // The purge itself is covered by `contracts::session::exercise_purge_expired`.
    let report = auth.sessions().purge_expired(minimum, 10).await?;
    assert_eq!(report.total(), 0);
    Ok(())
}
