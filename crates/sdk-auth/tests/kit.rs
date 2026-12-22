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
            device_token: None,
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
        .breach_check_off()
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
    let without_store = AuthKit::builder()
        .breach_check_off()
        .ephemeral_dev_keys()
        .build()
        .await;
    assert_eq!(code(without_store), Some(ErrorCode::Misconfigured));

    let without_key = AuthKit::builder()
        .breach_check_off()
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
        .breach_check_off()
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
        .breach_check_off()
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
            .breach_check_off()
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
            .breach_check_off()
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
            .breach_check_off()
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
        .breach_check_off()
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
            .breach_check_off()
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
            .breach_check_off()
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
            .breach_check_off()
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
            .breach_check_off()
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
        .breach_check_off()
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

#[cfg(all(feature = "memory", feature = "tokio"))]
#[tokio::test]
async fn the_account_purge_deletes_only_what_is_due() -> Result<(), AuthError> {
    use sdk_auth::types::{RealmId, SecretString};

    const PASSWORD: &str = "a long and unique passphrase 42";
    let realm = RealmId::new();
    let every = std::time::Duration::from_millis(10);
    for (grace, survives) in [
        (chrono::Duration::zero(), false),
        (chrono::Duration::days(14), true),
    ] {
        let auth = AuthKit::builder()
            .breach_check_off()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .configure(|config| config.account_deletion_grace = grace)
            .build()
            .await?;
        assert!(
            auth.spawn_account_purge(std::time::Duration::ZERO).is_err(),
            "a zero interval would spin"
        );
        let purge = auth.spawn_account_purge(every)?;
        let account = || sdk_auth::RegisterRequest {
            realm_id: realm,
            email: "owner@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            device: Default::default(),
        };
        let registered = auth.identity().register(account()).await?;
        auth.identity()
            .verify_email(
                realm,
                &SecretString::new(registered.verification.token.expose_secret()),
            )
            .await?;
        let login = auth
            .authentication()
            .login(sdk_auth::LoginRequest {
                realm_id: realm,
                email: "owner@example.com".to_owned(),
                password: SecretString::new(PASSWORD),
                remember_me: false,
                device: Default::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?;
        let sdk_auth::LoginOutcome::Authenticated(session) = login else {
            return Err(AuthError::invalid_credentials());
        };
        auth.identity()
            .request_deletion(sdk_auth::AccountDeletionRequest {
                realm_id: realm,
                access_token: SecretString::new(session.tokens.access_token.expose_secret()),
                proof: sdk_auth::AuthenticatorManagementProof::Password {
                    password: SecretString::new(PASSWORD),
                    second_factor: None,
                },
            })
            .await?;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        purge.stop();
        // The address is free again only once the account is gone.
        assert_eq!(auth.identity().register(account()).await.is_err(), survives);
    }
    Ok(())
}

#[cfg(all(feature = "memory", feature = "tokio"))]
mod hashing_queue {
    use super::*;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    /// Hashes cheaply; fake verifications block until released, so an
    /// unknown-account login holds the only slot.
    struct HeldEngine {
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl sdk_auth::crypto::PasswordEngine for HeldEngine {
        fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
            Ok(format!("held:{}", password.expose_secret()))
        }

        fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
            Ok(encoded.strip_prefix("held:") == Some(password.expose_secret()))
        }

        fn fake_verify(&self, _password: &SecretString) -> Result<(), AuthError> {
            let _sent = self.entered.send(());
            let release = self
                .release
                .lock()
                .map_err(|_| AuthError::crypto_failure())?;
            let _released = release.recv_timeout(Duration::from_secs(10));
            Ok(())
        }

        fn needs_rehash(&self, _encoded: &str) -> bool {
            false
        }
    }

    async fn unknown_login(auth: &AuthKit, realm: RealmId) -> Result<LoginOutcome, AuthError> {
        auth.authentication()
            .login(LoginRequest {
                realm_id: realm,
                email: "nobody@example.com".to_owned(),
                password: SecretString::new(PASSWORD),
                remember_me: false,
                device: device(),
                trusted_device_token: None,
                device_token: None,
            })
            .await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unknown_accounts_wait_in_the_same_bounded_queue() -> Result<(), AuthError> {
        let (entered, holding) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let timeout = Duration::from_millis(200);
        let auth = Arc::new(
            AuthKit::builder()
                .breach_check_off()
                .ephemeral_dev_keys()
                .store(sdk_auth::storage::memory())
                .password_engine(Arc::new(HeldEngine {
                    entered,
                    release: Mutex::new(held),
                }))
                .max_concurrent_hashes(std::num::NonZeroUsize::MIN)
                .hash_queue_timeout(timeout)
                .build()
                .await?,
        );
        let realm = RealmId::new();

        // The first unknown-account login takes the only slot.
        let first = {
            let auth = Arc::clone(&auth);
            tokio::spawn(async move { unknown_login(&auth, realm).await.map(|_| ()) })
        };
        tokio::task::spawn_blocking(move || holding.recv_timeout(Duration::from_secs(10)))
            .await
            .map_err(|_| AuthError::crypto_failure())?
            .map_err(|_| AuthError::crypto_failure())?;

        // A second one cannot skip the queue: it waits, then is refused.
        let begun = Instant::now();
        let refused = unknown_login(&auth, realm).await;
        let waited = begun.elapsed();
        assert_eq!(
            refused.as_ref().err().map(AuthError::code),
            Some(ErrorCode::PoolExhausted)
        );
        assert!(refused.err().is_some_and(|error| error.retryable()));
        assert!(waited >= timeout, "{waited:?}");
        assert!(waited < timeout + Duration::from_secs(2), "{waited:?}");

        release.send(()).map_err(|_| AuthError::crypto_failure())?;
        assert_eq!(
            first
                .await
                .map_err(|_| AuthError::crypto_failure())?
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::InvalidCredentials)
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn busy_hashing_never_counts_as_a_failed_attempt() -> Result<(), AuthError> {
        let (entered, holding) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let auth = Arc::new(
            AuthKit::builder()
                .breach_check_off()
                .ephemeral_dev_keys()
                .store(sdk_auth::storage::memory())
                .password_engine(Arc::new(HeldEngine {
                    entered,
                    release: Mutex::new(held),
                }))
                .max_concurrent_hashes(std::num::NonZeroUsize::MIN)
                .hash_queue_timeout(Duration::from_millis(100))
                .build()
                .await?,
        );
        let realm = RealmId::new();
        register_verified(&auth, realm, "busy@example.com").await?;
        let sign_up = || RegisterRequest {
            realm_id: realm,
            email: "late@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            device: device(),
        };

        let holder = {
            let auth = Arc::clone(&auth);
            tokio::spawn(async move { unknown_login(&auth, realm).await.map(|_| ()) })
        };
        tokio::task::spawn_blocking(move || holding.recv_timeout(Duration::from_secs(10)))
            .await
            .map_err(|_| AuthError::crypto_failure())?
            .map_err(|_| AuthError::crypto_failure())?;

        // More busy answers than the pair (5) and delivery (5) budgets allow.
        for _ in 0..6 {
            let busy = login(&auth, realm, "busy@example.com").await;
            assert_eq!(
                busy.err().map(|error| error.code()),
                Some(ErrorCode::PoolExhausted)
            );
            let busy = auth.identity().register(sign_up()).await;
            assert_eq!(
                busy.err().map(|error| error.code()),
                Some(ErrorCode::PoolExhausted)
            );
        }
        release.send(()).map_err(|_| AuthError::crypto_failure())?;
        let held = holder.await.map_err(|_| AuthError::crypto_failure())?;
        assert_eq!(
            held.err().map(|error| error.code()),
            Some(ErrorCode::InvalidCredentials)
        );

        // Nothing was checked, so nothing was counted.
        login(&auth, realm, "busy@example.com").await?;
        auth.identity().register(sign_up()).await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn busy_hashing_never_counts_against_a_current_password_check() -> Result<(), AuthError> {
        let (entered, holding) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let auth = Arc::new(
            AuthKit::builder()
                .breach_check_off()
                .ephemeral_dev_keys()
                .store(sdk_auth::storage::memory())
                .password_engine(Arc::new(HeldEngine {
                    entered,
                    release: Mutex::new(held),
                }))
                .max_concurrent_hashes(std::num::NonZeroUsize::MIN)
                .hash_queue_timeout(Duration::from_millis(100))
                .build()
                .await?,
        );
        let realm = RealmId::new();
        register_verified(&auth, realm, "reauth@example.com").await?;
        let signed_in = login(&auth, realm, "reauth@example.com").await?;
        let change = |current: &str| ChangePasswordRequest {
            realm_id: realm,
            access_token: SecretString::new(signed_in.tokens.access_token.expose_secret()),
            current_password: SecretString::new(current),
            second_factor: None,
            new_password: SecretString::new("another long and unique passphrase 43"),
        };

        let holder = {
            let auth = Arc::clone(&auth);
            tokio::spawn(async move { unknown_login(&auth, realm).await.map(|_| ()) })
        };
        tokio::task::spawn_blocking(move || holding.recv_timeout(Duration::from_secs(10)))
            .await
            .map_err(|_| AuthError::crypto_failure())?
            .map_err(|_| AuthError::crypto_failure())?;

        // More busy answers than the login budget (5) allows: were each one
        // counted, the sixth would be `RateLimited`, not `PoolExhausted`.
        for _ in 0..6 {
            let busy = auth.recovery().change_password(change(PASSWORD)).await;
            assert_eq!(
                busy.err().map(|error| error.code()),
                Some(ErrorCode::PoolExhausted)
            );
        }
        release.send(()).map_err(|_| AuthError::crypto_failure())?;
        let held = holder.await.map_err(|_| AuthError::crypto_failure())?;
        assert_eq!(
            held.err().map(|error| error.code()),
            Some(ErrorCode::InvalidCredentials)
        );

        // Nothing was checked, so nothing was counted: the right password
        // still works.
        auth.recovery().change_password(change(PASSWORD)).await?;
        Ok(())
    }

    #[tokio::test]
    async fn builder_refuses_limits_out_of_range() {
        let too_many = AuthKit::builder()
            .breach_check_off()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .max_concurrent_hashes(
                std::num::NonZeroUsize::new(257).unwrap_or(std::num::NonZeroUsize::MIN),
            )
            .build()
            .await;
        assert_eq!(code(too_many), Some(ErrorCode::Misconfigured));
        for wait in [Duration::from_millis(99), Duration::from_millis(30_001)] {
            let result = AuthKit::builder()
                .breach_check_off()
                .ephemeral_dev_keys()
                .store(sdk_auth::storage::memory())
                .hash_queue_timeout(wait)
                .build()
                .await;
            assert_eq!(code(result), Some(ErrorCode::Misconfigured), "{wait:?}");
        }
    }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn session_floor_refuses_sessions_created_before_it() -> Result<(), AuthError> {
    let store = sdk_auth::storage::memory();
    let first = AuthKit::builder()
        .breach_check_off()
        .ephemeral_dev_keys()
        .store(store.clone())
        .build()
        .await?;
    let realm = RealmId::new();
    register_verified(&first, realm, "floor@example.com").await?;
    let old = login(&first, realm, "floor@example.com").await?;

    // A restarted process with a floor just after the old session.
    let floor = old.session.created_at + sdk_auth::chrono::Duration::milliseconds(1);
    let restarted = AuthKit::builder()
        .breach_check_off()
        .ephemeral_dev_keys()
        .store(store)
        .configure(|policy| policy.session_issued_after = Some(old.session.created_at))
        .session_issued_after(floor)
        .build()
        .await?;
    let refused = restarted
        .authentication()
        .validate_access(
            realm,
            &SecretString::new(old.tokens.access_token.expose_secret()),
        )
        .await;
    assert_eq!(
        refused.err().map(|error| error.code()),
        Some(ErrorCode::SessionRevoked),
        "the later of the two floors applies"
    );
    let fresh = login(&restarted, realm, "floor@example.com").await?;
    restarted
        .authentication()
        .validate_access(
            realm,
            &SecretString::new(fresh.tokens.access_token.expose_secret()),
        )
        .await?;
    Ok(())
}
