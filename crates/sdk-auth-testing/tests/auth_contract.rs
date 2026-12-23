//! Cross-adapter authentication and security regression contract.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AttemptDecision, AuthConfig, AuthService, AuthStore, AuthenticatorManagementProof,
    BeginTotpEnrollmentRequest, BeginTotpReplacementRequest, ChangePasswordRequest, Clock,
    CompleteEmailOtp, CompleteEmailOtpRequest, CompleteLoginRequest, ConfirmTotpEnrollmentRequest,
    DisableAccount, EmailOtpCompletionOutcome, EmailOtpLookup, EmailOtpMode, EmailOtpStore,
    ImportLegacyUserRequest, LegacyUserImportOutcome, LoginOutcome, LoginRequest, ManageMfaRequest,
    MfaManagementProof, RefreshRequest, RegisterRequest, RequestEmailChangeRequest,
    RequestEmailOtpRequest, ResetPasswordRequest, RevokeCompromisedPasswordAccess,
    RevokeTrustedDeviceRequest, RevokedAccess, SecondFactorProof, SetInitialPassword,
    SetPasswordRequest, StoredEmailOtpChallenge,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, Blake3EmailOtpEngine, EmailOtpCodeEngine, OsTokenGenerator, TokenDigest,
    VaultKey, XChaCha20Vault,
};
use sdk_auth_error::{AuthError, ErrorCode, PasswordRejectedReason};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::{SqliteAuthStore, SqliteMigrator};
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{
    AuditRecord, AuthEvent, AuthEventKind, AuthenticationMethod, DeviceContext, EventId, RealmId,
    SecretBytes, SecretString, UserId,
};
#[path = "support/totp.rs"]
mod totp_support;
pub use totp_support::test_totp;

fn vault() -> Result<Arc<XChaCha20Vault>, AuthError> {
    Ok(Arc::new(XChaCha20Vault::new(
        "test-v1",
        vec![VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?],
    )?))
}

fn authenticated(outcome: LoginOutcome) -> Result<sdk_auth_core::Authentication, AuthError> {
    #[allow(unreachable_patterns)]
    match outcome {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        LoginOutcome::SecondFactorRequired(_) => Err(AuthError::storage_unavailable()),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn second_factor(outcome: LoginOutcome) -> Result<sdk_auth_core::MfaLoginChallenge, AuthError> {
    #[allow(unreachable_patterns)]
    match outcome {
        LoginOutcome::SecondFactorRequired(challenge) => Ok(challenge),
        LoginOutcome::Authenticated(_) => Err(AuthError::storage_unavailable()),
        _ => Err(AuthError::storage_unavailable()),
    }
}

pub fn service(store: Arc<dyn AuthStore>) -> Result<Arc<AuthService>, AuthError> {
    Ok(Arc::new(
        AuthService::builder()
            .store(store)
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(vault()?)
            .config(AuthConfig::default())
            .build()?,
    ))
}

fn service_with_clock(
    store: Arc<dyn AuthStore>,
    clock: Arc<ManualClock>,
) -> Result<Arc<AuthService>, AuthError> {
    Ok(Arc::new(
        AuthService::builder()
            .store(store)
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(vault()?)
            .clock(clock)
            .config(AuthConfig::default())
            .build()?,
    ))
}

fn service_with_vault(
    store: Arc<dyn AuthStore>,
    clock: Arc<ManualClock>,
    vault: Arc<XChaCha20Vault>,
) -> Result<Arc<AuthService>, AuthError> {
    Ok(Arc::new(
        AuthService::builder()
            .store(store)
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(vault)
            .clock(clock)
            .config(AuthConfig::default())
            .build()?,
    ))
}

fn rotating_vault(
    active_key_id: &str,
    keys: &[(&str, u8)],
) -> Result<Arc<XChaCha20Vault>, AuthError> {
    let mut vault_keys = Vec::with_capacity(keys.len());
    for (key_id, fill) in keys {
        vault_keys.push(VaultKey::new(
            (*key_id).to_owned(),
            SecretBytes::new(vec![*fill; 32]),
        )?);
    }
    Ok(Arc::new(XChaCha20Vault::new(active_key_id, vault_keys)?))
}

pub async fn register_verify_login(
    service: &AuthService,
    realm_id: RealmId,
) -> Result<sdk_auth_core::Authentication, AuthError> {
    register_verify_login_as(service, realm_id, "User@example.com", "user@EXAMPLE.com").await
}

async fn register_verify_login_as(
    service: &AuthService,
    realm_id: RealmId,
    registered: &str,
    typed: &str,
) -> Result<sdk_auth_core::Authentication, AuthError> {
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: registered.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let outcome = service
        .login(LoginRequest {
            realm_id,
            email: typed.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext {
                name: Some("test device".to_owned()),
                network_hash: Some("network:test".to_owned()),
                user_agent: Some("contract-test".to_owned()),
            },
            device_token: None,
        })
        .await?;
    authenticated(outcome)
}

pub async fn exercise_email_otp(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let service = email_otp_service(
        Arc::clone(&auth_store),
        otp_store,
        EmailOtpMode::SignInOrSignUp,
    )?;
    let realm_id = RealmId::new();

    let requested = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: " Person@Example.com ".to_owned(),
            network_hash: Some("network-a".to_owned()),
            device_hash: Some("device-a".to_owned()),
        })
        .await?;
    let first = requested
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(first.code.expose_secret().len(), 8);
    assert_eq!(first.recipient_email, "Person@Example.com");
    let authenticated = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: "person@example.com".to_owned(),
            code: SecretString::new(first.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    assert_eq!(
        authenticated.session.authentication_method,
        AuthenticationMethod::EmailOtp
    );
    assert!(authenticated.user.email_verified);
    let user_id = authenticated.user.id;

    let second = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: "person@example.com".to_owned(),
            network_hash: Some("network-b".to_owned()),
            device_hash: Some("device-b".to_owned()),
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(second.recipient_email, "Person@Example.com");
    let authenticated_again = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: "person@example.com".to_owned(),
            code: SecretString::new(second.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    assert_eq!(authenticated_again.user.id, user_id);

    // Password registration and email-OTP signup for one new address must
    // leave a single owner. The two inserts use different user ids, so the
    // unique email constraint has to reject one of them.
    let race_email = "password-otp-race@example.test";
    let race_delivery = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: race_email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    let race_code = race_delivery.code.expose_secret().to_owned();
    let (registered, completed) = tokio::join!(
        service.register(RegisterRequest {
            realm_id,
            email: race_email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        }),
        service.complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: race_email.to_owned(),
            code: SecretString::new(race_code),
            remember_me: false,
            device: DeviceContext::default(),
        }),
    );
    assert_eq!(
        usize::from(registered.is_ok()) + usize::from(completed.is_ok()),
        1,
        "password and email OTP must not both create the address"
    );
    let owner = auth_store
        .find_user_by_email(realm_id, race_email)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    if let Ok(registration) = &registered {
        assert_eq!(registration.user.id, owner.user.id);
    }
    if let Ok(authentication) = &completed {
        assert_eq!(authentication.user.id, owner.user.id);
    }
    Ok(())
}

fn email_otp_service(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
    mode: EmailOtpMode,
) -> Result<AuthService, AuthError> {
    email_otp_service_with(
        auth_store,
        otp_store,
        AuthConfig {
            email_otp_mode: mode,
            ..AuthConfig::default()
        },
    )
}

fn email_otp_service_with(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
    config: AuthConfig,
) -> Result<AuthService, AuthError> {
    AuthService::builder()
        .store(auth_store)
        .email_otp_store(otp_store)
        .email_otp_engine(Arc::new(Blake3EmailOtpEngine::new(SecretBytes::new(
            vec![0x33; 32],
        ))?))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(vault()?)
        .config(config)
        .build()
}

#[tokio::test]
async fn memory_email_otp_sign_up_and_repeat_login_reuse_one_user() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise_email_otp(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_email_otp_sign_up_and_repeat_login_reuse_one_user() -> Result<(), AuthError> {
    let store = Arc::new(SqliteAuthStore::in_memory()?);
    exercise_email_otp(store.clone(), store).await
}

pub async fn exercise_password_reset_retires_email_otp(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let service = email_otp_service(
        Arc::clone(&auth_store),
        otp_store,
        EmailOtpMode::SignInOrSignUp,
    )?;
    let realm_id = RealmId::new();
    let email = "reset-otp@example.test";
    service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    let outstanding = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    let reset = service
        .request_password_reset(realm_id, email.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .reset_password(ResetPasswordRequest {
            realm_id,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new("new correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    let retired = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            code: SecretString::new(outstanding.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await;
    assert_eq!(
        retired.err().map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );
    let fresh = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    let authenticated = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            code: SecretString::new(fresh.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    assert_eq!(
        authenticated.session.authentication_method,
        AuthenticationMethod::EmailOtp
    );
    Ok(())
}

#[tokio::test]
async fn memory_password_reset_retires_outstanding_email_otp() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise_password_reset_retires_email_otp(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_password_reset_retires_outstanding_email_otp() -> Result<(), AuthError> {
    let store = Arc::new(SqliteAuthStore::in_memory()?);
    exercise_password_reset_retires_email_otp(store.clone(), store).await
}

/// Refresh, password reset and "sign out everywhere" racing on one account.
///
/// Whatever order the store serializes them in, nothing deadlocks or fails as
/// a storage error, and no session issued before the reset (including one
/// refreshed while the reset ran) still grants access afterwards.
pub async fn exercise_session_revocation_race(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    const ROUNDS: usize = 6;
    for _ in 0..ROUNDS {
        let service = service(Arc::clone(&store))?;
        let realm_id = RealmId::new();
        let first = register_verify_login(&service, realm_id).await?;
        let second = authenticated(
            service
                .login(LoginRequest {
                    realm_id,
                    email: "user@example.com".to_owned(),
                    password: SecretString::new("correct horse battery staple"),
                    remember_me: false,
                    trusted_device_token: None,
                    device: DeviceContext::default(),
                    device_token: None,
                })
                .await?,
        )?;
        let reset = service
            .request_password_reset(realm_id, "user@example.com".to_owned())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        let refresh = |authentication: &sdk_auth_core::Authentication| RefreshRequest {
            realm_id,
            refresh_token: SecretString::new(authentication.tokens.refresh_token.expose_secret()),
        };
        let everywhere = SecretString::new(second.tokens.access_token.expose_secret());
        let (refreshed_first, reset_result, revoked, refreshed_second) =
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                tokio::join!(
                    service.refresh(refresh(&first)),
                    service.reset_password(ResetPasswordRequest {
                        realm_id,
                        reset_token: SecretString::new(reset.token.expose_secret()),
                        new_password: SecretString::new("new correct horse battery staple"),
                        device: Default::default(),
                    }),
                    service.revoke_all_sessions(realm_id, &everywhere),
                    service.refresh(refresh(&second)),
                )
            })
            .await
            .map_err(|_| AuthError::storage_unavailable())?;
        reset_result?;
        for code in [
            refreshed_first.as_ref().err().map(AuthError::code),
            revoked.as_ref().err().map(AuthError::code),
            refreshed_second.as_ref().err().map(AuthError::code),
        ]
        .into_iter()
        .flatten()
        {
            assert!(
                !matches!(
                    code,
                    ErrorCode::StorageUnavailable | ErrorCode::DependencyUnavailable
                ),
                "a racing operation failed as a storage error: {code:?}"
            );
        }
        let issued = [&first, &second]
            .into_iter()
            .chain(refreshed_first.as_ref().ok())
            .chain(refreshed_second.as_ref().ok());
        for authentication in issued {
            let access = SecretString::new(authentication.tokens.access_token.expose_secret());
            assert!(
                service.validate_access(realm_id, &access).await.is_err(),
                "an access token issued before the reset still works"
            );
            assert!(
                service.refresh(refresh(authentication)).await.is_err(),
                "a refresh token issued before the reset still works"
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_session_revocation_race() -> Result<(), AuthError> {
    exercise_session_revocation_race(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_session_revocation_race() -> Result<(), AuthError> {
    exercise_session_revocation_race(Arc::new(SqliteAuthStore::in_memory()?)).await
}

/// Completes as if the core had looked for a TOTP factor just before one was
/// confirmed.
struct LateTotp(Arc<dyn EmailOtpStore>);

#[async_trait::async_trait]
impl EmailOtpStore for LateTotp {
    async fn replace_email_otp(
        &self,
        challenge: StoredEmailOtpChallenge,
        event: AuthEvent,
        now: chrono::DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        self.0.replace_email_otp(challenge, event, now).await
    }

    async fn load_email_otp(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        now: chrono::DateTime<Utc>,
    ) -> Result<EmailOtpLookup, AuthError> {
        self.0.load_email_otp(realm_id, normalized_email, now).await
    }

    async fn complete_email_otp(
        &self,
        mut command: CompleteEmailOtp,
    ) -> Result<EmailOtpCompletionOutcome, AuthError> {
        command.consume_without_session = false;
        self.0.complete_email_otp(command).await
    }
}

/// A second factor confirmed while the mailbox owner's code was being accepted
/// does not outlive that sign-in.
pub async fn exercise_email_otp_ends_unproven_totp(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let service = email_otp_service_with(
        Arc::clone(&auth_store),
        Arc::new(LateTotp(otp_store)),
        AuthConfig {
            email_otp_mode: EmailOtpMode::ExistingUsersOnly,
            require_verified_email: false,
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();
    let email = "late-totp@example.test";
    let password = || SecretString::new("correct horse battery staple");
    service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: password(),
            device: Default::default(),
        })
        .await?;
    let squatter = authenticated(
        service
            .login(LoginRequest {
                realm_id,
                email: email.to_owned(),
                password: password(),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    let access = || SecretString::new(squatter.tokens.access_token.expose_secret());
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: access(),
            password: password(),
            issuer: "SDK Auth Contract".to_owned(),
        })
        .await?;
    let delivery = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: access(),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(
                enrollment.base32_secret.expose_secret(),
                Utc::now().timestamp(),
            )?),
            trust_current_device: false,
        })
        .await?;
    let user_id = squatter.user.id;
    assert!(
        auth_store
            .find_totp_factor(realm_id, user_id)
            .await?
            .is_some()
    );
    // The core did see the factor here; only the store acts as if it had not.
    let _ = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            code: SecretString::new(delivery.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await;
    let user = auth_store
        .find_user_by_id(realm_id, user_id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert!(user.user.email_verified);
    assert!(
        auth_store
            .find_totp_factor(realm_id, user_id)
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn memory_email_otp_ends_unproven_totp() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise_email_otp_ends_unproven_totp(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_email_otp_ends_unproven_totp() -> Result<(), AuthError> {
    let store = Arc::new(SqliteAuthStore::in_memory()?);
    exercise_email_otp_ends_unproven_totp(store.clone(), store).await
}

/// Whoever registered an address without proving it keeps nothing once the
/// owner of the mailbox signs in with a code: not the password, the sessions
/// nor a requested email change. The owner then sets their own password.
pub async fn exercise_email_otp_ends_unproven_access(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let service = email_otp_service_with(
        auth_store.clone(),
        otp_store,
        AuthConfig {
            email_otp_mode: EmailOtpMode::SignInOrSignUp,
            require_verified_email: false,
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();
    let email = "mailbox-owner@example.test";
    let squatted = "correct horse battery staple";
    let owned = "the owner picks another passphrase";
    let password_login = |password: &str| {
        service.login(LoginRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(password),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
    };
    service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(squatted),
            device: Default::default(),
        })
        .await?;
    let squatter = authenticated(password_login(squatted).await?)?;
    let squatter_token = || SecretString::new(squatter.tokens.access_token.expose_secret());
    let change = service
        .request_email_change(RequestEmailChangeRequest {
            realm_id,
            access_token: squatter_token(),
            new_email: "squatter@example.test".to_owned(),
            proof: AuthenticatorManagementProof::Password {
                password: SecretString::new(squatted),
                second_factor: None,
            },
        })
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;

    let delivery = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    let owner = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            code: SecretString::new(delivery.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    assert_eq!(owner.user.id, squatter.user.id);
    assert!(owner.user.email_verified);

    assert_eq!(
        error_code(password_login(squatted).await),
        Some(ErrorCode::InvalidCredentials)
    );
    assert!(
        service
            .validate_access(realm_id, &squatter_token())
            .await
            .is_err()
    );
    assert_eq!(
        error_code(
            service
                .confirm_email_change(realm_id, &SecretString::new(change.token.expose_secret()))
                .await
        ),
        Some(ErrorCode::TokenInvalid)
    );
    // What the squatter asked for just before, reaching the store just after.
    let at = Utc::now();
    let late = auth_store
        .disable_account(DisableAccount {
            realm_id,
            user_id: squatter.user.id,
            session_id: Some(squatter.session.id),
            at,
            delete_after: Some(at + Duration::days(30)),
            restore: None,
            event: AuthEvent {
                id: EventId::new(),
                realm_id,
                user_id: squatter.user.id,
                kind: AuthEventKind::AccountDisabled,
                payload: "{}".to_owned(),
                created_at: at,
            },
        })
        .await;
    assert_eq!(error_code(late), Some(ErrorCode::InvalidCredentials));
    let late = auth_store
        .set_initial_password(SetInitialPassword {
            realm_id,
            user_id: squatter.user.id,
            session_id: squatter.session.id,
            password_hash: "$argon2id$late".to_owned(),
            at,
            event: AuthEvent {
                id: EventId::new(),
                realm_id,
                user_id: squatter.user.id,
                kind: AuthEventKind::PasswordSet,
                payload: "{}".to_owned(),
                created_at: at,
            },
        })
        .await;
    assert_eq!(error_code(late), Some(ErrorCode::InvalidCredentials));
    service
        .set_password(SetPasswordRequest {
            realm_id,
            access_token: SecretString::new(owner.tokens.access_token.expose_secret()),
            new_password: SecretString::new(owned),
            proof: AuthenticatorManagementProof::RecentSignIn {
                second_factor: None,
            },
        })
        .await?;
    authenticated(password_login(owned).await?)?;
    Ok(())
}

#[tokio::test]
async fn memory_email_otp_ends_unproven_access() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise_email_otp_ends_unproven_access(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_email_otp_ends_unproven_access() -> Result<(), AuthError> {
    let store = Arc::new(SqliteAuthStore::in_memory()?);
    exercise_email_otp_ends_unproven_access(store.clone(), store).await
}

pub async fn exercise_password_change_retires_email_otp(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let service = email_otp_service(
        Arc::clone(&auth_store),
        otp_store,
        EmailOtpMode::SignInOrSignUp,
    )?;
    let realm_id = RealmId::new();
    let email = "change-otp@example.test";
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    // Signing in with a code ends the password of an unproven address.
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let verification = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            code: SecretString::new(verification.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    let session = authenticated(
        service
            .login(LoginRequest {
                realm_id,
                email: email.to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    let outstanding = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .change_password(ChangePasswordRequest {
            realm_id,
            access_token: SecretString::new(session.tokens.access_token.expose_secret()),
            current_password: SecretString::new("correct horse battery staple"),
            second_factor: None,
            new_password: SecretString::new("new correct horse battery staple"),
        })
        .await?;
    let retired = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            code: SecretString::new(outstanding.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await;
    assert_eq!(
        retired.err().map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );
    let rejected = service
        .login(LoginRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await;
    assert_eq!(
        rejected.err().map(|error| error.code()),
        Some(ErrorCode::InvalidCredentials)
    );
    Ok(())
}

#[tokio::test]
async fn memory_password_change_retires_outstanding_email_otp() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise_password_change_retires_email_otp(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_password_change_retires_outstanding_email_otp() -> Result<(), AuthError> {
    let store = Arc::new(SqliteAuthStore::in_memory()?);
    exercise_password_change_retires_email_otp(store.clone(), store).await
}

pub async fn exercise_password_reset_races_email_otp(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let service = email_otp_service(
        Arc::clone(&auth_store),
        otp_store,
        EmailOtpMode::SignInOrSignUp,
    )?;
    let realm_id = RealmId::new();
    let email = "race-otp@example.test";
    service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    let delivery = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    let reset = service
        .request_password_reset(realm_id, email.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let code = delivery.code.expose_secret().to_owned();
    let reset_token = reset.token.expose_secret().to_owned();
    let raced = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            service.complete_email_otp(CompleteEmailOtpRequest {
                realm_id,
                email: email.to_owned(),
                code: SecretString::new(code.clone()),
                remember_me: false,
                device: DeviceContext::default(),
            }),
            service.reset_password(ResetPasswordRequest {
                realm_id,
                reset_token: SecretString::new(reset_token),
                new_password: SecretString::new("new correct horse battery staple"),
                device: Default::default(),
            }),
        )
    })
    .await
    .map_err(|_| AuthError::storage_unavailable())?;
    let (otp_result, reset_result) = raced;
    reset_result?;
    if let Ok(authentication) = otp_result {
        let refreshed = service
            .refresh(RefreshRequest {
                realm_id,
                refresh_token: SecretString::new(
                    authentication.tokens.refresh_token.expose_secret(),
                ),
            })
            .await;
        assert_eq!(
            refreshed.err().map(|error| error.code()),
            Some(ErrorCode::SessionRevoked)
        );
    } else {
        let code = otp_result.err().map(|error| error.code());
        assert!(
            code == Some(ErrorCode::TokenReused) || code == Some(ErrorCode::InvalidCredentials),
            "unexpected email OTP race result: {code:?}"
        );
    }
    let old_password = service
        .login(LoginRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await;
    assert_eq!(
        old_password.err().map(|error| error.code()),
        Some(ErrorCode::InvalidCredentials)
    );
    Ok(())
}

#[tokio::test]
async fn memory_password_reset_races_email_otp() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise_password_reset_races_email_otp(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_password_reset_races_email_otp() -> Result<(), AuthError> {
    let store = Arc::new(SqliteAuthStore::in_memory()?);
    exercise_password_reset_races_email_otp(store.clone(), store).await
}

#[tokio::test]
async fn email_otp_existing_only_is_generic_and_verifies_the_original_user() -> Result<(), AuthError>
{
    let store = Arc::new(MemoryAuthStore::new());
    let service = email_otp_service(
        store.clone(),
        store.clone(),
        EmailOtpMode::ExistingUsersOnly,
    )?;
    let realm_id = RealmId::new();
    let unknown = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: "unknown@example.com".to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?;
    assert!(unknown.delivery.is_none());
    let decoy = store
        .load_email_otp(realm_id, "unknown@example.com", Utc::now())
        .await?;
    assert!(matches!(
        decoy,
        EmailOtpLookup::Active(challenge) if !challenge.creates_user
    ));

    let registered = service
        .register(RegisterRequest {
            realm_id,
            email: "existing@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    let delivery = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: "EXISTING@example.com".to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    let authenticated = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: "existing@example.com".to_owned(),
            code: SecretString::new(delivery.code.expose_secret()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    assert_eq!(authenticated.user.id, registered.user.id);
    assert!(authenticated.user.email_verified);
    Ok(())
}

#[tokio::test]
async fn email_otp_attempts_survive_resends_and_success_is_single_use() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let service = email_otp_service(store.clone(), store, EmailOtpMode::SignInOrSignUp)?;
    let realm_id = RealmId::new();
    let request = || RequestEmailOtpRequest {
        realm_id,
        email: "limited@example.com".to_owned(),
        network_hash: None,
        device_hash: None,
    };
    let complete = |code: &str| CompleteEmailOtpRequest {
        realm_id,
        email: "limited@example.com".to_owned(),
        code: SecretString::new(code),
        remember_me: false,
        device: DeviceContext::default(),
    };
    let _first = service.request_email_otp(request()).await?;
    for _ in 0..4 {
        assert_eq!(
            service
                .complete_email_otp(complete("00000000"))
                .await
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::InvalidCredentials)
        );
    }
    let replacement = service
        .request_email_otp(request())
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(
        service
            .complete_email_otp(complete("00000000"))
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::RateLimited)
    );
    assert_eq!(
        service
            .complete_email_otp(complete(replacement.code.expose_secret()))
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::RateLimited)
    );

    let replay_email = "replay@example.com";
    let delivery = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: replay_email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?;
    let replay_request = || CompleteEmailOtpRequest {
        realm_id,
        email: replay_email.to_owned(),
        code: SecretString::new(delivery.code.expose_secret()),
        remember_me: false,
        device: DeviceContext::default(),
    };
    service.complete_email_otp(replay_request()).await?;
    assert_eq!(
        service
            .complete_email_otp(replay_request())
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );
    Ok(())
}

pub async fn exercise_contract(service: Arc<AuthService>) -> Result<(), AuthError> {
    let realm_id = RealmId::new();
    let authentication = register_verify_login(&service, realm_id).await?;
    let user_id = authentication.user.id;
    let access = authentication
        .tokens
        .access_token
        .expose_secret()
        .to_owned();
    let refresh = authentication
        .tokens
        .refresh_token
        .expose_secret()
        .to_owned();

    let validated = service
        .validate_access(realm_id, &SecretString::new(access.clone()))
        .await?;
    assert_eq!(validated.user.id, user_id);
    assert_eq!(
        service
            .list_sessions(realm_id, &SecretString::new(access.clone()))
            .await?
            .len(),
        1
    );

    let rotated = service
        .refresh(RefreshRequest {
            realm_id,
            refresh_token: SecretString::new(refresh.clone()),
        })
        .await?;
    assert_eq!(rotated.user.id, user_id);
    assert_ne!(rotated.tokens.refresh_token.expose_secret(), refresh);

    let replay = service
        .refresh(RefreshRequest {
            realm_id,
            refresh_token: SecretString::new(refresh),
        })
        .await;
    assert_eq!(
        replay.err().map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );
    let revoked_access = service
        .validate_access(
            realm_id,
            &SecretString::new(rotated.tokens.access_token.expose_secret()),
        )
        .await;
    assert_eq!(
        revoked_access.err().map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    Ok(())
}

pub async fn exercise_mfa_contract(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let instant = Utc
        .with_ymd_and_hms(2026, 7, 28, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let service = service_with_clock(store, Arc::clone(&clock))?;
    let realm_id = RealmId::new();
    let initial = register_verify_login(&service, realm_id).await?;
    let initial_access = SecretString::new(initial.tokens.access_token.expose_secret());

    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(initial_access.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "SDK Auth Contract".to_owned(),
        })
        .await?;
    let enrollment_code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    let activation = service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(initial_access.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(enrollment_code),
            trust_current_device: false,
        })
        .await?;
    assert_eq!(activation.recovery_codes.len(), 10);
    let first_recovery = activation.recovery_codes[0].expose_secret().to_owned();
    let upgraded = service.validate_access(realm_id, &initial_access).await?;
    assert_eq!(
        upgraded.session.authentication_method,
        AuthenticationMethod::PasswordTotp
    );

    clock.advance(Duration::seconds(30))?;
    let challenge = second_factor(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext {
                    name: Some("mfa device".to_owned()),
                    network_hash: Some("network:mfa".to_owned()),
                    user_agent: Some("mfa-contract".to_owned()),
                },
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    let challenge_token = challenge.token.expose_secret().to_owned();
    let login_code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    let mfa_authentication = service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(challenge_token.clone()),
            proof: SecondFactorProof::Totp(SecretString::new(login_code.clone())),
            trust_device: true,
        })
        .await?;
    assert_eq!(
        mfa_authentication.session.authentication_method,
        AuthenticationMethod::PasswordTotp
    );
    let grant = mfa_authentication
        .trusted_device_grant
        .as_ref()
        .ok_or_else(AuthError::storage_unavailable)?;
    let first_trusted_token = grant.token.expose_secret().to_owned();
    let trusted_device_id = grant.device.id;
    let replay = service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(challenge_token),
            proof: SecondFactorProof::Totp(SecretString::new(login_code)),
            trust_device: false,
        })
        .await;
    assert_eq!(
        replay.err().map(|error| error.code()),
        Some(ErrorCode::SecondFactorInvalid)
    );

    let trusted_authentication = authenticated(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: true,
                device: DeviceContext::default(),
                trusted_device_token: Some(SecretString::new(first_trusted_token.clone())),
                device_token: None,
            })
            .await?,
    )?;
    assert_eq!(
        trusted_authentication.session.authentication_method,
        AuthenticationMethod::PasswordTrustedDevice
    );
    let rotated_grant = trusted_authentication
        .trusted_device_grant
        .as_ref()
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(rotated_grant.device.id, trusted_device_id);
    assert_ne!(rotated_grant.token.expose_secret(), first_trusted_token);
    let trusted_access =
        SecretString::new(trusted_authentication.tokens.access_token.expose_secret());
    assert_eq!(
        service
            .list_trusted_devices(realm_id, &trusted_access)
            .await?
            .len(),
        1
    );
    let session_count = service
        .list_sessions(realm_id, &trusted_access)
        .await?
        .len();
    let replayed_trusted = second_factor(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: Some(SecretString::new(first_trusted_token)),
                device_token: None,
            })
            .await?,
    )?;
    assert_eq!(
        service
            .list_sessions(realm_id, &trusted_access)
            .await?
            .len(),
        session_count
    );
    let devices = service
        .list_trusted_devices(realm_id, &trusted_access)
        .await?;
    assert!(devices[0].revoked_at.is_some());
    drop(replayed_trusted);

    let recovery_challenge = second_factor(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    let recovery_authentication = service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(recovery_challenge.token.expose_secret()),
            proof: SecondFactorProof::RecoveryCode(SecretString::new(first_recovery.clone())),
            trust_device: false,
        })
        .await?;
    assert_eq!(
        recovery_authentication.session.authentication_method,
        AuthenticationMethod::PasswordRecoveryCode
    );
    let reused_recovery_challenge = second_factor(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    let reused_recovery = service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(reused_recovery_challenge.token.expose_secret()),
            proof: SecondFactorProof::RecoveryCode(SecretString::new(first_recovery)),
            trust_device: false,
        })
        .await;
    assert_eq!(
        reused_recovery.err().map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );

    let reset = service
        .request_password_reset(realm_id, "user@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .reset_password(ResetPasswordRequest {
            realm_id,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new("new correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    let post_reset_challenge = second_factor(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("new correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    clock.advance(Duration::seconds(30))?;
    let post_reset_code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    let post_reset_authentication = service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(post_reset_challenge.token.expose_secret()),
            proof: SecondFactorProof::Totp(SecretString::new(post_reset_code)),
            trust_device: false,
        })
        .await?;

    clock.advance(Duration::seconds(30))?;
    let disable_code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    service
        .disable_mfa(ManageMfaRequest {
            realm_id,
            access_token: SecretString::new(
                post_reset_authentication
                    .tokens
                    .access_token
                    .expose_secret(),
            ),
            proof: MfaManagementProof {
                password: SecretString::new("new correct horse battery staple"),
                second_factor: SecondFactorProof::Totp(SecretString::new(disable_code)),
            },
        })
        .await?;
    let password_only = authenticated(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("new correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    assert_eq!(
        password_only.session.authentication_method,
        AuthenticationMethod::Password
    );
    Ok(())
}

pub async fn exercise_vault_rewrap(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let instant = Utc
        .with_ymd_and_hms(2026, 7, 28, 15, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let old_service = service_with_vault(
        Arc::clone(&store),
        Arc::clone(&clock),
        rotating_vault("old-v1", &[("old-v1", 0x11)])?,
    )?;
    let realm_id = RealmId::new();
    let initial = register_verify_login(&old_service, realm_id).await?;
    let access_token = SecretString::new(initial.tokens.access_token.expose_secret());
    let enrollment = old_service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(access_token.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "SDK Auth Rewrap".to_owned(),
        })
        .await?;
    let code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    old_service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token,
            enrollment_id: enrollment.id,
            code: SecretString::new(code),
            trust_current_device: false,
        })
        .await?;
    drop(old_service);

    // A sign-in may accept a code between the read and the write of a rewrap.
    // The counter it stored stays, or that code would work a second time.
    let mut stale = store
        .factors_needing_rewrap(realm_id, "new-v2", None, 10)
        .await?
        .pop()
        .ok_or_else(AuthError::storage_unavailable)?;
    let rest = store
        .factors_needing_rewrap(realm_id, "new-v2", Some(stale.id), 10)
        .await?;
    assert!(rest.is_empty());
    let user_id = stale.user_id;
    let accepted = stale.last_accepted_counter.take();
    assert!(accepted.is_some());
    assert!(store.update_rewrapped_factor(stale, "old-v1").await?);
    assert_eq!(
        store
            .find_totp_factor(realm_id, user_id)
            .await?
            .and_then(|factor| factor.last_accepted_counter),
        accepted
    );

    let rotated_service = service_with_vault(
        store,
        Arc::clone(&clock),
        rotating_vault("new-v2", &[("old-v1", 0x11), ("new-v2", 0x22)])?,
    )?;
    assert_eq!(rotated_service.rewrap_mfa_secrets(realm_id, 10).await?, 1);
    assert_eq!(rotated_service.rewrap_mfa_secrets(realm_id, 10).await?, 0);
    clock.advance(Duration::seconds(30))?;
    let challenge = second_factor(
        rotated_service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    let code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    let authentication = rotated_service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::Totp(SecretString::new(code)),
            trust_device: false,
        })
        .await?;
    assert_eq!(
        authentication.session.authentication_method,
        AuthenticationMethod::PasswordTotp
    );
    Ok(())
}

pub async fn exercise_mfa_management(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let instant = Utc
        .with_ymd_and_hms(2026, 7, 28, 18, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let service = service_with_clock(store, Arc::clone(&clock))?;
    let realm_id = RealmId::new();
    let initial = register_verify_login(&service, realm_id).await?;
    let initial_access = SecretString::new(initial.tokens.access_token.expose_secret());
    let initial_refresh = initial.tokens.refresh_token.expose_secret().to_owned();
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(initial_access.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "SDK Auth Management".to_owned(),
        })
        .await?;
    let code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    let activation = service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(initial_access.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(code),
            trust_current_device: false,
        })
        .await?;
    let old_recovery = activation.recovery_codes[0].expose_secret().to_owned();

    let mut last_failure = None;
    for _ in 0..6 {
        last_failure = Some(
            service
                .begin_totp_replacement(BeginTotpReplacementRequest {
                    realm_id,
                    access_token: SecretString::new(initial_access.expose_secret()),
                    proof: MfaManagementProof {
                        password: SecretString::new("correct horse battery staple"),
                        second_factor: SecondFactorProof::Totp(SecretString::new("invalid")),
                    },
                    issuer: "SDK Auth Replacement".to_owned(),
                })
                .await,
        );
    }
    assert_eq!(
        last_failure.and_then(Result::err).map(|error| error.code()),
        Some(ErrorCode::RateLimited)
    );

    clock.advance(Duration::minutes(16))?;
    let refreshed = service
        .refresh(RefreshRequest {
            realm_id,
            refresh_token: SecretString::new(initial_refresh),
        })
        .await?;
    let refreshed_access = SecretString::new(refreshed.tokens.access_token.expose_secret());
    let current_code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    let replacement = service
        .begin_totp_replacement(BeginTotpReplacementRequest {
            realm_id,
            access_token: SecretString::new(refreshed_access.expose_secret()),
            proof: MfaManagementProof {
                password: SecretString::new("correct horse battery staple"),
                second_factor: SecondFactorProof::Totp(SecretString::new(current_code)),
            },
            issuer: "SDK Auth Replacement".to_owned(),
        })
        .await?;
    let replacement_code = test_totp(
        replacement.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(refreshed_access.expose_secret()),
            enrollment_id: replacement.id,
            code: SecretString::new(replacement_code),
            trust_current_device: false,
        })
        .await?;

    clock.advance(Duration::seconds(30))?;
    let management_code = test_totp(
        replacement.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    let new_recovery_codes = service
        .regenerate_recovery_codes(ManageMfaRequest {
            realm_id,
            access_token: SecretString::new(refreshed_access.expose_secret()),
            proof: MfaManagementProof {
                password: SecretString::new("correct horse battery staple"),
                second_factor: SecondFactorProof::Totp(SecretString::new(management_code)),
            },
        })
        .await?;
    assert_eq!(new_recovery_codes.len(), 10);

    let old_code_challenge = second_factor(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    let old_code_result = service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(old_code_challenge.token.expose_secret()),
            proof: SecondFactorProof::RecoveryCode(SecretString::new(old_recovery)),
            trust_device: false,
        })
        .await;
    assert_eq!(
        old_code_result.err().map(|error| error.code()),
        Some(ErrorCode::SecondFactorInvalid)
    );

    let recovery_challenge = second_factor(
        service
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    let trusted_authentication = service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(recovery_challenge.token.expose_secret()),
            proof: SecondFactorProof::RecoveryCode(SecretString::new(
                new_recovery_codes[0].expose_secret(),
            )),
            trust_device: true,
        })
        .await?;
    let trusted_device_id = trusted_authentication
        .trusted_device_grant
        .as_ref()
        .ok_or_else(AuthError::storage_unavailable)?
        .device
        .id;
    let trusted_access =
        SecretString::new(trusted_authentication.tokens.access_token.expose_secret());
    assert!(
        service
            .revoke_trusted_device(RevokeTrustedDeviceRequest {
                realm_id,
                access_token: SecretString::new(trusted_access.expose_secret()),
                trusted_device_id,
            })
            .await?
    );
    assert!(
        service
            .revoke_trusted_device(RevokeTrustedDeviceRequest {
                realm_id,
                access_token: trusted_access,
                trusted_device_id,
            })
            .await?
    );
    Ok(())
}

/// A reset must close already-persisted password proofs without removing MFA.
pub async fn exercise_reset_closes_pending_mfa(
    store: Arc<dyn AuthStore>,
    check_enrollment_first: bool,
) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(Utc::now()));
    let service = service_with_clock(Arc::clone(&store), Arc::clone(&clock))?;
    let realm = RealmId::new();
    let initial = register_verify_login(&service, realm).await?;
    let access = || SecretString::new(initial.tokens.access_token.expose_secret());
    let old = "correct horse battery staple";
    let new = "a different strong password after account recovery";
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access(),
            password: SecretString::new(old),
            issuer: "Example".to_owned(),
        })
        .await?;
    let activation = service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: access(),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(
                enrollment.base32_secret.expose_secret(),
                clock.now().timestamp(),
            )?),
            trust_current_device: true,
        })
        .await?;
    let factor_before = store
        .find_totp_factor(realm, initial.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let replacement = service
        .begin_totp_replacement(BeginTotpReplacementRequest {
            realm_id: realm,
            access_token: access(),
            issuer: "Example".to_owned(),
            proof: MfaManagementProof {
                password: SecretString::new(old),
                second_factor: SecondFactorProof::RecoveryCode(SecretString::new(
                    activation.recovery_codes[0].expose_secret(),
                )),
            },
        })
        .await?;
    let login = |password: &str, trusted_device_token| LoginRequest {
        realm_id: realm,
        email: "user@example.com".to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token,
        device: DeviceContext::default(),
        device_token: None,
    };
    let pending = second_factor(service.login(login(old, None)).await?)?;
    let pending_digest = sdk_auth_crypto::digest_token(&pending.token);
    let reset = service
        .request_password_reset(realm, "user@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let reset_request = |realm_id, token: &str| ResetPasswordRequest {
        realm_id,
        reset_token: SecretString::new(token),
        new_password: SecretString::new(new),
        device: Default::default(),
    };
    // Rejected tokens must not erase a valid pending challenge or enrollment.
    for request in [
        reset_request(realm, "unknown-reset"),
        reset_request(RealmId::new(), reset.token.expose_secret()),
    ] {
        assert_eq!(
            service
                .reset_password(request)
                .await
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::TokenInvalid)
        );
    }
    assert!(matches!(
        store
            .load_mfa_login_challenge(realm, pending_digest, clock.now())
            .await?,
        sdk_auth_core::MfaChallengeLookup::Active { .. }
    ));
    assert!(
        store
            .find_totp_enrollment(realm, initial.user.id, replacement.id)
            .await?
            .is_some()
    );

    // The same email in a different realm must keep its access and pending seed.
    let other_realm = RealmId::new();
    let other = register_verify_login(&service, other_realm).await?;
    let other_access = || SecretString::new(other.tokens.access_token.expose_secret());
    let other_enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: other_realm,
            access_token: other_access(),
            password: SecretString::new(old),
            issuer: "Example".to_owned(),
        })
        .await?;

    service
        .reset_password(reset_request(realm, reset.token.expose_secret()))
        .await?;
    if check_enrollment_first {
        assert!(
            store
                .find_totp_enrollment(realm, initial.user.id, replacement.id)
                .await?
                .is_none(),
            "reset must erase the pre-reset pending enrollment"
        );
    }
    assert_eq!(
        service
            .complete_login(CompleteLoginRequest {
                realm_id: realm,
                challenge_token: SecretString::new(pending.token.expose_secret()),
                proof: SecondFactorProof::RecoveryCode(SecretString::new(
                    activation.recovery_codes[1].expose_secret()
                )),
                trust_device: true,
            })
            .await
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::SecondFactorInvalid),
        "a persisted old-password MFA challenge must not survive reset"
    );
    assert!(
        store
            .find_totp_enrollment(realm, initial.user.id, replacement.id)
            .await?
            .is_none()
    );
    assert!(service.validate_access(realm, &access()).await.is_err());
    assert!(
        service
            .refresh(RefreshRequest {
                realm_id: realm,
                refresh_token: SecretString::new(initial.tokens.refresh_token.expose_secret()),
            })
            .await
            .is_err()
    );
    assert_eq!(
        service
            .reset_password(reset_request(realm, reset.token.expose_secret()))
            .await
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::TokenReused)
    );
    assert_eq!(
        service
            .login(login(old, None))
            .await
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidCredentials)
    );
    assert_eq!(
        store
            .find_totp_factor(realm, initial.user.id)
            .await?
            .map(|f| f.id),
        Some(factor_before.id)
    );
    assert!(
        service
            .validate_access(other_realm, &other_access())
            .await
            .is_ok()
    );
    assert!(
        store
            .find_totp_enrollment(other_realm, other.user.id, other_enrollment.id)
            .await?
            .is_some()
    );

    let trusted = activation
        .trusted_device_grant
        .ok_or_else(AuthError::storage_unavailable)?;
    let fresh = second_factor(
        service
            .login(login(
                new,
                Some(SecretString::new(trusted.token.expose_secret())),
            ))
            .await?,
    )?;
    let authenticated = service
        .complete_login(CompleteLoginRequest {
            realm_id: realm,
            challenge_token: SecretString::new(fresh.token.expose_secret()),
            // Rejected old challenge must not consume this otherwise-valid proof.
            proof: SecondFactorProof::RecoveryCode(SecretString::new(
                activation.recovery_codes[1].expose_secret(),
            )),
            trust_device: false,
        })
        .await?;
    let fresh_access = SecretString::new(authenticated.tokens.access_token.expose_secret());
    assert!(
        service
            .account_security(realm, &fresh_access)
            .await?
            .mfa_enabled
    );
    assert_eq!(
        service
            .list_sessions(realm, &fresh_access)
            .await?
            .iter()
            .filter(|s| s.revoked_at.is_none())
            .count(),
        1
    );
    clock.advance(Duration::seconds(30))?;
    let fresh = second_factor(service.login(login(new, None)).await?)?;
    service
        .complete_login(CompleteLoginRequest {
            realm_id: realm,
            challenge_token: SecretString::new(fresh.token.expose_secret()),
            proof: SecondFactorProof::Totp(SecretString::new(test_totp(
                enrollment.base32_secret.expose_secret(),
                clock.now().timestamp(),
            )?)),
            trust_device: false,
        })
        .await?;
    Ok(())
}

fn rejected(result: Result<(), AuthError>) -> Option<PasswordRejectedReason> {
    result
        .err()
        .and_then(|error| error.password_rejected_reason())
}

fn error_code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

/// A refused password carries one reason, and each check runs at its place:
/// sign-up with the request's address before any account lookup, a change
/// after the session check, and a reset with the rules that only look at the
/// password, then the token, then the account's email, before the token is
/// consumed.
pub async fn exercise_password_rejected_order(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(Utc::now()));
    let service = service_with_clock(store, Arc::clone(&clock))?;
    let realm = RealmId::new();
    let email = "maria.silva@exemplo.com";
    let strong = "Correct-Horse-Battery-9";
    let in_context = "maria.silva2026";
    let register = |address: &str, password: &str| RegisterRequest {
        realm_id: realm,
        email: address.to_owned(),
        password: SecretString::new(password),
        device: DeviceContext::default(),
    };

    let registration = service.register(register(email, strong)).await?;
    service
        .verify_email(
            realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    // Sign-up: the request's address, the same answer for a taken and a free one.
    for address in [email, "maria.silva@outro.example"] {
        assert_eq!(
            service
                .register(register(address, in_context))
                .await
                .err()
                .and_then(|error| error.password_rejected_reason()),
            Some(PasswordRejectedReason::Context),
            "{address}"
        );
    }
    // The pre-check: no email, no context; the rules that only look at the
    // password still apply.
    let check = |email: Option<&str>, password: &str| {
        service.check_password(realm, email, &SecretString::new(password))
    };
    assert_eq!(
        rejected(check(Some(email), in_context)),
        Some(PasswordRejectedReason::Context)
    );
    check(None, in_context)?;
    assert_eq!(
        rejected(check(None, "short")),
        Some(PasswordRejectedReason::TooShort)
    );

    // A change: the session first, then the account's email.
    let signed_in = authenticated(
        service
            .login(LoginRequest {
                realm_id: realm,
                email: email.to_owned(),
                password: SecretString::new(strong),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            })
            .await?,
    )?;
    let change = |access_token: &str, new_password: &str| ChangePasswordRequest {
        realm_id: realm,
        access_token: SecretString::new(access_token),
        current_password: SecretString::new(strong),
        second_factor: None,
        new_password: SecretString::new(new_password),
    };
    let refused = service
        .change_password(change("not-a-session", in_context))
        .await;
    assert_eq!(rejected(refused), None, "no session, no password verdict");
    assert_eq!(
        rejected(
            service
                .change_password(change(
                    signed_in.tokens.access_token.expose_secret(),
                    in_context
                ))
                .await
        ),
        Some(PasswordRejectedReason::Context)
    );

    // A reset: the rules that only look at the password come first, so a
    // live and an unknown token get the same refusal.
    let reset = service
        .request_password_reset(realm, email.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let live = reset.token.expose_secret();
    let reset_with = |token: &str, password: &str| ResetPasswordRequest {
        realm_id: realm,
        reset_token: SecretString::new(token),
        new_password: SecretString::new(password),
        device: Default::default(),
    };
    for token in [live, "unknown-reset"] {
        assert_eq!(
            rejected(service.reset_password(reset_with(token, "short")).await),
            Some(PasswordRejectedReason::TooShort)
        );
    }
    // The account's email only for a live token.
    assert_eq!(
        error_code(
            service
                .reset_password(reset_with("unknown-reset", in_context))
                .await
        ),
        Some(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        rejected(service.reset_password(reset_with(live, in_context)).await),
        Some(PasswordRejectedReason::Context)
    );
    // The refusal left the token usable.
    service
        .reset_password(reset_with(live, "Another-Strong-Pass-77"))
        .await?;
    assert_eq!(
        error_code(service.reset_password(reset_with(live, in_context)).await),
        Some(ErrorCode::TokenReused)
    );
    assert_eq!(
        rejected(service.reset_password(reset_with(live, "short")).await),
        Some(PasswordRejectedReason::TooShort)
    );
    let expiring = service
        .request_password_reset(realm, email.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    clock.advance(Duration::minutes(31))?;
    assert_eq!(
        error_code(
            service
                .reset_password(reset_with(expiring.token.expose_secret(), in_context))
                .await
        ),
        Some(ErrorCode::TokenExpired)
    );
    Ok(())
}

#[tokio::test]
async fn memory_password_rejected_order() -> Result<(), AuthError> {
    exercise_password_rejected_order(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_password_rejected_order() -> Result<(), AuthError> {
    exercise_password_rejected_order(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn memory_reset_closes_pending_mfa_login() -> Result<(), AuthError> {
    exercise_reset_closes_pending_mfa(Arc::new(MemoryAuthStore::new()), false).await
}

#[tokio::test]
async fn sqlite_reset_closes_pending_mfa_login() -> Result<(), AuthError> {
    exercise_reset_closes_pending_mfa(Arc::new(SqliteAuthStore::in_memory()?), false).await
}

#[tokio::test]
async fn memory_reset_erases_pending_mfa_enrollment() -> Result<(), AuthError> {
    exercise_reset_closes_pending_mfa(Arc::new(MemoryAuthStore::new()), true).await
}

#[tokio::test]
async fn sqlite_reset_erases_pending_mfa_enrollment() -> Result<(), AuthError> {
    exercise_reset_closes_pending_mfa(Arc::new(SqliteAuthStore::in_memory()?), true).await
}

const BREACHED_LOGIN: &str = r#"{"stage":"login","reason":"password_compromised"}"#;

/// `user@example.com` signed in with its password and enrolled in TOTP: the
/// session and the factor's seed.
async fn totp_account(
    service: &AuthService,
    clock: &ManualClock,
    realm: RealmId,
) -> Result<(sdk_auth_core::Authentication, String), AuthError> {
    let session = register_verify_login(service, realm).await?;
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(session.tokens.access_token.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "Example".to_owned(),
        })
        .await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(session.tokens.access_token.expose_secret()),
            enrollment_id: enrollment.id,
            code: next_totp(clock, &seed)?,
            trust_current_device: false,
        })
        .await?;
    Ok((session, seed))
}

/// A code for the next TOTP time step.
fn next_totp(clock: &ManualClock, seed: &str) -> Result<SecretString, AuthError> {
    clock.advance(Duration::seconds(30))?;
    Ok(SecretString::new(test_totp(seed, clock.now().timestamp())?))
}

fn user_login(realm: RealmId, password: &str) -> LoginRequest {
    LoginRequest {
        realm_id: realm,
        email: "user@example.com".to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    }
}

fn totp_completion(
    realm: RealmId,
    challenge: &sdk_auth_core::MfaLoginChallenge,
    code: SecretString,
) -> CompleteLoginRequest {
    CompleteLoginRequest {
        realm_id: realm,
        challenge_token: SecretString::new(challenge.token.expose_secret()),
        proof: SecondFactorProof::Totp(code),
        trust_device: false,
    }
}

/// What the login stage asks for when it finds `user`'s password at
/// `revision` breached under `require_change`.
fn compromised_access(
    realm: RealmId,
    user: UserId,
    revision: u64,
    now: chrono::DateTime<Utc>,
) -> RevokeCompromisedPasswordAccess {
    let mut audit =
        AuditRecord::succeeded_system_action(realm, user, AuthEventKind::SessionsRevoked, now)
            .published();
    BREACHED_LOGIN.clone_into(&mut audit.metadata_json);
    RevokeCompromisedPasswordAccess {
        realm_id: realm,
        user_id: user,
        revision,
        now,
        audit,
    }
}

async fn breached_login_events(store: &dyn AuthStore, user: UserId) -> Result<usize, AuthError> {
    // Compared as JSON: a `jsonb` column does not keep the order of the keys.
    let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).ok();
    Ok(store
        .pending_events(1_000)
        .await?
        .iter()
        .filter(|event| {
            event.kind == AuthEventKind::SessionsRevoked
                && event.user_id == user
                && json(&event.payload) == json(BREACHED_LOGIN)
        })
        .count())
}

/// A finding at the account's current revision ends every session of the
/// account and consumes its pending second-factor challenges, in one step,
/// with one audit record; the same call again finds nothing left. Other
/// accounts are untouched.
pub async fn exercise_revoke_compromised_password_access(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(Utc::now()));
    let service = service_with_clock(Arc::clone(&store), Arc::clone(&clock))?;
    let realm = RealmId::new();
    let password = "correct horse battery staple";
    let (session, seed) = totp_account(&service, &clock, realm).await?;
    // A new sign-in replaces the account's pending challenge: complete one
    // first, then leave the next pending.
    let first = second_factor(service.login(user_login(realm, password)).await?)?;
    let second = service
        .complete_login(totp_completion(realm, &first, next_totp(&clock, &seed)?))
        .await?;
    let pending = second_factor(service.login(user_login(realm, password)).await?)?;
    let other_realm = RealmId::new();
    let other = register_verify_login(&service, other_realm).await?;
    let revision = store
        .find_password_user_by_email(realm, "user@example.com")
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .revision;
    let user = session.user.id;

    let revoked = store
        .revoke_compromised_password_access(compromised_access(realm, user, revision, clock.now()))
        .await?;
    assert_eq!(
        revoked,
        RevokedAccess {
            sessions: 2,
            challenges: 1,
        }
    );
    for ended in [&session, &second] {
        assert!(
            service
                .validate_access(
                    realm,
                    &SecretString::new(ended.tokens.access_token.expose_secret())
                )
                .await
                .is_err()
        );
    }
    assert_eq!(
        error_code(
            service
                .complete_login(totp_completion(realm, &pending, next_totp(&clock, &seed)?))
                .await
        ),
        Some(ErrorCode::SecondFactorInvalid)
    );
    assert!(
        service
            .validate_access(
                other_realm,
                &SecretString::new(other.tokens.access_token.expose_secret())
            )
            .await
            .is_ok()
    );
    assert_eq!(breached_login_events(store.as_ref(), user).await?, 1);

    // Nothing left: no record either.
    assert_eq!(
        store
            .revoke_compromised_password_access(compromised_access(
                realm,
                user,
                revision,
                clock.now()
            ))
            .await?,
        RevokedAccess::default()
    );
    assert_eq!(breached_login_events(store.as_ref(), user).await?, 1);
    Ok(())
}

/// A finding about a revision that is no longer current, or an account that
/// does not exist, revokes nothing: the new password's sessions and pending
/// challenges stay, and nothing is recorded.
pub async fn exercise_compromised_access_with_a_stale_revision(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(Utc::now()));
    let service = service_with_clock(Arc::clone(&store), Arc::clone(&clock))?;
    let realm = RealmId::new();
    let new = "a different strong password after account recovery";
    let (session, seed) = totp_account(&service, &clock, realm).await?;
    let user = session.user.id;
    let stale = store
        .find_password_user_by_email(realm, "user@example.com")
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .revision;
    let reset = service
        .request_password_reset(realm, "user@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .reset_password(ResetPasswordRequest {
            realm_id: realm,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new(new),
            device: Default::default(),
        })
        .await?;
    let first = second_factor(service.login(user_login(realm, new)).await?)?;
    let current = service
        .complete_login(totp_completion(realm, &first, next_totp(&clock, &seed)?))
        .await?;
    let pending = second_factor(service.login(user_login(realm, new)).await?)?;
    let revision = store
        .find_password_user_by_email(realm, "user@example.com")
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .revision;
    assert_ne!(revision, stale);

    for (user_id, revision) in [(user, stale), (UserId::new(), revision)] {
        assert_eq!(
            store
                .revoke_compromised_password_access(compromised_access(
                    realm,
                    user_id,
                    revision,
                    clock.now()
                ))
                .await?,
            RevokedAccess::default()
        );
    }
    assert!(
        service
            .validate_access(
                realm,
                &SecretString::new(current.tokens.access_token.expose_secret())
            )
            .await
            .is_ok()
    );
    service
        .complete_login(totp_completion(realm, &pending, next_totp(&clock, &seed)?))
        .await?;
    assert_eq!(breached_login_events(store.as_ref(), user).await?, 0);
    Ok(())
}

#[tokio::test]
async fn memory_revoking_a_compromised_password_ends_sessions_and_pending_challenges()
-> Result<(), AuthError> {
    exercise_revoke_compromised_password_access(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_revoking_a_compromised_password_ends_sessions_and_pending_challenges()
-> Result<(), AuthError> {
    exercise_revoke_compromised_password_access(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn memory_a_stale_revision_revokes_nothing() -> Result<(), AuthError> {
    exercise_compromised_access_with_a_stale_revision(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_a_stale_revision_revokes_nothing() -> Result<(), AuthError> {
    exercise_compromised_access_with_a_stale_revision(Arc::new(SqliteAuthStore::in_memory()?)).await
}

async fn exercise_password_change(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let service = service(store)?;
    let realm = RealmId::new();
    let initial = register_verify_login(&service, realm).await?;
    let access = SecretString::new(initial.tokens.access_token.expose_secret());
    let state = service.account_security(realm, &access).await?;
    assert!(state.email_verified && state.has_password && !state.mfa_enabled);
    let request = |password: &str, new_password: &str| sdk_auth_core::ChangePasswordRequest {
        realm_id: realm,
        access_token: SecretString::new(access.expose_secret()),
        current_password: SecretString::new(password),
        new_password: SecretString::new(new_password),
        second_factor: None,
    };
    let old = "correct horse battery staple";
    let new = "a different secure password for this account";
    assert_eq!(
        service
            .change_password(request("wrong password", new))
            .await
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidCredentials)
    );
    assert_eq!(
        service
            .change_password(request(old, "weak"))
            .await
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidInput)
    );
    assert!(service.validate_access(realm, &access).await.is_ok());
    let reset = service
        .request_password_reset(realm, "user@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let (a, b) = tokio::join!(
        service.change_password(request(old, new)),
        service.change_password(request(old, new))
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert!(service.validate_access(realm, &access).await.is_err());
    assert!(
        service
            .refresh(RefreshRequest {
                realm_id: realm,
                refresh_token: SecretString::new(initial.tokens.refresh_token.expose_secret())
            })
            .await
            .is_err()
    );
    assert!(
        service
            .reset_password(ResetPasswordRequest {
                realm_id: realm,
                reset_token: SecretString::new(reset.token.expose_secret()),
                new_password: SecretString::new(old),
                device: Default::default(),
            })
            .await
            .is_err()
    );
    let login = |password: &str| LoginRequest {
        realm_id: realm,
        email: "user@example.com".to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    };
    assert!(service.login(login(old)).await.is_err());
    let changed = authenticated(service.login(login(new)).await?)?;
    assert_eq!(
        service
            .list_sessions(
                realm,
                &SecretString::new(changed.tokens.access_token.expose_secret())
            )
            .await?
            .iter()
            .filter(|s| s.revoked_at.is_none())
            .count(),
        1
    );
    assert_eq!(
        service
            .pending_events(100)
            .await?
            .iter()
            .filter(|e| e.kind == sdk_auth_types::AuthEventKind::PasswordChanged)
            .count(),
        1
    );
    Ok(())
}

async fn exercise_password_change_with_mfa(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let service = service(store)?;
    let realm = RealmId::new();
    let initial = register_verify_login(&service, realm).await?;
    let access = SecretString::new(initial.tokens.access_token.expose_secret());
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(access.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "Example".to_owned(),
        })
        .await?;
    let activation = service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: realm,
            access_token: SecretString::new(access.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(
                enrollment.base32_secret.expose_secret(),
                Utc::now().timestamp(),
            )?),
            trust_current_device: true,
        })
        .await?;
    assert!(service.account_security(realm, &access).await?.mfa_enabled);
    let pending_before_change = second_factor(
        service
            .login(LoginRequest {
                realm_id: realm,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            })
            .await?,
    )?;
    let request = |proof| sdk_auth_core::ChangePasswordRequest {
        realm_id: realm,
        access_token: SecretString::new(access.expose_secret()),
        current_password: SecretString::new("correct horse battery staple"),
        new_password: SecretString::new("another strong replacement password"),
        second_factor: proof,
    };
    assert_eq!(
        service
            .change_password(request(None))
            .await
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::SecondFactorInvalid)
    );
    service
        .change_password(request(Some(SecondFactorProof::RecoveryCode(
            SecretString::new(activation.recovery_codes[0].expose_secret()),
        ))))
        .await?;
    assert!(service.validate_access(realm, &access).await.is_err());
    assert!(
        service
            .complete_login(CompleteLoginRequest {
                realm_id: realm,
                challenge_token: SecretString::new(pending_before_change.token.expose_secret()),
                proof: SecondFactorProof::RecoveryCode(SecretString::new(
                    activation.recovery_codes[2].expose_secret()
                )),
                trust_device: false,
            })
            .await
            .is_err(),
        "a login initiated with the old password must not survive replacement"
    );
    let outcome = service
        .login(LoginRequest {
            realm_id: realm,
            email: "user@example.com".to_owned(),
            password: SecretString::new("another strong replacement password"),
            remember_me: false,
            trusted_device_token: activation
                .trusted_device_grant
                .map(|d| SecretString::new(d.token.expose_secret())),
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?;
    let challenge = second_factor(outcome)?;
    let authenticated = service
        .complete_login(CompleteLoginRequest {
            realm_id: realm,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::RecoveryCode(SecretString::new(
                activation.recovery_codes[1].expose_secret(),
            )),
            trust_device: false,
        })
        .await?;
    assert!(
        service
            .account_security(
                realm,
                &SecretString::new(authenticated.tokens.access_token.expose_secret())
            )
            .await?
            .mfa_enabled
    );
    Ok(())
}

#[tokio::test]
async fn memory_password_change_is_atomic_and_revokes_access() -> Result<(), AuthError> {
    exercise_password_change(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_password_change_is_atomic_and_revokes_access() -> Result<(), AuthError> {
    exercise_password_change(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn memory_password_change_requires_and_preserves_mfa() -> Result<(), AuthError> {
    exercise_password_change_with_mfa(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_password_change_requires_and_preserves_mfa() -> Result<(), AuthError> {
    exercise_password_change_with_mfa(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn memory_delivers_secrets_to_the_stored_address() -> Result<(), AuthError> {
    stored_delivery_address(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_delivers_secrets_to_the_stored_address() -> Result<(), AuthError> {
    stored_delivery_address(Arc::new(SqliteAuthStore::in_memory()?)).await
}

async fn stored_delivery_address(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let service = service(store)?;
    let realm_id = RealmId::new();
    service
        .register(RegisterRequest {
            realm_id,
            email: "Alice@case-sensitive.example".to_owned(),
            password: SecretString::new("a sufficiently long passphrase"),
            device: Default::default(),
        })
        .await?;
    let verification = service
        .request_email_verification(realm_id, "alice@case-sensitive.example".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(verification.recipient_email, "Alice@case-sensitive.example");
    let reset = service
        .request_password_reset(realm_id, "alice@case-sensitive.example".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(reset.recipient_email, "Alice@case-sensitive.example");
    assert!(
        service
            .request_password_reset(realm_id, "missing@case-sensitive.example".to_owned())
            .await?
            .is_none()
    );
    Ok(())
}

/// Reissue retires the previous secret and keeps the address stored at issue time.
///
/// The SDK has no operation that rewrites `users.email`. A second request cannot
/// point an outstanding verification or reset at another mailbox.
pub async fn exercise_reissue_keeps_stored_recipient(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let service = service(store)?;
    let realm_id = RealmId::new();
    let stored = "Alice@case-sensitive.example";
    service
        .register(RegisterRequest {
            realm_id,
            email: stored.to_owned(),
            password: SecretString::new("a sufficiently long passphrase"),
            device: Default::default(),
        })
        .await?;
    let first_verification = service
        .request_email_verification(realm_id, "alice@case-sensitive.example".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(first_verification.recipient_email, stored);
    let retired_verification = first_verification.token.expose_secret().to_owned();
    let replacement_verification = service
        .request_email_verification(realm_id, " Alice@case-sensitive.example ".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(replacement_verification.recipient_email, stored);
    assert_eq!(
        service
            .verify_email(realm_id, &SecretString::new(retired_verification))
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    service
        .verify_email(
            realm_id,
            &SecretString::new(replacement_verification.token.expose_secret()),
        )
        .await?;

    let first_reset = service
        .request_password_reset(realm_id, "alice@case-sensitive.example".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(first_reset.recipient_email, stored);
    let retired_reset = first_reset.token.expose_secret().to_owned();
    let replacement_reset = service
        .request_password_reset(realm_id, "Alice@case-sensitive.example".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(replacement_reset.recipient_email, stored);
    assert_eq!(
        service
            .reset_password(ResetPasswordRequest {
                realm_id,
                reset_token: SecretString::new(retired_reset),
                new_password: SecretString::new("another sufficiently long passphrase"),
                device: Default::default(),
            })
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    service
        .reset_password(ResetPasswordRequest {
            realm_id,
            reset_token: SecretString::new(replacement_reset.token.expose_secret()),
            new_password: SecretString::new("another sufficiently long passphrase"),
            device: Default::default(),
        })
        .await?;
    Ok(())
}

#[tokio::test]
async fn memory_reissue_keeps_stored_recipient() -> Result<(), AuthError> {
    exercise_reissue_keeps_stored_recipient(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_reissue_keeps_stored_recipient() -> Result<(), AuthError> {
    exercise_reissue_keeps_stored_recipient(Arc::new(SqliteAuthStore::in_memory()?)).await
}

/// Eight overlapping reissues leave one live verification secret for the stored address.
pub async fn exercise_concurrent_reissue_keeps_one_secret(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let service = service(store)?;
    let realm_id = RealmId::new();
    let stored = "Alice@case-sensitive.example";
    service
        .register(RegisterRequest {
            realm_id,
            email: stored.to_owned(),
            password: SecretString::new("a sufficiently long passphrase"),
            device: Default::default(),
        })
        .await?;
    // Every racer must fit in the per-address delivery budget, which sign-up
    // already used once.
    let racers = AuthConfig::default().delivery_attempts.max_failures as usize - 1;
    let mut joins = Vec::with_capacity(racers);
    for _ in 0..racers {
        let service = Arc::clone(&service);
        joins.push(tokio::spawn(async move {
            service
                .request_email_verification(realm_id, "alice@case-sensitive.example".to_owned())
                .await
        }));
    }
    let mut dispatches = Vec::with_capacity(joins.len());
    for join in joins {
        let dispatch = join
            .await
            .map_err(|_| AuthError::storage_unavailable())??
            .ok_or_else(AuthError::storage_unavailable)?;
        assert_eq!(dispatch.recipient_email, stored);
        dispatches.push(dispatch);
    }
    let mut accepted = 0;
    for dispatch in dispatches {
        if service
            .verify_email(realm_id, &SecretString::new(dispatch.token.expose_secret()))
            .await
            .is_ok()
        {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 1);
    Ok(())
}

#[tokio::test]
async fn memory_concurrent_reissue_keeps_one_secret() -> Result<(), AuthError> {
    exercise_concurrent_reissue_keeps_one_secret(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_concurrent_reissue_keeps_one_secret() -> Result<(), AuthError> {
    exercise_concurrent_reissue_keeps_one_secret(Arc::new(SqliteAuthStore::in_memory()?)).await
}

struct FixedEmailOtp {
    inner: Blake3EmailOtpEngine,
}

impl EmailOtpCodeEngine for FixedEmailOtp {
    fn generate(&self) -> Result<SecretString, AuthError> {
        Ok(SecretString::new("13572468".to_owned()))
    }

    fn digest(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        code: &SecretString,
    ) -> TokenDigest {
        self.inner.digest(realm_id, normalized_email, code)
    }
}

/// Enrolled TOTP must not email a code, and completing that code must not open a session.
pub async fn exercise_enrolled_totp_blocks_email_otp(
    auth_store: Arc<dyn AuthStore>,
    otp_store: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let instant = Utc
        .with_ymd_and_hms(2026, 8, 1, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let config = AuthConfig {
        email_otp_mode: EmailOtpMode::SignInOrSignUp,
        ..AuthConfig::default()
    };
    let service = AuthService::builder()
        .store(auth_store)
        .email_otp_store(otp_store)
        .email_otp_engine(Arc::new(FixedEmailOtp {
            inner: Blake3EmailOtpEngine::new(SecretBytes::new(vec![0x33; 32]))?,
        }))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(vault()?)
        .clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .config(config)
        .build()?;
    let realm_id = RealmId::new();
    let authenticated = register_verify_login(&service, realm_id).await?;
    let access = SecretString::new(authenticated.tokens.access_token.expose_secret());
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(access.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "SDK Auth Contract".to_owned(),
        })
        .await?;
    let enrollment_code = test_totp(
        enrollment.base32_secret.expose_secret(),
        clock.now().timestamp(),
    )?;
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(access.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(enrollment_code),
            trust_current_device: false,
        })
        .await?;
    let requested = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: "user@example.com".to_owned(),
            network_hash: Some("network-otp".to_owned()),
            device_hash: Some("device-otp".to_owned()),
        })
        .await?;
    assert!(requested.delivery.is_none());
    let wrong = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: "user@example.com".to_owned(),
            code: SecretString::new("00000000".to_owned()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await;
    assert_eq!(
        wrong.err().map(|error| error.code()),
        Some(ErrorCode::InvalidCredentials)
    );
    let known = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: "user@example.com".to_owned(),
            code: SecretString::new("13572468".to_owned()),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await;
    assert_eq!(
        known.err().map(|error| error.code()),
        Some(ErrorCode::InvalidCredentials)
    );
    Ok(())
}

#[tokio::test]
async fn memory_enrolled_totp_blocks_email_otp() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise_enrolled_totp_blocks_email_otp(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_enrolled_totp_blocks_email_otp() -> Result<(), AuthError> {
    let store = Arc::new(SqliteAuthStore::in_memory()?);
    exercise_enrolled_totp_blocks_email_otp(store.clone(), store).await
}

pub async fn restore_floor<S>(store: Arc<S>) -> Result<(), AuthError>
where
    S: AuthStore + 'static,
{
    let instant = Utc
        .with_ymd_and_hms(2026, 10, 17, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let service = service_with_clock(store.clone(), clock.clone())?;
    let realm_id = RealmId::new();
    let first = register_verify_login(&service, realm_id).await?;
    let access = SecretString::new(first.tokens.access_token.expose_secret());
    let refresh = SecretString::new(first.tokens.refresh_token.expose_secret());
    service.validate_access(realm_id, &access).await?;
    clock.advance(Duration::minutes(2))?;
    let restored = AuthService::builder()
        .store(store)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(vault()?)
        .clock(clock)
        .config(AuthConfig {
            session_issued_after: Some(instant + Duration::minutes(1)),
            ..AuthConfig::default()
        })
        .build()?;
    assert_eq!(
        restored
            .validate_access(realm_id, &access)
            .await
            .map(|_| ())
            .map_err(|error| error.code()),
        Err(ErrorCode::SessionRevoked)
    );
    assert_eq!(
        restored
            .refresh(RefreshRequest {
                realm_id,
                refresh_token: refresh,
            })
            .await
            .map(|_| ())
            .map_err(|error| error.code()),
        Err(ErrorCode::SessionRevoked)
    );
    let fresh = authenticated(
        restored
            .login(LoginRequest {
                realm_id,
                email: "user@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            })
            .await?,
    )?;
    restored
        .validate_access(
            realm_id,
            &SecretString::new(fresh.tokens.access_token.expose_secret()),
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn memory_rejects_sessions_issued_before_the_restore_floor() -> Result<(), AuthError> {
    restore_floor(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_rejects_sessions_issued_before_the_restore_floor() -> Result<(), AuthError> {
    restore_floor(Arc::new(SqliteAuthStore::in_memory()?)).await
}

fn password_login(realm_id: RealmId, trusted_device_token: Option<&str>) -> LoginRequest {
    LoginRequest {
        realm_id,
        email: "user@example.com".to_owned(),
        password: SecretString::new("correct horse battery staple"),
        remember_me: false,
        trusted_device_token: trusted_device_token.map(SecretString::new),
        device: DeviceContext::default(),
        device_token: None,
    }
}

/// A trusted-device grant issued before the session floor no longer skips
/// the second factor, and the floor revokes it for good.
pub async fn trusted_device_floor<S>(store: Arc<S>) -> Result<(), AuthError>
where
    S: AuthStore + 'static,
{
    let instant = Utc
        .with_ymd_and_hms(2026, 10, 17, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let service = service_with_clock(store.clone(), clock.clone())?;
    let realm_id = RealmId::new();
    let initial = register_verify_login(&service, realm_id).await?;
    let access = initial.tokens.access_token.expose_secret().to_owned();
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(access.as_str()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "SDK Auth Contract".to_owned(),
        })
        .await?;
    let secret = enrollment.base32_secret.expose_secret().to_owned();
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(access.as_str()),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(&secret, clock.now().timestamp())?),
            trust_current_device: false,
        })
        .await?;
    clock.advance(Duration::seconds(30))?;
    let challenge = second_factor(service.login(password_login(realm_id, None)).await?)?;
    let granted = service
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::Totp(SecretString::new(test_totp(
                &secret,
                clock.now().timestamp(),
            )?)),
            trust_device: true,
        })
        .await?;
    let token = granted
        .trusted_device_grant
        .ok_or_else(AuthError::storage_unavailable)?
        .token
        .expose_secret()
        .to_owned();
    // Before any floor the grant skips the second factor, and rotates.
    let skipped = authenticated(
        service
            .login(password_login(realm_id, Some(&token)))
            .await?,
    )?;
    let token = skipped
        .trusted_device_grant
        .ok_or_else(AuthError::storage_unavailable)?
        .token
        .expose_secret()
        .to_owned();

    // After a restore, the floor lands after the grant was issued.
    clock.advance(Duration::minutes(2))?;
    let restored = AuthService::builder()
        .store(store)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(vault()?)
        .clock(clock.clone())
        .config(AuthConfig {
            session_issued_after: Some(clock.now() - Duration::minutes(1)),
            ..AuthConfig::default()
        })
        .build()?;
    second_factor(
        restored
            .login(password_login(realm_id, Some(&token)))
            .await?,
    )?;
    // Revoked, not only refused: without the floor it is still not trusted.
    second_factor(
        service
            .login(password_login(realm_id, Some(&token)))
            .await?,
    )?;
    Ok(())
}

#[tokio::test]
async fn memory_trusted_devices_issued_before_the_floor_need_mfa() -> Result<(), AuthError> {
    trusted_device_floor(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_trusted_devices_issued_before_the_floor_need_mfa() -> Result<(), AuthError> {
    trusted_device_floor(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn memory_adapter_satisfies_auth_contract() -> Result<(), AuthError> {
    exercise_contract(service(Arc::new(MemoryAuthStore::new()))?).await
}

#[tokio::test]
async fn sqlite_adapter_satisfies_auth_contract() -> Result<(), AuthError> {
    exercise_contract(service(Arc::new(SqliteAuthStore::in_memory()?))?).await
}

#[tokio::test]
async fn memory_adapter_satisfies_mfa_contract() -> Result<(), AuthError> {
    exercise_mfa_contract(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_adapter_satisfies_mfa_contract() -> Result<(), AuthError> {
    exercise_mfa_contract(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn memory_adapter_rewraps_mfa_vault_keys() -> Result<(), AuthError> {
    exercise_vault_rewrap(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_adapter_rewraps_mfa_vault_keys() -> Result<(), AuthError> {
    exercise_vault_rewrap(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn factors_under_a_lost_key_do_not_stop_the_others() -> Result<(), AuthError> {
    lost_key(Arc::new(MemoryAuthStore::new())).await?;
    lost_key(Arc::new(SqliteAuthStore::in_memory()?)).await
}

/// The batch is smaller than the number of factors that do not open, whatever
/// the order in which the store returns them.
async fn lost_key(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(Utc::now()));
    let realm_id = RealmId::new();
    for (key_id, fill, email) in [
        ("lost-v0", 0x10, "first@example.com"),
        ("lost-v0", 0x10, "second@example.com"),
        ("old-v1", 0x11, "third@example.com"),
        ("lost-v0", 0x10, "fourth@example.com"),
    ] {
        let service = service_with_vault(
            Arc::clone(&store),
            Arc::clone(&clock),
            rotating_vault(key_id, &[(key_id, fill)])?,
        )?;
        let session = register_verify_login_as(&service, realm_id, email, email).await?;
        let access = || SecretString::new(session.tokens.access_token.expose_secret());
        let enrollment = service
            .begin_totp_enrollment(BeginTotpEnrollmentRequest {
                realm_id,
                access_token: access(),
                password: SecretString::new("correct horse battery staple"),
                issuer: "SDK Auth Rewrap".to_owned(),
            })
            .await?;
        let code = test_totp(
            enrollment.base32_secret.expose_secret(),
            clock.now().timestamp(),
        )?;
        service
            .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
                realm_id,
                access_token: access(),
                enrollment_id: enrollment.id,
                code: SecretString::new(code),
                trust_current_device: false,
            })
            .await?;
        clock.advance(Duration::seconds(1))?;
    }
    let rotated = service_with_vault(
        store,
        clock,
        rotating_vault("new-v2", &[("old-v1", 0x11), ("new-v2", 0x22)])?,
    )?;
    assert_eq!(rotated.active_vault_key_id(), "new-v2");
    assert_eq!(rotated.rewrap_mfa_secrets(realm_id, 1).await?, 1);
    let error = rotated
        .rewrap_mfa_secrets(realm_id, 1)
        .await
        .err()
        .ok_or_else(AuthError::crypto_failure)?;
    assert_eq!(error.code(), ErrorCode::CryptoFailure);
    assert_eq!(
        error.message(),
        "3 second factors do not open with the configured keys; sealed under lost-v0"
    );
    Ok(())
}

#[tokio::test]
async fn memory_adapter_satisfies_mfa_management_contract() -> Result<(), AuthError> {
    exercise_mfa_management(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_adapter_satisfies_mfa_management_contract() -> Result<(), AuthError> {
    exercise_mfa_management(Arc::new(SqliteAuthStore::in_memory()?)).await
}

#[tokio::test]
async fn sqlite_state_survives_store_reopen() -> Result<(), AuthError> {
    let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
    let database = directory.path().join("auth.db");
    let realm_id = RealmId::new();

    SqliteMigrator::migrate(&database)?;
    let first = service(Arc::new(SqliteAuthStore::open(&database)?))?;
    let authentication = register_verify_login(&first, realm_id).await?;
    let user_id = authentication.user.id;
    let access_token = authentication
        .tokens
        .access_token
        .expose_secret()
        .to_owned();
    drop(authentication);
    drop(first);

    let reopened = service(Arc::new(SqliteAuthStore::open(&database)?))?;
    let validated = reopened
        .validate_access(realm_id, &SecretString::new(access_token))
        .await?;
    assert_eq!(validated.user.id, user_id);
    Ok(())
}

#[tokio::test]
async fn realms_are_strictly_isolated() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let owner_realm = RealmId::new();
    let other_realm = RealmId::new();
    let authentication = register_verify_login(&service, owner_realm).await?;
    let result = service
        .validate_access(
            other_realm,
            &SecretString::new(authentication.tokens.access_token.expose_secret()),
        )
        .await;
    assert_eq!(
        result.err().map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    Ok(())
}

#[tokio::test]
async fn password_reset_revokes_sessions_and_is_single_use() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let authentication = register_verify_login(&service, realm_id).await?;
    let old_access = authentication
        .tokens
        .access_token
        .expose_secret()
        .to_owned();
    let dispatch = service
        .request_password_reset(realm_id, "user@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let reset_token = dispatch.token.expose_secret().to_owned();
    service
        .reset_password(ResetPasswordRequest {
            realm_id,
            reset_token: SecretString::new(reset_token.clone()),
            new_password: SecretString::new("a different secure passphrase"),
            device: Default::default(),
        })
        .await?;
    let old_session = service
        .validate_access(realm_id, &SecretString::new(old_access))
        .await;
    assert_eq!(
        old_session.err().map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    let replay = service
        .reset_password(ResetPasswordRequest {
            realm_id,
            reset_token: SecretString::new(reset_token),
            new_password: SecretString::new("another different passphrase"),
            device: Default::default(),
        })
        .await;
    assert_eq!(
        replay.err().map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );
    let login = service
        .login(LoginRequest {
            realm_id,
            email: "user@example.com".to_owned(),
            password: SecretString::new("a different secure passphrase"),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?;
    let login = authenticated(login)?;
    assert_eq!(login.user.id, authentication.user.id);
    Ok(())
}

#[tokio::test]
async fn legacy_import_preserves_uuid_but_requires_verification_and_password_reset()
-> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let user_id = UserId::new();
    let request = || ImportLegacyUserRequest {
        realm_id,
        user_id,
        email: "legacy@example.com".to_owned(),
        created_at: Utc::now() - Duration::days(365),
    };
    let imported = service.import_legacy_user(request()).await?;
    let verification_token = match imported {
        LegacyUserImportOutcome::Imported(registration) => {
            assert_eq!(registration.user.id, user_id);
            assert!(!registration.user.email_verified);
            registration.verification.token.expose_secret().to_owned()
        }
        LegacyUserImportOutcome::AlreadyPresent(_) => {
            return Err(AuthError::storage_unavailable());
        }
    };
    assert!(matches!(
        service.import_legacy_user(request()).await?,
        LegacyUserImportOutcome::AlreadyPresent(user) if user.id == user_id
    ));

    let before_reset = service
        .login(LoginRequest {
            realm_id,
            email: "legacy@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await;
    assert_eq!(
        before_reset.err().map(|error| error.code()),
        Some(ErrorCode::InvalidCredentials)
    );

    service
        .verify_email(realm_id, &SecretString::new(verification_token))
        .await?;
    let reset = service
        .request_password_reset(realm_id, "legacy@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    service
        .reset_password(ResetPasswordRequest {
            realm_id,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    let authenticated = authenticated(
        service
            .login(LoginRequest {
                realm_id,
                email: "legacy@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?,
    )?;
    assert_eq!(authenticated.user.id, user_id);
    Ok(())
}

#[tokio::test]
async fn concurrent_refresh_allows_one_rotation_then_revokes_family() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let authentication = register_verify_login(&service, realm_id).await?;
    let refresh = authentication
        .tokens
        .refresh_token
        .expose_secret()
        .to_owned();
    let left_service = Arc::clone(&service);
    let right_service = Arc::clone(&service);
    let left_token = refresh.clone();
    let left = async move {
        left_service
            .refresh(RefreshRequest {
                realm_id,
                refresh_token: SecretString::new(left_token),
            })
            .await
    };
    let right = async move {
        right_service
            .refresh(RefreshRequest {
                realm_id,
                refresh_token: SecretString::new(refresh),
            })
            .await
    };
    let (left_result, right_result) = tokio::join!(left, right);
    let successes = usize::from(left_result.is_ok()) + usize::from(right_result.is_ok());
    let reuses = usize::from(
        left_result
            .as_ref()
            .err()
            .is_some_and(|error| error.code() == ErrorCode::TokenReused),
    ) + usize::from(
        right_result
            .as_ref()
            .err()
            .is_some_and(|error| error.code() == ErrorCode::TokenReused),
    );
    assert_eq!(successes, 1);
    assert_eq!(reuses, 1);
    Ok(())
}

#[tokio::test]
async fn duplicate_identity_and_event_secrets_are_handled_safely() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: "user@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    let duplicate = service
        .register(RegisterRequest {
            realm_id,
            email: "USER@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await;
    assert_eq!(
        duplicate.err().map(|error| error.code()),
        Some(ErrorCode::Conflict)
    );
    let events = service.pending_events(10).await?;
    assert_eq!(events.len(), 1);
    assert!(
        !events[0]
            .payload
            .contains(registration.verification.token.expose_secret())
    );
    assert!(service.acknowledge_event(events[0].id).await?);
    assert!(service.pending_events(10).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn login_rate_limit_blocks_repeated_unknown_credentials() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let mut last = None;
    for _ in 0..6 {
        last = Some(
            service
                .login(LoginRequest {
                    realm_id,
                    email: "unknown@example.com".to_owned(),
                    password: SecretString::new("an incorrect password"),
                    remember_me: false,
                    trusted_device_token: None,
                    device: DeviceContext {
                        name: None,
                        network_hash: Some("network:limited".to_owned()),
                        user_agent: None,
                    },
                    device_token: None,
                })
                .await,
        );
    }
    let code = last
        .and_then(Result::err)
        .map(|error| error.code())
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(code, ErrorCode::RateLimited);
    Ok(())
}

#[tokio::test]
async fn successful_logins_do_not_consume_the_network_failure_budget() -> Result<(), AuthError> {
    exercise_successful_logins_keep_network_budget(Arc::new(MemoryAuthStore::new())).await
}

#[tokio::test]
async fn sqlite_successful_logins_do_not_consume_the_network_failure_budget()
-> Result<(), AuthError> {
    exercise_successful_logins_keep_network_budget(Arc::new(SqliteAuthStore::in_memory()?)).await
}

async fn exercise_successful_logins_keep_network_budget(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let service = service(store)?;
    let realm_id = RealmId::new();
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: "repeat@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    for _ in 0..6 {
        let outcome = service
            .login(LoginRequest {
                realm_id,
                email: "repeat@example.com".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext {
                    name: Some("repeat device".to_owned()),
                    network_hash: Some("network:success".to_owned()),
                    user_agent: None,
                },
                device_token: None,
            })
            .await?;
        assert!(matches!(outcome, LoginOutcome::Authenticated(_)));
    }
    Ok(())
}

#[tokio::test]
async fn email_verification_lifecycle_is_single_use_and_non_enumerating() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: "verify@example.com".to_owned(),
            password: SecretString::new("a sufficiently long passphrase"),
            device: Default::default(),
        })
        .await?;
    let unverified_login = service
        .login(LoginRequest {
            realm_id,
            email: "verify@example.com".to_owned(),
            password: SecretString::new("a sufficiently long passphrase"),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await;
    assert_eq!(
        unverified_login.err().map(|error| error.code()),
        Some(ErrorCode::AccountUnverified)
    );
    assert!(
        service
            .request_email_verification(realm_id, "missing@example.com".to_owned())
            .await?
            .is_none()
    );
    let replacement = service
        .request_email_verification(realm_id, "verify@example.com".to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(replacement.recipient_email, "verify@example.com");
    let initial = service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await;
    assert_eq!(
        initial.err().map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    let replacement_text = replacement.token.expose_secret().to_owned();
    service
        .verify_email(realm_id, &SecretString::new(replacement_text.clone()))
        .await?;
    let replay = service
        .verify_email(realm_id, &SecretString::new(replacement_text))
        .await;
    assert_eq!(
        replay.err().map(|error| error.code()),
        Some(ErrorCode::TokenReused)
    );
    assert!(
        service
            .request_email_verification(realm_id, "verify@example.com".to_owned())
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn session_management_revokes_only_owned_sessions() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let first = register_verify_login(&service, realm_id).await?;
    let second = service
        .login(LoginRequest {
            realm_id,
            email: "user@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            remember_me: true,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?;
    let second = authenticated(second)?;
    let first_access = SecretString::new(first.tokens.access_token.expose_secret());
    assert!(
        !service
            .revoke_session(realm_id, &first_access, sdk_auth_types::SessionId::new())
            .await?
    );
    assert!(
        service
            .revoke_session(realm_id, &first_access, second.session.id)
            .await?
    );
    assert_eq!(
        service.revoke_all_sessions(realm_id, &first_access).await?,
        1
    );
    assert!(
        service
            .validate_access(realm_id, &first_access)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn logout_revokes_current_session() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let authentication = register_verify_login(&service, realm_id).await?;
    let token = SecretString::new(authentication.tokens.access_token.expose_secret());
    service.logout(realm_id, &token).await?;
    assert_eq!(
        service
            .validate_access(realm_id, &token)
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    Ok(())
}

#[tokio::test]
async fn expiration_paths_reject_old_access_and_challenges() -> Result<(), AuthError> {
    let instant = Utc
        .with_ymd_and_hms(2026, 7, 28, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let service = service_with_clock(Arc::new(MemoryAuthStore::new()), Arc::clone(&clock))?;
    let realm_id = RealmId::new();
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: "expired@example.com".to_owned(),
            password: SecretString::new("a sufficiently long passphrase"),
            device: Default::default(),
        })
        .await?;
    clock.advance(Duration::hours(25))?;
    let expired = service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await;
    assert_eq!(
        expired.err().map(|error| error.code()),
        Some(ErrorCode::TokenExpired)
    );
    Ok(())
}

#[tokio::test]
async fn access_expiry_still_allows_active_refresh() -> Result<(), AuthError> {
    let instant = Utc
        .with_ymd_and_hms(2026, 7, 28, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)?;
    let clock = Arc::new(ManualClock::new(instant));
    let service = service_with_clock(Arc::new(MemoryAuthStore::new()), Arc::clone(&clock))?;
    let realm_id = RealmId::new();
    let authentication = register_verify_login(&service, realm_id).await?;
    let access = SecretString::new(authentication.tokens.access_token.expose_secret());
    let refresh = authentication
        .tokens
        .refresh_token
        .expose_secret()
        .to_owned();
    clock.advance(Duration::minutes(11))?;
    assert!(service.validate_access(realm_id, &access).await.is_err());
    assert!(
        service
            .refresh(RefreshRequest {
                realm_id,
                refresh_token: SecretString::new(refresh),
            })
            .await
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
async fn invalid_input_and_builder_guards_are_enforced() -> Result<(), AuthError> {
    assert_eq!(
        AuthService::builder()
            .build()
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::Misconfigured)
    );
    let invalid_config = AuthConfig {
        access_token_ttl: Duration::days(8),
        ..AuthConfig::default()
    };
    assert!(invalid_config.validate().is_err());

    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let weak = service
        .register(RegisterRequest {
            realm_id,
            email: "weak@example.com".to_owned(),
            password: SecretString::new("short"),
            device: Default::default(),
        })
        .await;
    assert_eq!(
        weak.err().map(|error| error.code()),
        Some(ErrorCode::InvalidInput)
    );
    assert_eq!(
        service
            .validate_access(realm_id, &SecretString::new(""))
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    assert!(service.pending_events(0).await.is_err());
    assert!(service.pending_events(1_001).await.is_err());
    assert!(
        service
            .request_password_reset(realm_id, "missing@example.com".to_owned())
            .await?
            .is_none()
    );
    assert_eq!(
        service
            .refresh(RefreshRequest {
                realm_id,
                refresh_token: SecretString::new(""),
            })
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        service
            .refresh(RefreshRequest {
                realm_id,
                refresh_token: SecretString::new("unknown-token"),
            })
            .await
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::TokenInvalid)
    );
    Ok(())
}

#[tokio::test]
async fn wrong_and_unknown_accounts_share_public_error() -> Result<(), AuthError> {
    let service = service(Arc::new(MemoryAuthStore::new()))?;
    let realm_id = RealmId::new();
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: "known@example.com".to_owned(),
            password: SecretString::new("a sufficiently long passphrase"),
            device: Default::default(),
        })
        .await?;
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let wrong = service
        .login(LoginRequest {
            realm_id,
            email: "known@example.com".to_owned(),
            password: SecretString::new("an incorrect password"),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await;
    let unknown = service
        .login(LoginRequest {
            realm_id,
            email: "unknown@example.com".to_owned(),
            password: SecretString::new("an incorrect password"),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await;
    assert_eq!(
        wrong.err().map(|error| error.code()),
        unknown.err().map(|error| error.code())
    );
    Ok(())
}
