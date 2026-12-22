//! Edge cases of the authentication service that must fail closed: empty or
//! stale bearer tokens, conflicting legacy imports, TOTP enrollment abuse and
//! unbounded maintenance batches.

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AuthConfig, AuthService, Authentication, BeginTotpEnrollmentRequest,
    BeginTotpReplacementRequest, ChangePasswordRequest, Clock as _, CompleteEmailOtpRequest,
    CompleteLoginRequest, ConfirmTotpEnrollmentRequest, EmailOtpMode, ImportLegacyUserRequest,
    LegacyUserImportOutcome, LoginOutcome, LoginRequest, MfaManagementProof, RefreshRequest,
    RegisterRequest, RequestEmailOtpRequest, SecondFactorProof, TotpEnrollment,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{
    AuthFlowId, DeviceContext, MfaEnrollmentId, RealmId, SecretBytes, SecretString, UserId,
};

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const PASSWORD: &str = "correct horse battery staple";

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn service(clock: Arc<ManualClock>) -> Result<AuthService, AuthError> {
    service_with(clock, AuthConfig::default())
}

fn service_with(clock: Arc<ManualClock>, config: AuthConfig) -> Result<AuthService, AuthError> {
    AuthService::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "edges-v1",
            vec![VaultKey::new("edges-v1", SecretBytes::new(vec![0x4E; 32]))?],
        )?))
        .clock(clock)
        .config(config)
        .build()
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

fn login_request(realm_id: RealmId, email: &str) -> LoginRequest {
    LoginRequest {
        realm_id,
        email: email.to_owned(),
        password: SecretString::new(PASSWORD),
        remember_me: false,
        device: DeviceContext::default(),
        trusted_device_token: None,
        device_token: None,
    }
}

async fn signed_in(
    service: &AuthService,
    realm_id: RealmId,
    email: &str,
) -> Result<Authentication, AuthError> {
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    match service.login(login_request(realm_id, email)).await? {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn access(authentication: &Authentication) -> SecretString {
    SecretString::new(authentication.tokens.access_token.expose_secret())
}

fn refresh_request(realm_id: RealmId, authentication: &Authentication) -> RefreshRequest {
    RefreshRequest {
        realm_id,
        refresh_token: SecretString::new(authentication.tokens.refresh_token.expose_secret()),
    }
}

async fn begin_enrollment(
    service: &AuthService,
    realm_id: RealmId,
    authentication: &Authentication,
) -> Result<TotpEnrollment, AuthError> {
    service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: access(authentication),
            password: SecretString::new(PASSWORD),
            issuer: "SDK Auth Edges".to_owned(),
        })
        .await
}

fn confirm(
    realm_id: RealmId,
    authentication: &Authentication,
    enrollment_id: MfaEnrollmentId,
    totp: String,
) -> ConfirmTotpEnrollmentRequest {
    ConfirmTotpEnrollmentRequest {
        realm_id,
        access_token: access(authentication),
        enrollment_id,
        code: SecretString::new(totp),
        trust_current_device: false,
    }
}

/// A six-digit code guaranteed to differ from `valid` in every digit.
fn wrong_code(valid: &str) -> String {
    valid
        .chars()
        .filter_map(|digit| digit.to_digit(10))
        .map(|digit| char::from_digit((digit + 5) % 10, 10).unwrap_or('0'))
        .collect()
}

#[tokio::test]
async fn empty_bearer_tokens_are_refused_before_any_lookup() -> Result<(), AuthError> {
    let service = service(Arc::new(ManualClock::new(start()?)))?;
    let realm_id = RealmId::new();
    assert_eq!(
        code(
            service
                .validate_access(realm_id, &SecretString::new(""))
                .await
        ),
        Some(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        code(
            service
                .refresh(RefreshRequest {
                    realm_id,
                    refresh_token: SecretString::new(""),
                })
                .await
        ),
        Some(ErrorCode::TokenInvalid)
    );
    Ok(())
}

#[tokio::test]
async fn a_refresh_token_dies_with_its_session() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(Arc::clone(&clock))?;
    let realm_id = RealmId::new();

    let logged_out = signed_in(&service, realm_id, "revoked@example.com").await?;
    service.logout(realm_id, &access(&logged_out)).await?;
    assert_eq!(
        code(
            service
                .refresh(refresh_request(realm_id, &logged_out))
                .await
        ),
        Some(ErrorCode::SessionRevoked)
    );

    let expiring = signed_in(&service, realm_id, "expired@example.com").await?;
    clock.advance(AuthConfig::default().session_ttl + Duration::seconds(1))?;
    assert_eq!(
        code(service.refresh(refresh_request(realm_id, &expiring)).await),
        Some(ErrorCode::TokenExpired)
    );
    Ok(())
}

#[tokio::test]
async fn legacy_imports_never_overwrite_or_backdate_into_the_future() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(Arc::clone(&clock))?;
    let realm_id = RealmId::new();
    let user_id = UserId::new();
    let request =
        |user_id: UserId, email: &str, created_at: DateTime<Utc>| ImportLegacyUserRequest {
            realm_id,
            user_id,
            email: email.to_owned(),
            created_at,
        };

    let future = service
        .import_legacy_user(request(
            user_id,
            "legacy@example.com",
            clock.now() + Duration::days(1),
        ))
        .await;
    assert_eq!(code(future), Some(ErrorCode::InvalidInput));

    let imported = service
        .import_legacy_user(request(
            user_id,
            "legacy@example.com",
            clock.now() - Duration::days(30),
        ))
        .await?;
    assert!(matches!(imported, LegacyUserImportOutcome::Imported(_)));

    let same_id_other_email = service
        .import_legacy_user(request(user_id, "renamed@example.com", clock.now()))
        .await;
    assert_eq!(code(same_id_other_email), Some(ErrorCode::Conflict));

    let other_id_same_email = service
        .import_legacy_user(request(UserId::new(), "LEGACY@example.com", clock.now()))
        .await;
    assert_eq!(code(other_id_same_email), Some(ErrorCode::Conflict));

    let registered = signed_in(&service, realm_id, "native@example.com").await?;
    let collides_with_native = service
        .import_legacy_user(request(
            registered.user.id,
            "native@example.com",
            clock.now(),
        ))
        .await?;
    assert!(
        matches!(collides_with_native, LegacyUserImportOutcome::AlreadyPresent(user) if user.id == registered.user.id),
        "a matching UUID and address is an idempotent no-op"
    );
    Ok(())
}

#[tokio::test]
async fn totp_enrollment_refuses_wrong_unknown_and_expired_codes() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    // The session must outlive the enrollment, so only the enrollment expires.
    let service = service_with(
        Arc::clone(&clock),
        AuthConfig {
            access_token_ttl: Duration::hours(1),
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();
    let session = signed_in(&service, realm_id, "enroll@example.com").await?;
    let enrollment = begin_enrollment(&service, realm_id, &session).await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    let valid = test_totp(&seed, clock.now().timestamp())?;

    let unknown = service
        .confirm_totp_enrollment(confirm(
            realm_id,
            &session,
            MfaEnrollmentId::new(),
            valid.clone(),
        ))
        .await;
    assert_eq!(code(unknown), Some(ErrorCode::SecondFactorInvalid));

    let wrong = service
        .confirm_totp_enrollment(confirm(
            realm_id,
            &session,
            enrollment.id,
            wrong_code(&valid),
        ))
        .await;
    assert_eq!(code(wrong), Some(ErrorCode::SecondFactorInvalid));

    clock.advance(AuthConfig::default().mfa_enrollment_ttl + Duration::seconds(1))?;
    let late = test_totp(&seed, clock.now().timestamp())?;
    let expired = service
        .confirm_totp_enrollment(confirm(realm_id, &session, enrollment.id, late))
        .await;
    assert_eq!(code(expired), Some(ErrorCode::TokenExpired));
    Ok(())
}

#[tokio::test]
async fn totp_enrollment_locks_after_repeated_wrong_codes() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(Arc::clone(&clock))?;
    let realm_id = RealmId::new();
    let session = signed_in(&service, realm_id, "guess@example.com").await?;
    let enrollment = begin_enrollment(&service, realm_id, &session).await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();

    for _ in 0..AuthConfig::default().max_mfa_attempts {
        let valid = test_totp(&seed, clock.now().timestamp())?;
        let outcome = code(
            service
                .confirm_totp_enrollment(confirm(
                    realm_id,
                    &session,
                    enrollment.id,
                    wrong_code(&valid),
                ))
                .await,
        );
        assert!(
            matches!(
                outcome,
                Some(ErrorCode::SecondFactorInvalid | ErrorCode::RateLimited)
            ),
            "a wrong code never activates the factor: {outcome:?}"
        );
    }

    // Even the right code is refused once the enrollment is locked.
    let valid = test_totp(&seed, clock.now().timestamp())?;
    let locked = service
        .confirm_totp_enrollment(confirm(realm_id, &session, enrollment.id, valid))
        .await;
    assert_eq!(code(locked), Some(ErrorCode::RateLimited));
    Ok(())
}

#[tokio::test]
async fn a_second_enrollment_is_refused_while_one_is_active() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(Arc::clone(&clock))?;
    let realm_id = RealmId::new();
    let session = signed_in(&service, realm_id, "enrolled@example.com").await?;
    let enrollment = begin_enrollment(&service, realm_id, &session).await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    service
        .confirm_totp_enrollment(confirm(
            realm_id,
            &session,
            enrollment.id,
            test_totp(&seed, clock.now().timestamp())?,
        ))
        .await?;

    assert_eq!(
        code(begin_enrollment(&service, realm_id, &session).await),
        Some(ErrorCode::Conflict)
    );
    let wrong_password = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: access(&session),
            password: SecretString::new("not the account password"),
            issuer: "SDK Auth Edges".to_owned(),
        })
        .await;
    assert_eq!(code(wrong_password), Some(ErrorCode::InvalidCredentials));
    Ok(())
}

#[tokio::test]
async fn maintenance_batches_must_be_bounded() -> Result<(), AuthError> {
    let service = service(Arc::new(ManualClock::new(start()?)))?;
    let realm_id = RealmId::new();
    for limit in [0, 1_001] {
        assert_eq!(
            code(service.pending_events(limit).await),
            Some(ErrorCode::InvalidInput)
        );
        assert_eq!(
            code(service.purge_deleted_accounts(limit).await),
            Some(ErrorCode::InvalidInput)
        );
        assert_eq!(
            code(service.rewrap_mfa_secrets(realm_id, limit).await),
            Some(ErrorCode::InvalidInput)
        );
    }
    let retention = service.minimum_purge_retention();
    assert_eq!(
        code(service.purge_expired(retention, 0).await),
        Some(ErrorCode::InvalidInput)
    );
    assert_eq!(
        code(service.purge_expired(retention, 10_001).await),
        Some(ErrorCode::InvalidInput)
    );
    assert_eq!(
        code(
            service
                .purge_expired(retention - Duration::seconds(1), 10)
                .await
        ),
        Some(ErrorCode::InvalidInput),
        "a retention shorter than the attempt windows would forget live lockouts"
    );
    assert_eq!(service.purge_deleted_accounts(1_000).await?, 0);
    assert_eq!(service.rewrap_mfa_secrets(realm_id, 1_000).await?, 0);
    Ok(())
}

#[tokio::test]
async fn an_idempotent_flow_login_needs_a_strong_retry_key() -> Result<(), AuthError> {
    let service = service(Arc::new(ManualClock::new(start()?)))?;
    let realm_id = RealmId::new();
    for key in ["r".repeat(31), "r".repeat(257)] {
        let refused = service
            .login_in_flow_idempotent(
                login_request(realm_id, "flow@example.com"),
                AuthFlowId::new(),
                0,
                &SecretString::new(key),
            )
            .await;
        assert_eq!(code(refused), Some(ErrorCode::InvalidInput));
    }
    Ok(())
}

#[tokio::test]
async fn oversized_device_metadata_is_refused_at_login() -> Result<(), AuthError> {
    let service = service(Arc::new(ManualClock::new(start()?)))?;
    let realm_id = RealmId::new();
    signed_in(&service, realm_id, "device@example.com").await?;
    let defaults = AuthConfig::default();
    let devices = [
        DeviceContext {
            name: Some("n".repeat(defaults.max_device_name_chars + 1)),
            ..DeviceContext::default()
        },
        DeviceContext {
            user_agent: Some("u".repeat(defaults.max_device_metadata_bytes + 1)),
            ..DeviceContext::default()
        },
        DeviceContext {
            network_hash: Some("h".repeat(defaults.max_device_metadata_bytes + 1)),
            ..DeviceContext::default()
        },
    ];
    for device in devices {
        let mut request = login_request(realm_id, "device@example.com");
        request.device = device;
        assert_eq!(
            code(service.login(request).await),
            Some(ErrorCode::InvalidInput)
        );
    }
    Ok(())
}

#[tokio::test]
async fn email_codes_fail_closed_while_the_feature_is_disabled() -> Result<(), AuthError> {
    let service = service(Arc::new(ManualClock::new(start()?)))?;
    let realm_id = RealmId::new();
    signed_in(&service, realm_id, "otp-off@example.com").await?;

    let requested = service
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: "otp-off@example.com".to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await;
    assert_eq!(code(requested), Some(ErrorCode::Misconfigured));
    let completed = service
        .complete_email_otp(CompleteEmailOtpRequest {
            realm_id,
            email: "otp-off@example.com".to_owned(),
            code: SecretString::new("12345678"),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await;
    assert_eq!(code(completed), Some(ErrorCode::Misconfigured));
    Ok(())
}

#[tokio::test]
async fn mfa_login_challenges_must_be_present_known_and_current() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(Arc::clone(&clock))?;
    let realm_id = RealmId::new();
    let session = signed_in(&service, realm_id, "mfa-login@example.com").await?;
    let enrollment = begin_enrollment(&service, realm_id, &session).await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    service
        .confirm_totp_enrollment(confirm(
            realm_id,
            &session,
            enrollment.id,
            test_totp(&seed, clock.now().timestamp())?,
        ))
        .await?;

    let LoginOutcome::SecondFactorRequired(challenge) = service
        .login(login_request(realm_id, "mfa-login@example.com"))
        .await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    let complete = |token: &str, totp: String| CompleteLoginRequest {
        realm_id,
        challenge_token: SecretString::new(token),
        proof: SecondFactorProof::Totp(SecretString::new(totp)),
        trust_device: false,
    };

    clock.advance(Duration::seconds(30))?;
    let totp = test_totp(&seed, clock.now().timestamp())?;
    assert_eq!(
        code(service.complete_login(complete("", totp.clone())).await),
        Some(ErrorCode::SecondFactorInvalid)
    );
    assert_eq!(
        code(
            service
                .complete_login(complete("not-an-mfa-challenge", totp))
                .await
        ),
        Some(ErrorCode::SecondFactorInvalid)
    );

    clock.advance(AuthConfig::default().mfa_login_ttl + Duration::seconds(1))?;
    let late = test_totp(&seed, clock.now().timestamp())?;
    assert_eq!(
        code(
            service
                .complete_login(complete(challenge.token.expose_secret(), late))
                .await
        ),
        Some(ErrorCode::TokenExpired),
        "a challenge outlives neither its lifetime nor a valid code"
    );
    Ok(())
}

#[test]
fn enabling_email_codes_without_their_engine_and_store_is_refused() -> Result<(), AuthError> {
    for mode in [
        EmailOtpMode::ExistingUsersOnly,
        EmailOtpMode::SignInOrSignUp,
    ] {
        let built = AuthService::builder()
            .store(Arc::new(MemoryAuthStore::new()))
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(Arc::new(XChaCha20Vault::new(
                "edges-v1",
                vec![VaultKey::new("edges-v1", SecretBytes::new(vec![0x4E; 32]))?],
            )?))
            .config(AuthConfig {
                email_otp_mode: mode,
                ..AuthConfig::default()
            })
            .build();
        assert_eq!(code(built), Some(ErrorCode::Misconfigured), "{mode:?}");
    }
    Ok(())
}

#[tokio::test]
async fn password_changes_check_the_policy_and_the_enrolled_second_factor() -> Result<(), AuthError>
{
    const NEW_PASSWORD: &str = "a different and longer passphrase";
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service_with(
        Arc::clone(&clock),
        AuthConfig {
            access_token_ttl: Duration::hours(1),
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();
    let session = signed_in(&service, realm_id, "change@example.com").await?;
    let change =
        |second_factor: Option<SecondFactorProof>, new_password: &str| ChangePasswordRequest {
            realm_id,
            access_token: access(&session),
            current_password: SecretString::new(PASSWORD),
            second_factor,
            new_password: SecretString::new(new_password),
        };
    let totp = |value: String| Some(SecondFactorProof::Totp(SecretString::new(value)));

    let weak = service.change_password(change(None, "short")).await;
    assert_eq!(code(weak), Some(ErrorCode::InvalidInput));
    let phantom = service
        .change_password(change(totp("123456".to_owned()), NEW_PASSWORD))
        .await;
    assert_eq!(
        code(phantom),
        Some(ErrorCode::InvalidInput),
        "a second factor the account does not have is malformed input"
    );
    let replacement = service
        .begin_totp_replacement(BeginTotpReplacementRequest {
            realm_id,
            access_token: access(&session),
            proof: MfaManagementProof {
                password: SecretString::new(PASSWORD),
                second_factor: SecondFactorProof::Totp(SecretString::new("123456")),
            },
            issuer: "SDK Auth Edges".to_owned(),
        })
        .await;
    assert_eq!(code(replacement), Some(ErrorCode::MfaNotEnrolled));

    let enrollment = begin_enrollment(&service, realm_id, &session).await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    service
        .confirm_totp_enrollment(confirm(
            realm_id,
            &session,
            enrollment.id,
            test_totp(&seed, clock.now().timestamp())?,
        ))
        .await?;

    let password_only = service.change_password(change(None, NEW_PASSWORD)).await;
    assert_eq!(code(password_only), Some(ErrorCode::SecondFactorInvalid));
    let unknown_recovery = service
        .change_password(change(
            Some(SecondFactorProof::RecoveryCode(SecretString::new(
                "ABCD-EFGH-JKMN-PQRS",
            ))),
            NEW_PASSWORD,
        ))
        .await;
    assert_eq!(code(unknown_recovery), Some(ErrorCode::SecondFactorInvalid));
    assert!(
        service
            .login(login_request(realm_id, "change@example.com"))
            .await
            .is_ok(),
        "refused changes keep the old password"
    );

    // A fresh time step, so the code is not a replay of the enrollment code.
    clock.advance(Duration::seconds(30))?;
    let fresh = test_totp(&seed, clock.now().timestamp())?;
    service
        .change_password(change(totp(fresh), NEW_PASSWORD))
        .await?;
    let old = service
        .login(login_request(realm_id, "change@example.com"))
        .await;
    assert_eq!(code(old), Some(ErrorCode::InvalidCredentials));
    let mut renewed = login_request(realm_id, "change@example.com");
    renewed.password = SecretString::new(NEW_PASSWORD);
    assert!(service.login(renewed).await.is_ok());
    Ok(())
}
