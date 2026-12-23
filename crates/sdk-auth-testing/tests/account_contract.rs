//! Cross-adapter account lifecycle contract: sign out elsewhere, block,
//! scheduled deletion, email change and a first password.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AccountDeletionRequest, AccountStatus, AuthConfig, AuthService, AuthStore, Authentication,
    AuthenticatorManagementProof, BeginTotpEnrollmentRequest, ChangePasswordRequest, Clock as _,
    CompleteEmailOtpRequest, CompleteLoginRequest, ConfirmTotpEnrollmentRequest,
    EmailChangeChallenge, EmailChangeKind, EmailOtpMode, EmailOtpStore, LoginOutcome, LoginRequest,
    RegisterRequest, RequestEmailChangeRequest, RequestEmailOtpRequest, ResetPasswordRequest,
    RevokeCompromisedPasswordAccess, SecondFactorProof, SetPasswordRequest,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, Blake3EmailOtpEngine, OsTokenGenerator, TokenDigest, VaultKey,
    XChaCha20Vault,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{
    AuditRecord, AuthEvent, AuthEventKind, DeviceContext, EmailAddress, EventId, OpaqueToken,
    RealmId, SecretBytes, SecretString, UserId,
};
#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const PASSWORD: &str = "correct horse battery staple";

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn service(
    store: Arc<dyn AuthStore>,
    otp: Option<Arc<dyn EmailOtpStore>>,
    clock: Arc<ManualClock>,
) -> Result<Arc<AuthService>, AuthError> {
    let vault = XChaCha20Vault::new(
        "account-v1",
        vec![VaultKey::new(
            "account-v1",
            SecretBytes::new(vec![7_u8; 32]),
        )?],
    )?;
    let mut builder = AuthService::builder()
        .store(store)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(vault))
        .clock(clock);
    let mut config = AuthConfig::default();
    if let Some(otp) = otp {
        config.email_otp_mode = EmailOtpMode::SignInOrSignUp;
        builder =
            builder
                .email_otp_store(otp)
                .email_otp_engine(Arc::new(Blake3EmailOtpEngine::new(SecretBytes::new(
                    vec![0x44; 32],
                ))?));
    }
    Ok(Arc::new(builder.config(config).build()?))
}

async fn sign_in(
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
        .verify_email(realm_id, &secret(&registration.verification.token))
        .await?;
    login(service, realm_id, email)
        .await
        .map_err(|code| AuthError::new(code, "login failed", false))
}

async fn login(
    service: &AuthService,
    realm_id: RealmId,
    email: &str,
) -> Result<Authentication, ErrorCode> {
    match service
        .login(LoginRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await
        .map_err(|error| error.code())?
    {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(ErrorCode::InvalidCredentials),
    }
}

fn secret(token: &OpaqueToken) -> SecretString {
    SecretString::new(token.expose_secret())
}

fn access(authentication: &Authentication) -> SecretString {
    SecretString::new(authentication.tokens.access_token.expose_secret())
}

fn password_proof() -> AuthenticatorManagementProof {
    AuthenticatorManagementProof::Password {
        password: SecretString::new(PASSWORD),
        second_factor: None,
    }
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

/// "Sign out of other devices" keeps exactly the caller's session.
pub async fn exercise_revoke_other_sessions(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(store, None, clock)?;
    let realm_id = RealmId::new();
    let first = sign_in(&service, realm_id, "devices@example.com").await?;
    let kept = login(&service, realm_id, "devices@example.com")
        .await
        .map_err(|code| AuthError::new(code, "login failed", false))?;
    let third = login(&service, realm_id, "devices@example.com")
        .await
        .map_err(|code| AuthError::new(code, "login failed", false))?;

    assert_eq!(
        service
            .revoke_other_sessions(realm_id, &access(&kept))
            .await?,
        2
    );
    service.validate_access(realm_id, &access(&kept)).await?;
    assert!(
        service
            .validate_access(realm_id, &access(&first))
            .await
            .is_err()
    );
    assert!(
        service
            .validate_access(realm_id, &access(&third))
            .await
            .is_err()
    );
    assert_eq!(
        service
            .revoke_other_sessions(realm_id, &access(&kept))
            .await?,
        0
    );
    Ok(())
}

/// An administrator's block ends every session and refuses every sign-in
/// until it is lifted; credentials survive it.
pub async fn exercise_account_block(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let t0 = start()?;
    let clock = Arc::new(ManualClock::new(t0));
    let service = service(store, None, clock.clone())?;
    let realm_id = RealmId::new();
    let email = "blocked@example.com";
    let first = sign_in(&service, realm_id, email).await?;
    let user_id = first.user.id;
    assert_eq!(
        service.account_status(realm_id, user_id).await?,
        Some(AccountStatus::default())
    );

    assert!(service.disable_account(realm_id, user_id).await?);
    let status = service
        .account_status(realm_id, user_id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(status.disabled_at, Some(t0));
    assert_eq!(status.deletion_scheduled_at, None);
    assert!(
        service
            .validate_access(realm_id, &access(&first))
            .await
            .is_err()
    );
    assert!(
        service
            .refresh(sdk_auth_core::RefreshRequest {
                realm_id,
                refresh_token: SecretString::new(first.tokens.refresh_token.expose_secret()),
            })
            .await
            .is_err()
    );
    assert_eq!(
        login(&service, realm_id, email).await.err(),
        Some(ErrorCode::AccountDisabled)
    );

    // Blocking again keeps the first time.
    clock.advance(Duration::minutes(1))?;
    assert!(service.disable_account(realm_id, user_id).await?);
    assert_eq!(
        service
            .account_status(realm_id, user_id)
            .await?
            .and_then(|status| status.disabled_at),
        Some(t0)
    );

    assert!(service.enable_account(realm_id, user_id).await?);
    assert!(!service.enable_account(realm_id, user_id).await?);
    assert!(login(&service, realm_id, email).await.is_ok());
    assert!(!service.disable_account(realm_id, UserId::new()).await?);
    assert_eq!(service.account_status(realm_id, UserId::new()).await?, None);

    // A second-factor sign-in pending when the account is blocked ends with
    // it: the store consumes the challenge, so its code opens nothing, and
    // lifting the block does not bring it back. The core reads no account
    // status, and no breach mark, for a challenge it cannot find.
    let mfa_email = "blocked.mfa@example.com";
    let enrolled = sign_in(&service, realm_id, mfa_email).await?;
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: access(&enrolled),
            password: SecretString::new(PASSWORD),
            issuer: "SDK Auth".to_owned(),
        })
        .await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    let next_code = || -> Result<SecretString, AuthError> {
        clock.advance(Duration::seconds(30))?;
        Ok(SecretString::new(test_totp(
            &seed,
            clock.now().timestamp(),
        )?))
    };
    service
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: access(&enrolled),
            enrollment_id: enrollment.id,
            code: next_code()?,
            trust_current_device: false,
        })
        .await?;
    let LoginOutcome::SecondFactorRequired(challenge) = service
        .login(LoginRequest {
            realm_id,
            email: mfa_email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    let complete = |code: SecretString| CompleteLoginRequest {
        realm_id,
        challenge_token: SecretString::new(challenge.token.expose_secret()),
        proof: SecondFactorProof::Totp(code),
        trust_device: false,
    };
    assert!(service.disable_account(realm_id, enrolled.user.id).await?);
    assert_eq!(
        code(service.complete_login(complete(next_code()?)).await),
        Some(ErrorCode::SecondFactorInvalid)
    );
    assert!(service.enable_account(realm_id, enrolled.user.id).await?);
    assert_eq!(
        code(service.complete_login(complete(next_code()?)).await),
        Some(ErrorCode::SecondFactorInvalid)
    );
    Ok(())
}

/// Self-service deletion: disabled at once, restorable during the grace
/// period, never restorable past an administrator's block, then deleted.
pub async fn exercise_account_deletion(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let t0 = start()?;
    let clock = Arc::new(ManualClock::new(t0));
    let service = service(Arc::clone(&store), None, clock.clone())?;
    let realm_id = RealmId::new();
    let email = "leaving@example.com";
    let first = sign_in(&service, realm_id, email).await?;
    let user_id = first.user.id;

    let wrong = service
        .request_account_deletion(AccountDeletionRequest {
            realm_id,
            access_token: access(&first),
            proof: AuthenticatorManagementProof::Password {
                password: SecretString::new("not the right password"),
                second_factor: None,
            },
        })
        .await;
    assert_eq!(code(wrong), Some(ErrorCode::InvalidCredentials));

    let scheduled = service
        .request_account_deletion(AccountDeletionRequest {
            realm_id,
            access_token: access(&first),
            proof: password_proof(),
        })
        .await?;
    assert_eq!(scheduled.delete_at, t0 + Duration::days(14));
    assert_eq!(scheduled.restore.recipient_email, email);
    assert!(
        service
            .validate_access(realm_id, &access(&first))
            .await
            .is_err()
    );
    assert_eq!(
        login(&service, realm_id, email).await.err(),
        Some(ErrorCode::AccountDisabled)
    );
    // The address stays taken during the grace period.
    let _ = service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await;
    assert_eq!(
        login(&service, realm_id, email).await.err(),
        Some(ErrorCode::AccountDisabled)
    );

    service
        .restore_account(realm_id, &secret(&scheduled.restore.token))
        .await?;
    assert_eq!(
        code(
            service
                .restore_account(realm_id, &secret(&scheduled.restore.token))
                .await
        ),
        Some(ErrorCode::TokenReused)
    );
    let back = login(&service, realm_id, email)
        .await
        .map_err(|code| AuthError::new(code, "login failed", false))?;
    assert_eq!(back.user.id, user_id);

    // An administrator's block consumes the restore link and the schedule.
    let again = service
        .request_account_deletion(AccountDeletionRequest {
            realm_id,
            access_token: access(&back),
            proof: password_proof(),
        })
        .await?;
    assert!(service.disable_account(realm_id, user_id).await?);
    assert!(
        service
            .restore_account(realm_id, &secret(&again.restore.token))
            .await
            .is_err()
    );
    assert_eq!(
        service
            .account_status(realm_id, user_id)
            .await?
            .and_then(|status| status.deletion_scheduled_at),
        None
    );
    assert!(service.enable_account(realm_id, user_id).await?);

    let last = login(&service, realm_id, email)
        .await
        .map_err(|code| AuthError::new(code, "login failed", false))?;
    let final_request = service
        .request_account_deletion(AccountDeletionRequest {
            realm_id,
            access_token: access(&last),
            proof: password_proof(),
        })
        .await?;
    assert_eq!(service.purge_deleted_accounts(10).await?, 0);
    clock.advance(Duration::days(14) + Duration::seconds(1))?;
    assert_eq!(service.purge_deleted_accounts(10).await?, 1);
    assert_eq!(service.purge_deleted_accounts(10).await?, 0);
    assert_eq!(service.account_status(realm_id, user_id).await?, None);
    assert!(
        service
            .restore_account(realm_id, &secret(&final_request.restore.token))
            .await
            .is_err()
    );
    assert_eq!(
        login(&service, realm_id, email).await.err(),
        Some(ErrorCode::InvalidCredentials)
    );
    // Events of the deleted account keep their kind, not their data.
    let events = store.pending_events(1_000).await?;
    assert!(
        events
            .iter()
            .filter(|event| event.user_id == user_id && event.kind != AuthEventKind::AccountDeleted)
            .all(|event| event.payload == "{}")
    );

    // The address is free again, for a different account.
    let reborn = sign_in(&service, realm_id, email).await?;
    assert_ne!(reborn.user.id, user_id);
    Ok(())
}

/// Moving to a new address needs fresh proof and the new mailbox, revokes
/// every session, and the old mailbox can undo it.
pub async fn exercise_email_change(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(store, None, clock.clone())?;
    let realm_id = RealmId::new();
    let owner = sign_in(&service, realm_id, "owner@example.com").await?;
    let request = |token: SecretString, new_email: &str, proof| RequestEmailChangeRequest {
        realm_id,
        access_token: token,
        new_email: new_email.to_owned(),
        proof,
    };

    assert_eq!(
        code(
            service
                .request_email_change(request(
                    access(&owner),
                    "owner@example.com",
                    password_proof()
                ))
                .await
        ),
        Some(ErrorCode::InvalidInput)
    );
    let wrong = AuthenticatorManagementProof::Password {
        password: SecretString::new("not the right password"),
        second_factor: None,
    };
    assert_eq!(
        code(
            service
                .request_email_change(request(access(&owner), "new@example.com", wrong))
                .await
        ),
        Some(ErrorCode::InvalidCredentials)
    );

    let first = service
        .request_email_change(request(access(&owner), "New@Example.com", password_proof()))
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(first.recipient_email, "New@Example.com");
    // A second request replaces the first confirmation.
    let second = service
        .request_email_change(request(access(&owner), "new@example.com", password_proof()))
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(
        code(
            service
                .confirm_email_change(realm_id, &secret(&first.token))
                .await
        ),
        Some(ErrorCode::TokenInvalid)
    );

    let confirmed = service
        .confirm_email_change(realm_id, &secret(&second.token))
        .await?;
    assert_eq!(confirmed.user.id, owner.user.id);
    assert_eq!(confirmed.user.email.as_str(), "new@example.com");
    assert!(confirmed.user.email_verified);
    assert_eq!(confirmed.revert.recipient_email, "owner@example.com");
    assert!(
        service
            .validate_access(realm_id, &access(&owner))
            .await
            .is_err()
    );
    assert_eq!(
        login(&service, realm_id, "owner@example.com").await.err(),
        Some(ErrorCode::InvalidCredentials)
    );
    let moved = login(&service, realm_id, "new@example.com")
        .await
        .map_err(|code| AuthError::new(code, "login failed", false))?;
    assert_eq!(moved.user.id, owner.user.id);
    assert!(
        service
            .confirm_email_change(realm_id, &secret(&second.token))
            .await
            .is_err()
    );

    // The previous mailbox undoes it.
    let reverted = service
        .revert_email_change(realm_id, &secret(&confirmed.revert.token))
        .await?;
    assert_eq!(reverted.email.as_str(), "owner@example.com");
    assert!(
        service
            .validate_access(realm_id, &access(&moved))
            .await
            .is_err()
    );
    assert!(login(&service, realm_id, "new@example.com").await.is_err());
    let home = login(&service, realm_id, "owner@example.com")
        .await
        .map_err(|code| AuthError::new(code, "login failed", false))?;
    assert!(
        service
            .revert_email_change(realm_id, &secret(&confirmed.revert.token))
            .await
            .is_err()
    );

    // An address in use sends nothing, and the answer looks the same.
    sign_in(&service, realm_id, "taken@example.com").await?;
    assert!(
        service
            .request_email_change(request(
                access(&home),
                "taken@example.com",
                password_proof()
            ))
            .await?
            .is_none()
    );

    // The target is taken between request and confirmation.
    let late = service
        .request_email_change(request(access(&home), "late@example.com", password_proof()))
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    sign_in(&service, realm_id, "late@example.com").await?;
    assert_eq!(
        code(
            service
                .confirm_email_change(realm_id, &secret(&late.token))
                .await
        ),
        Some(ErrorCode::Conflict)
    );

    // Confirmations expire.
    let slow = service
        .request_email_change(request(access(&home), "slow@example.com", password_proof()))
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    clock.advance(Duration::hours(1) + Duration::seconds(1))?;
    assert_eq!(
        code(
            service
                .confirm_email_change(realm_id, &secret(&slow.token))
                .await
        ),
        Some(ErrorCode::TokenInvalid)
    );
    Ok(())
}

/// A new password, or the end of the access a breached one opened, closes the
/// email change still waiting for its confirmation. The undo link of a change
/// already made keeps working.
pub async fn exercise_new_password_closes_email_change(
    store: Arc<dyn AuthStore>,
) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(Arc::clone(&store), None, clock.clone())?;
    let realm_id = RealmId::new();
    let new_password = || SecretString::new("another correct horse battery staple");
    for case in ["changed", "reset", "breached"] {
        let home = format!("{case}@example.com");
        let moved = format!("{case}-moved@example.com");
        let request = |session: &Authentication, new_email: String| RequestEmailChangeRequest {
            realm_id,
            access_token: access(session),
            new_email,
            proof: password_proof(),
        };
        let owner = sign_in(&service, realm_id, &home).await?;
        let first = service
            .request_email_change(request(&owner, moved.clone()))
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        let undo = service
            .confirm_email_change(realm_id, &secret(&first.token))
            .await?
            .revert;
        let session = login(&service, realm_id, &moved)
            .await
            .map_err(|code| AuthError::new(code, "login failed", false))?;
        let pending = service
            .request_email_change(request(&session, format!("{case}-thief@example.com")))
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        match case {
            "changed" => {
                service
                    .change_password(ChangePasswordRequest {
                        realm_id,
                        access_token: access(&session),
                        current_password: SecretString::new(PASSWORD),
                        second_factor: None,
                        new_password: new_password(),
                    })
                    .await?;
            }
            "reset" => {
                let reset = service
                    .request_password_reset(realm_id, moved.clone())
                    .await?
                    .ok_or_else(AuthError::storage_unavailable)?;
                service
                    .reset_password(ResetPasswordRequest {
                        realm_id,
                        reset_token: secret(&reset.token),
                        new_password: new_password(),
                        device: DeviceContext::default(),
                    })
                    .await?;
            }
            _ => {
                let user_id = session.user.id;
                let now = clock.now();
                let revision = store
                    .find_password_user_by_email(realm_id, &moved)
                    .await?
                    .ok_or_else(AuthError::storage_unavailable)?
                    .revision;
                let revoked = store
                    .revoke_compromised_password_access(RevokeCompromisedPasswordAccess {
                        realm_id,
                        user_id,
                        revision,
                        now,
                        audit: AuditRecord::succeeded_system_action(
                            realm_id,
                            user_id,
                            AuthEventKind::SessionsRevoked,
                            now,
                        ),
                    })
                    .await?;
                // The counter is about second-factor challenges only.
                assert_eq!((revoked.sessions, revoked.challenges), (1, 0));
            }
        }
        assert_eq!(
            code(
                service
                    .confirm_email_change(realm_id, &secret(&pending.token))
                    .await
            ),
            Some(ErrorCode::TokenInvalid),
            "{case}"
        );
        // A request still on its way when its session ended writes nothing.
        let now = clock.now();
        let late = store
            .replace_email_change(
                realm_id,
                session.session.id,
                EmailChangeChallenge {
                    digest: TokenDigest::from_slice(&[7; 32])?,
                    user_id: session.user.id,
                    kind: EmailChangeKind::Confirm,
                    old_email: session.user.email.clone(),
                    new_email: EmailAddress::parse(format!("{case}-late@example.com"))?,
                    expires_at: now + Duration::hours(1),
                },
                AuthEvent {
                    id: EventId::new(),
                    realm_id,
                    user_id: session.user.id,
                    kind: AuthEventKind::EmailChangeRequested,
                    payload: "{}".to_owned(),
                    created_at: now,
                },
            )
            .await;
        assert_eq!(code(late), Some(ErrorCode::InvalidCredentials), "{case}");
        let reverted = service
            .revert_email_change(realm_id, &secret(&undo.token))
            .await?;
        assert_eq!(reverted.email.as_str(), home);
    }
    Ok(())
}

/// An account created by an email code sets its first password, and enrolls
/// TOTP, with a fresh sign-in instead of a password.
pub async fn exercise_passwordless_account(
    store: Arc<dyn AuthStore>,
    otp: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(store, Some(otp), clock.clone())?;
    let realm_id = RealmId::new();
    let email = "otp-only@example.com";
    let otp_login = |email: &'static str| {
        let service = Arc::clone(&service);
        async move {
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
                .complete_email_otp(CompleteEmailOtpRequest {
                    realm_id,
                    email: email.to_owned(),
                    code: SecretString::new(delivery.code.expose_secret()),
                    remember_me: false,
                    device: DeviceContext::default(),
                })
                .await
        }
    };
    let signed_in = otp_login(email).await?;

    // A password proof is meaningless without a password.
    assert!(
        service
            .set_password(SetPasswordRequest {
                realm_id,
                access_token: access(&signed_in),
                new_password: SecretString::new(PASSWORD),
                proof: password_proof(),
            })
            .await
            .is_err()
    );
    let enrollment = service
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: access(&signed_in),
            password: SecretString::new(""),
            issuer: "SDK Auth".to_owned(),
        })
        .await?;
    assert!(
        enrollment
            .provisioning_uri
            .expose_secret()
            .starts_with("otpauth://")
    );

    service
        .set_password(SetPasswordRequest {
            realm_id,
            access_token: access(&signed_in),
            new_password: SecretString::new(PASSWORD),
            proof: AuthenticatorManagementProof::RecentSignIn {
                second_factor: None,
            },
        })
        .await?;
    let with_password = login(&service, realm_id, email)
        .await
        .map_err(|code| AuthError::new(code, "login failed", false))?;
    assert_eq!(with_password.user.id, signed_in.user.id);
    // Now that it has a password, a recent sign-in no longer replaces it.
    assert_eq!(
        code(
            service
                .set_password(SetPasswordRequest {
                    realm_id,
                    access_token: access(&with_password),
                    new_password: SecretString::new("another long passphrase 42"),
                    proof: AuthenticatorManagementProof::RecentSignIn {
                        second_factor: None,
                    },
                })
                .await
        ),
        Some(ErrorCode::PermissionDenied)
    );

    // A sign-in older than the management window is not fresh.
    let other = otp_login("stale-otp@example.com").await?;
    clock.advance(Duration::minutes(6))?;
    assert_eq!(
        code(
            service
                .set_password(SetPasswordRequest {
                    realm_id,
                    access_token: access(&other),
                    new_password: SecretString::new(PASSWORD),
                    proof: AuthenticatorManagementProof::RecentSignIn {
                        second_factor: None,
                    },
                })
                .await
        ),
        Some(ErrorCode::PermissionDenied)
    );
    Ok(())
}

async fn login_on(
    service: &AuthService,
    realm_id: RealmId,
    email: &str,
    device: DeviceContext,
) -> Result<Authentication, AuthError> {
    match service
        .login(LoginRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: true,
            trusted_device_token: None,
            device,
            device_token: None,
        })
        .await?
    {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(AuthError::new(
            ErrorCode::InvalidCredentials,
            "login failed",
            false,
        )),
    }
}

fn device(name: &str, network: &str, agent: &str) -> DeviceContext {
    DeviceContext {
        name: Some(name.to_owned()),
        network_hash: Some(network.to_owned()),
        user_agent: Some(agent.to_owned()),
    }
}

/// Sign-ins and session revocations reach the outbox with their context and
/// without secrets; a device the account never used raises `NewDeviceSignIn`,
/// but the very first sign-in and a repeat from a known device do not.
pub async fn exercise_security_events(store: Arc<dyn AuthStore>) -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(store.clone(), None, clock)?;
    let realm_id = RealmId::new();
    let email = "events@example.com";
    let laptop = device("Laptop", "network-home-0000000001", "Firefox/140");
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    service
        .verify_email(realm_id, &secret(&registration.verification.token))
        .await?;
    let first = login_on(&service, realm_id, email, laptop.clone()).await?;
    let again = login_on(&service, realm_id, email, laptop).await?;
    let phone = login_on(
        &service,
        realm_id,
        email,
        device("Phone", "network-cell-0000000002", "Safari/19"),
    )
    .await?;
    let user_id = first.user.id;

    let events = store.pending_events(1_000).await?;
    let of = |kind: AuthEventKind| {
        events
            .iter()
            .filter(|event| event.user_id == user_id && event.kind == kind)
            .collect::<Vec<_>>()
    };
    let logins = of(AuthEventKind::LoginSucceeded);
    assert_eq!(logins.len(), 3);
    for (event, authentication) in logins.iter().zip([&first, &again, &phone]) {
        assert!(event.payload.contains(&format!(
            "\"session_id\":\"{}\"",
            authentication.session.id.as_uuid()
        )));
        assert!(event.payload.contains("\"method\":\"password\""));
        assert!(event.payload.contains("\"remember_me\":true"));
        for token in [
            &authentication.tokens.access_token,
            &authentication.tokens.refresh_token,
        ] {
            assert!(!event.payload.contains(token.expose_secret()));
        }
        assert!(!event.payload.contains(PASSWORD));
    }
    let new_devices = of(AuthEventKind::NewDeviceSignIn);
    assert_eq!(new_devices.len(), 1);
    assert!(
        new_devices[0]
            .payload
            .contains("\"user_agent\":\"Safari/19\"")
    );
    assert!(
        new_devices[0]
            .payload
            .contains(&phone.session.id.as_uuid().to_string())
    );

    assert_eq!(
        service
            .revoke_other_sessions(realm_id, &access(&phone))
            .await?,
        2
    );
    service
        .revoke_session(realm_id, &access(&phone), phone.session.id)
        .await?;
    let events = store.pending_events(1_000).await?;
    let count = |kind: AuthEventKind| {
        events
            .iter()
            .filter(|event| event.user_id == user_id && event.kind == kind)
            .count()
    };
    assert_eq!(count(AuthEventKind::SessionsRevoked), 1);
    assert_eq!(count(AuthEventKind::SessionRevoked), 1);
    Ok(())
}

macro_rules! account_tests {
    ($($name:ident => $exercise:path,)*) => {
        $(
            mod $name {
                use super::*;

                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn memory() -> Result<(), AuthError> {
                    $exercise(Arc::new(MemoryAuthStore::new())).await
                }

                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn sqlite() -> Result<(), AuthError> {
                    $exercise(Arc::new(SqliteAuthStore::in_memory()?)).await
                }
            }
        )*
    };
}

account_tests! {
    revoke_other_sessions => exercise_revoke_other_sessions,
    account_block => exercise_account_block,
    account_deletion => exercise_account_deletion,
    email_change => exercise_email_change,
    new_password_closes_email_change => exercise_new_password_closes_email_change,
    security_events => exercise_security_events,
}

mod passwordless_account {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn memory() -> Result<(), AuthError> {
        let store = Arc::new(MemoryAuthStore::new());
        exercise_passwordless_account(store.clone(), store).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sqlite() -> Result<(), AuthError> {
        let store = Arc::new(SqliteAuthStore::in_memory()?);
        exercise_passwordless_account(store.clone(), store).await
    }
}
