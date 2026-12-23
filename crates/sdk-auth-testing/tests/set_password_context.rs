//! The password policy reads the account's own email when a password is set
//! or changed, not only at sign-up: `set_password` (an account with no
//! password yet) and `change_password` refuse a password built from the
//! address with the reason `context`, before any proof is checked, and a
//! refusal spends nothing. The BFF pre-check cannot name the address (it
//! passes none), so this is the check that backs the browser routes.

use std::sync::Arc;

use chrono::{TimeZone as _, Utc};
use sdk_auth_core::{
    AuthConfig, AuthService, AuthStore, Authentication, AuthenticatorManagementProof,
    ChangePasswordRequest, CompleteEmailOtpRequest, EmailOtpMode, EmailOtpStore, LoginOutcome,
    LoginRequest, RegisterRequest, RequestEmailOtpRequest, SetPasswordRequest,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, Blake3EmailOtpEngine, OsTokenGenerator, VaultKey, XChaCha20Vault,
};
use sdk_auth_error::{AuthError, PasswordRejectedReason};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

const GOOD: &str = "Violet-Harbor-Quartz-4821";
const REPLACEMENT: &str = "Quartz-Harbor-Violet-1284";
/// `otp-only@example.com` with its separators doubled and a year after it.
const FROM_OTP_ADDRESS: &str = "Otp_Only____2026";
/// `ana.costa@example.com`, local part whole, separators doubled, a year after.
const FROM_ADDRESS: &str = "ana..costa____2026";

fn service(
    store: Arc<dyn AuthStore>,
    otp: Arc<dyn EmailOtpStore>,
) -> Result<AuthService, AuthError> {
    let clock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0)
            .single()
            .ok_or_else(AuthError::storage_unavailable)?,
    ));
    AuthService::builder()
        .store(store)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "context-v1",
            vec![VaultKey::new(
                "context-v1",
                SecretBytes::new(vec![9_u8; 32]),
            )?],
        )?))
        .clock(clock)
        .email_otp_store(otp)
        .email_otp_engine(Arc::new(Blake3EmailOtpEngine::new(SecretBytes::new(
            vec![0x44; 32],
        ))?))
        .config(AuthConfig {
            email_otp_mode: EmailOtpMode::SignInOrSignUp,
            ..AuthConfig::default()
        })
        .build()
}

fn reason<T>(result: Result<T, AuthError>) -> Option<PasswordRejectedReason> {
    result
        .err()
        .and_then(|error| error.password_rejected_reason())
}

fn access(authentication: &Authentication) -> SecretString {
    SecretString::new(authentication.tokens.access_token.expose_secret())
}

async fn otp_sign_in(
    service: &AuthService,
    realm_id: RealmId,
    email: &str,
) -> Result<Authentication, AuthError> {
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

async fn exercise_set_password(
    store: Arc<dyn AuthStore>,
    otp: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let service = service(store, otp)?;
    let realm_id = RealmId::new();
    let signed_in = otp_sign_in(&service, realm_id, "otp-only@example.com").await?;
    let set = |password: &str, proof: AuthenticatorManagementProof| SetPasswordRequest {
        realm_id,
        access_token: access(&signed_in),
        new_password: SecretString::new(password),
        proof,
    };
    let recent = || AuthenticatorManagementProof::RecentSignIn {
        second_factor: None,
    };

    // The address's own word, refused with the reason.
    assert_eq!(
        reason(service.set_password(set(FROM_OTP_ADDRESS, recent())).await),
        Some(PasswordRejectedReason::Context)
    );
    // The policy answers before the proof is looked at: a proof that could
    // never pass (a password for an account that has none) changes nothing.
    let unusable = AuthenticatorManagementProof::Password {
        password: SecretString::new(GOOD),
        second_factor: None,
    };
    assert_eq!(
        reason(service.set_password(set(FROM_OTP_ADDRESS, unusable)).await),
        Some(PasswordRejectedReason::Context)
    );
    // The refusal spent nothing: the account still has no password, so a good
    // one is accepted next.
    service.set_password(set(GOOD, recent())).await
}

async fn exercise_change_password(
    store: Arc<dyn AuthStore>,
    otp: Arc<dyn EmailOtpStore>,
) -> Result<(), AuthError> {
    let service = service(store, otp)?;
    let realm_id = RealmId::new();
    let email = "ana.costa@example.com";
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(GOOD),
            device: DeviceContext::default(),
        })
        .await?;
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let LoginOutcome::Authenticated(signed_in) = service
        .login(LoginRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(GOOD),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?
    else {
        return Err(AuthError::invalid_credentials());
    };
    let change = |password: &str| ChangePasswordRequest {
        realm_id,
        access_token: access(&signed_in),
        current_password: SecretString::new(GOOD),
        second_factor: None,
        new_password: SecretString::new(password),
    };

    assert_eq!(
        reason(service.change_password(change(FROM_ADDRESS)).await),
        Some(PasswordRejectedReason::Context)
    );
    // The refusal spent nothing: the current password still works, so the
    // change to a good one goes through.
    service.change_password(change(REPLACEMENT)).await
}

mod set_password {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_a_password_built_from_the_address_before_any_proof_memory()
    -> Result<(), AuthError> {
        let store = Arc::new(MemoryAuthStore::new());
        exercise_set_password(store.clone(), store).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_a_password_built_from_the_address_before_any_proof_sqlite()
    -> Result<(), AuthError> {
        let store = Arc::new(SqliteAuthStore::in_memory()?);
        exercise_set_password(store.clone(), store).await
    }
}

mod change_password {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_a_password_built_from_the_address_and_keeps_the_old_one_memory()
    -> Result<(), AuthError> {
        let store = Arc::new(MemoryAuthStore::new());
        exercise_change_password(store.clone(), store).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_a_password_built_from_the_address_and_keeps_the_old_one_sqlite()
    -> Result<(), AuthError> {
        let store = Arc::new(SqliteAuthStore::in_memory()?);
        exercise_change_password(store.clone(), store).await
    }
}
