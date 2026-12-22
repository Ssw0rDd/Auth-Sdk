//! Account data export: what the owner receives, what it never contains, and
//! the fresh proof it requires.

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AccountDataExport, AuthConfig, Authentication, AuthenticatorManagementProof,
    BeginFederatedLoginRequest, BeginPasskeyRegistrationRequest, BeginTotpEnrollmentRequest,
    Clock as _, CompleteFederatedLinkRequest, ConfirmTotpEnrollmentRequest, EmailEvidenceGrade,
    FederatedLoginOutcome, FinishPasskeyRegistrationRequest, LoginOutcome, LoginRequest,
    RegisterRequest, SdkAuth, SecondFactorProof, VerifiedFederatedClaims,
    VersionedPasskeyCredential, WebAuthnAuthenticationResult, WebAuthnCeremony, WebAuthnEngine,
    WebAuthnProviderMetadata, WebAuthnRegistrationResult,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{
    AuthEventKind, AuthenticationMethod, DeviceContext, RealmId, SecretBytes, SecretString, UserId,
};

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "export-owner@example.com";
const PROVIDER: &str = "export-passkey-provider";
const CREDENTIAL_ID: u8 = 0xC7;

/// Registers one fixed credential; never authenticates (the export only reads).
struct ExportWebAuthn;

impl WebAuthnEngine for ExportWebAuthn {
    fn metadata(&self) -> WebAuthnProviderMetadata {
        WebAuthnProviderMetadata {
            provider_id: PROVIDER.to_owned(),
            state_format: 1,
            credential_format: 1,
        }
    }

    fn start_registration(
        &self,
        _realm_id: RealmId,
        _user_id: UserId,
        _user_name: &str,
        _display_name: &str,
        _existing: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnCeremony, AuthError> {
        Ok(WebAuthnCeremony {
            public_options_json: "{\"publicKey\":{}}".to_owned(),
            provider_id: PROVIDER.to_owned(),
            state_format: 1,
            state: b"export-registration".to_vec(),
        })
    }

    fn finish_registration(
        &self,
        _realm_id: RealmId,
        _response_json: &str,
        state: &[u8],
        _state_format: u16,
    ) -> Result<WebAuthnRegistrationResult, AuthError> {
        if state != b"export-registration" {
            return Err(AuthError::invalid_credentials());
        }
        Ok(WebAuthnRegistrationResult {
            credential_id: vec![CREDENTIAL_ID; 32],
            provider_id: PROVIDER.to_owned(),
            credential_format: 1,
            credential_blob: vec![CREDENTIAL_ID, 0],
        })
    }

    fn start_authentication(
        &self,
        _realm_id: RealmId,
        _credentials: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnCeremony, AuthError> {
        Err(AuthError::invalid_credentials())
    }

    fn finish_authentication(
        &self,
        _realm_id: RealmId,
        _response_json: &str,
        _state: &[u8],
        _state_format: u16,
        _credentials: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnAuthenticationResult, AuthError> {
        Err(AuthError::invalid_credentials())
    }
}

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 8, 9, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn sdk(clock: Arc<ManualClock>, passkeys: bool) -> Result<SdkAuth, AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    let mut builder = SdkAuth::builder()
        .store(Arc::clone(&store))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "export-v1",
            vec![VaultKey::new(
                "export-v1",
                SecretBytes::new(vec![0x3C; 32]),
            )?],
        )?))
        .clock(clock)
        .auth_config(AuthConfig::default());
    if passkeys {
        builder = builder
            .passkey_store(store)
            .webauthn_engine(Arc::new(ExportWebAuthn));
    }
    builder.build()
}

fn password_proof(second_factor: Option<SecondFactorProof>) -> AuthenticatorManagementProof {
    AuthenticatorManagementProof::Password {
        password: SecretString::new(PASSWORD),
        second_factor,
    }
}

fn access(authentication: &Authentication) -> SecretString {
    SecretString::new(authentication.tokens.access_token.expose_secret())
}

async fn register_verified(sdk: &SdkAuth, realm_id: RealmId) -> Result<UserId, AuthError> {
    let registration = sdk
        .identity()
        .register(RegisterRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    sdk.identity()
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    Ok(registration.user.id)
}

async fn login(
    sdk: &SdkAuth,
    realm_id: RealmId,
    device_name: &str,
) -> Result<LoginOutcome, AuthError> {
    sdk.authentication()
        .login(LoginRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: DeviceContext {
                name: Some(device_name.to_owned()),
                user_agent: Some("ExportTest/1.0".to_owned()),
                ..DeviceContext::default()
            },
            trusted_device_token: None,
            device_token: None,
        })
        .await
}

async fn signed_in(
    sdk: &SdkAuth,
    realm_id: RealmId,
    device_name: &str,
) -> Result<Authentication, AuthError> {
    match login(sdk, realm_id, device_name).await? {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(AuthError::storage_unavailable()),
    }
}

/// Links a Google identity to the signed-in password account.
async fn link_google(
    sdk: &SdkAuth,
    realm_id: RealmId,
    access_token: &SecretString,
) -> Result<(), AuthError> {
    let outcome = sdk
        .federation()
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.example.com".to_owned(),
                subject: "export-subject-0001".to_owned(),
                email: Some(EMAIL.to_owned()),
                email_evidence: EmailEvidenceGrade::Authoritative,
            },
        })
        .await?;
    let FederatedLoginOutcome::LinkRequired(link) = outcome else {
        return Err(AuthError::storage_unavailable());
    };
    sdk.federation()
        .complete_link(CompleteFederatedLinkRequest {
            realm_id,
            access_token: SecretString::new(access_token.expose_secret()),
            link_token: SecretString::new(link.token.expose_secret()),
            proof: password_proof(None),
        })
        .await?;
    Ok(())
}

async fn register_passkey(
    sdk: &SdkAuth,
    realm_id: RealmId,
    access_token: &SecretString,
) -> Result<(), AuthError> {
    let passkeys = sdk.passkeys().ok_or_else(AuthError::storage_unavailable)?;
    let ceremony = passkeys
        .begin_registration(BeginPasskeyRegistrationRequest {
            realm_id,
            access_token: SecretString::new(access_token.expose_secret()),
            label: "Laptop key".to_owned(),
            proof: password_proof(None),
        })
        .await?;
    passkeys
        .finish_registration(FinishPasskeyRegistrationRequest {
            realm_id,
            access_token: SecretString::new(access_token.expose_secret()),
            ceremony_token: SecretString::new(ceremony.ceremony_token.expose_secret()),
            response_json: "{\"id\":1}".to_owned(),
        })
        .await?;
    Ok(())
}

fn code(result: Result<AccountDataExport, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[tokio::test]
async fn export_lists_every_record_of_the_owner_without_secrets() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let sdk = sdk(Arc::clone(&clock), true)?;
    let realm_id = RealmId::new();
    let user_id = register_verified(&sdk, realm_id).await?;
    let laptop = signed_in(&sdk, realm_id, "Laptop").await?;
    let phone = signed_in(&sdk, realm_id, "Phone").await?;
    let access_token = access(&laptop);
    link_google(&sdk, realm_id, &access_token).await?;
    register_passkey(&sdk, realm_id, &access_token).await?;
    clock.advance(Duration::minutes(1))?;

    let export = sdk
        .export_account_data(realm_id, &access_token, &password_proof(None))
        .await?;

    assert_eq!(export.format_version, 1);
    assert_eq!(export.generated_at, clock.now());
    assert_eq!(export.account.id, user_id.to_string());
    assert_eq!(export.account.email, EMAIL);
    assert!(export.account.email_verified);
    assert!(export.account.has_password);
    assert!(!export.account.mfa_enabled);
    assert!(export.account.created_at <= export.account.updated_at);

    assert_eq!(export.sessions.len(), 2);
    let session_ids: Vec<String> = export.sessions.iter().map(|s| s.id.clone()).collect();
    assert!(session_ids.contains(&laptop.session.id.to_string()));
    assert!(session_ids.contains(&phone.session.id.to_string()));
    let mut device_names: Vec<&str> = export
        .sessions
        .iter()
        .filter_map(|session| session.device_name.as_deref())
        .collect();
    device_names.sort_unstable();
    assert_eq!(device_names, ["Laptop", "Phone"]);
    for session in &export.sessions {
        assert_eq!(
            session.authentication_method,
            AuthenticationMethod::Password
        );
        assert_eq!(session.user_agent.as_deref(), Some("ExportTest/1.0"));
        assert!(session.revoked_at.is_none());
        assert!(session.created_at <= session.last_seen_at);
        assert!(session.last_seen_at < session.expires_at);
    }
    assert!(export.trusted_devices.is_empty());

    assert_eq!(export.federated_identities.len(), 1);
    let identity = &export.federated_identities[0];
    assert_eq!(identity.provider_id, "google");
    // The issuer is exported in its stored URL form, which may end in `/`.
    assert_eq!(
        identity.issuer.trim_end_matches('/'),
        "https://accounts.example.com"
    );
    assert_eq!(identity.subject, "export-subject-0001");
    assert_eq!(identity.verified_email, EMAIL);
    assert!(identity.revoked_at.is_none());

    assert_eq!(export.passkeys.len(), 1);
    let passkey = &export.passkeys[0];
    assert_eq!(passkey.label, "Laptop key");
    assert!(passkey.last_used_at.is_none());
    assert!(passkey.revoked_at.is_none());

    assert!(!export.audit_truncated);
    assert!(
        export
            .audit
            .iter()
            .any(|record| record.kind == AuthEventKind::LoginSucceeded)
    );
    assert!(
        export
            .audit
            .windows(2)
            .all(|pair| pair[0].occurred_at >= pair[1].occurred_at),
        "audit records are newest first"
    );

    // Nothing that could sign in, or identify the credential, leaves the SDK.
    let rendered = format!("{export:?}");
    for secret in [
        laptop.tokens.access_token.expose_secret(),
        laptop.tokens.refresh_token.expose_secret(),
        phone.tokens.access_token.expose_secret(),
        phone.tokens.refresh_token.expose_secret(),
        PASSWORD,
    ] {
        assert!(!rendered.contains(secret), "the export leaks a secret");
    }
    assert!(!rendered.contains("$argon2"), "the export leaks a hash");
    assert!(
        !rendered.contains(&format!("{CREDENTIAL_ID}, {CREDENTIAL_ID}")),
        "the export leaks the credential id"
    );
    Ok(())
}

#[tokio::test]
async fn export_without_passkey_support_has_no_passkeys() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let sdk = sdk(clock, false)?;
    let realm_id = RealmId::new();
    register_verified(&sdk, realm_id).await?;
    let session = signed_in(&sdk, realm_id, "Desktop").await?;

    let export = sdk
        .export_account_data(realm_id, &access(&session), &password_proof(None))
        .await?;

    assert!(export.passkeys.is_empty());
    assert!(export.federated_identities.is_empty());
    assert_eq!(export.sessions.len(), 1);
    Ok(())
}

#[tokio::test]
async fn export_refuses_a_wrong_password_or_an_unknown_token() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let sdk = sdk(clock, false)?;
    let realm_id = RealmId::new();
    register_verified(&sdk, realm_id).await?;
    let session = signed_in(&sdk, realm_id, "Desktop").await?;

    let wrong_password = sdk
        .export_account_data(
            realm_id,
            &access(&session),
            &AuthenticatorManagementProof::Password {
                password: SecretString::new("not the account password"),
                second_factor: None,
            },
        )
        .await;
    assert_eq!(code(wrong_password), Some(ErrorCode::InvalidCredentials));

    let forged = sdk
        .export_account_data(
            realm_id,
            &SecretString::new("forged-access-token"),
            &password_proof(None),
        )
        .await;
    assert!(code(forged).is_some(), "a forged token must be refused");

    let other_realm = sdk
        .export_account_data(RealmId::new(), &access(&session), &password_proof(None))
        .await;
    assert!(
        code(other_realm).is_some(),
        "a token never exports another realm's account"
    );
    Ok(())
}

#[tokio::test]
async fn export_with_mfa_needs_the_second_factor_and_lists_trusted_devices() -> Result<(), AuthError>
{
    let clock = Arc::new(ManualClock::new(start()?));
    let sdk = sdk(Arc::clone(&clock), false)?;
    let realm_id = RealmId::new();
    register_verified(&sdk, realm_id).await?;
    let session = signed_in(&sdk, realm_id, "Workstation").await?;
    let access_token = access(&session);
    let enrollment = sdk
        .mfa()
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(access_token.expose_secret()),
            password: SecretString::new(PASSWORD),
            issuer: "SDK Auth Export".to_owned(),
        })
        .await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    let activation = sdk
        .mfa()
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(access_token.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(&seed, clock.now().timestamp())?),
            trust_current_device: true,
        })
        .await?;
    let trusted = activation
        .trusted_device_grant
        .ok_or_else(AuthError::storage_unavailable)?;

    let without_factor = sdk
        .export_account_data(realm_id, &access_token, &password_proof(None))
        .await;
    assert!(
        code(without_factor).is_some(),
        "an enrolled account must prove its second factor"
    );

    clock.advance(Duration::seconds(30))?;
    let export = sdk
        .export_account_data(
            realm_id,
            &access_token,
            &password_proof(Some(SecondFactorProof::Totp(SecretString::new(test_totp(
                &seed,
                clock.now().timestamp(),
            )?)))),
        )
        .await?;

    assert!(export.account.mfa_enabled);
    assert_eq!(export.trusted_devices.len(), 1);
    let device = &export.trusted_devices[0];
    assert_eq!(device.id, trusted.device.id.to_string());
    assert_eq!(device.device_name.as_deref(), Some("Workstation"));
    assert!(device.revoked_at.is_none());
    assert!(device.created_at < device.expires_at);
    let rendered = format!("{export:?}");
    assert!(
        !rendered.contains(trusted.token.expose_secret()),
        "the export leaks the trusted-device token"
    );
    assert!(!rendered.contains(&seed), "the export leaks the TOTP seed");
    Ok(())
}
