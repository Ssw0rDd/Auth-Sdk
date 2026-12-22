//! Cross-adapter federation and account-linking regression contract.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::Utc;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sdk_auth_core::{
    AuthConfig, AuthService, AuthStore, AuthenticatorManagementProof, BeginFederatedLoginRequest,
    BeginTotpEnrollmentRequest, CompleteEmailOtpRequest, CompleteFederatedLinkRequest,
    ConfirmTotpEnrollmentRequest, EmailEvidenceGrade, EmailOtpMode, EmailOtpStore,
    FederatedLoginOutcome, FederationConfig, FederationService, FederationStore, LoginOutcome,
    LoginRequest, RegisterRequest, RequestEmailOtpRequest, SdkAuth, UnlinkFederatedIdentity,
    UnlinkFederatedIdentityRequest, UnlinkFederatedIdentityResolution, VerifiedFederatedClaims,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, Blake3EmailOtpEngine, OsTokenGenerator, SoftwareCryptoProvider, VaultKey,
    XChaCha20Vault,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::{SqliteAuthStore, SqliteMigrator};
use sdk_auth_types::{
    AuditRecord, AuthEventKind, DeviceContext, RealmId, SecretBytes, SecretString,
};
use sha1::Sha1;
use tempfile::tempdir;

#[tokio::test]
async fn memory_federation_contract() -> Result<(), AuthError> {
    federation_contract(Arc::new(MemoryAuthStore::default())).await
}

#[tokio::test]
async fn sqlite_federation_contract() -> Result<(), AuthError> {
    let directory = tempdir().map_err(|_| AuthError::storage_unavailable())?;
    let path = directory.path().join("federation.sqlite3");
    SqliteMigrator::migrate(&path)?;
    federation_contract(Arc::new(SqliteAuthStore::open(path)?)).await
}

#[test]
fn composition_root_exposes_federation() -> Result<(), AuthError> {
    let vault = XChaCha20Vault::new(
        "test-v1",
        vec![VaultKey::new("test-v1", SecretBytes::new(vec![0xA5; 32]))?],
    )?;
    let provider = SoftwareCryptoProvider::new(
        Arc::new(Argon2PasswordEngine::recommended()?),
        Arc::new(OsTokenGenerator),
        Arc::new(vault),
    );
    let sdk = SdkAuth::builder()
        .store(Arc::new(MemoryAuthStore::default()))
        .crypto_provider(Arc::new(provider))
        .federation_config(FederationConfig::default())
        .build()?;
    let _ = sdk.federation();
    Ok(())
}

pub async fn federation_contract<S>(store: Arc<S>) -> Result<(), AuthError>
where
    S: AuthStore + EmailOtpStore + FederationStore + 'static,
{
    let vault = Arc::new(XChaCha20Vault::new(
        "test-v1",
        vec![VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?],
    )?);
    let auth = Arc::new(
        AuthService::builder()
            .store(store.clone())
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(vault)
            .config(AuthConfig::default())
            .build()?,
    );
    let federation = FederationService::new(
        auth.clone(),
        store.clone(),
        Arc::new(OsTokenGenerator),
        FederationConfig::default(),
    )?;
    let realm_id = RealmId::new();
    let local = auth
        .register(RegisterRequest {
            realm_id,
            email: "owner@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;

    let outcome = federation
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
                subject: "109876543210987654321".to_owned(),
                email: Some("owner@example.com".to_owned()),
                email_evidence: EmailEvidenceGrade::Authoritative,
            },
        })
        .await?;

    let link_token = match outcome {
        FederatedLoginOutcome::LinkRequired(link) => {
            assert_eq!(link.user_id, local.user.id);
            assert!(!link.token.expose_secret().is_empty());
            link.token
        }
        FederatedLoginOutcome::Authenticated(_) | FederatedLoginOutcome::RegistrationRequired => {
            return Err(AuthError::storage_unavailable());
        }
        _ => return Err(AuthError::storage_unavailable()),
    };
    auth.verify_email(
        realm_id,
        &SecretString::new(local.verification.token.expose_secret()),
    )
    .await?;
    let session = match auth
        .login(LoginRequest {
            realm_id,
            email: "owner@example.com".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: DeviceContext::default(),
            remember_me: false,
            trusted_device_token: None,
            device_token: None,
        })
        .await?
    {
        LoginOutcome::Authenticated(authentication) => *authentication,
        _ => return Err(AuthError::storage_unavailable()),
    };
    let enrollment = auth
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(session.tokens.access_token.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "SDK Auth Federation Contract".to_owned(),
        })
        .await?;
    let enrollment_code = test_totp(
        enrollment.base32_secret.expose_secret(),
        Utc::now().timestamp(),
    )?;
    auth.confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
        realm_id,
        access_token: SecretString::new(session.tokens.access_token.expose_secret()),
        enrollment_id: enrollment.id,
        code: SecretString::new(enrollment_code),
        trust_current_device: false,
    })
    .await?;
    let linked = federation
        .complete_link(CompleteFederatedLinkRequest {
            realm_id,
            access_token: SecretString::new(session.tokens.access_token.expose_secret()),
            link_token: SecretString::new(link_token.expose_secret()),
            proof: AuthenticatorManagementProof::CurrentMfaSession,
        })
        .await?;
    assert_eq!(linked.user_id, local.user.id);

    let repeat = federation
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
                subject: "109876543210987654321".to_owned(),
                email: Some("renamed-by-provider@example.com".to_owned()),
                email_evidence: EmailEvidenceGrade::Authoritative,
            },
        })
        .await?;
    match repeat {
        FederatedLoginOutcome::Authenticated(authentication) => {
            assert_eq!(authentication.user.id, local.user.id);
            auth.validate_access(
                realm_id,
                &SecretString::new(authentication.tokens.access_token.expose_secret()),
            )
            .await?;
        }
        _ => return Err(AuthError::storage_unavailable()),
    }

    let mutable = federation
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "microsoft".to_owned(),
                issuer:
                    "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
                        .to_owned(),
                subject: "mutable-email-subject".to_owned(),
                email: Some("owner@example.com".to_owned()),
                email_evidence: EmailEvidenceGrade::ProviderVerified,
            },
        })
        .await?;
    assert!(matches!(
        mutable,
        FederatedLoginOutcome::RegistrationRequired
    ));

    let weak_email = "external-owner@example.net";
    let weak = federation
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
                subject: "new-subject-with-external-email".to_owned(),
                email: Some(weak_email.to_owned()),
                email_evidence: EmailEvidenceGrade::Hint,
            },
        })
        .await?;
    assert!(matches!(weak, FederatedLoginOutcome::RegistrationRequired));
    assert!(
        store
            .find_user_by_email(realm_id, weak_email)
            .await?
            .is_none()
    );

    let social = federation
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: true,
            claims: VerifiedFederatedClaims {
                provider_id: "github".to_owned(),
                issuer: "https://github.com".to_owned(),
                subject: "42424242".to_owned(),
                email: Some("social@example.com".to_owned()),
                email_evidence: EmailEvidenceGrade::Authoritative,
            },
        })
        .await?;
    let social = match social {
        FederatedLoginOutcome::Authenticated(authentication) => *authentication,
        _ => return Err(AuthError::storage_unavailable()),
    };
    assert!(social.user.email_verified);
    assert_eq!(social.user.email.as_str(), "social@example.com");

    let social_repeat = federation
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "github".to_owned(),
                issuer: "https://github.com".to_owned(),
                subject: "42424242".to_owned(),
                email: None,
                email_evidence: EmailEvidenceGrade::Hint,
            },
        })
        .await?;
    match social_repeat {
        FederatedLoginOutcome::Authenticated(authentication) => {
            assert_eq!(authentication.user.id, social.user.id);
        }
        _ => return Err(AuthError::storage_unavailable()),
    }
    assert!(
        store
            .find_user_by_email(realm_id, "provider-renamed@example.com")
            .await?
            .is_none()
    );
    let access = SecretString::new(session.tokens.access_token.expose_secret());
    let listed = federation.list_identities(realm_id, &access).await?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].subject, "109876543210987654321");
    assert_eq!(listed[0].user_id, local.user.id);
    assert!(listed[0].revoked_at.is_none());
    let unlinked = federation
        .unlink_identity(UnlinkFederatedIdentityRequest {
            realm_id,
            access_token: SecretString::new(session.tokens.access_token.expose_secret()),
            issuer: "https://accounts.google.com".to_owned(),
            subject: "109876543210987654321".to_owned(),
            proof: AuthenticatorManagementProof::CurrentMfaSession,
        })
        .await?;
    assert_eq!(unlinked.user_id, local.user.id);
    assert!(unlinked.revoked_at.is_some());
    assert!(
        federation
            .list_identities(realm_id, &access)
            .await?
            .is_empty()
    );
    let after_unlink = federation
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
                subject: "109876543210987654321".to_owned(),
                email: Some("owner@example.com".to_owned()),
                email_evidence: EmailEvidenceGrade::Authoritative,
            },
        })
        .await?;
    let relink_token = match after_unlink {
        FederatedLoginOutcome::LinkRequired(link) => {
            assert_eq!(link.user_id, local.user.id);
            link.token
        }
        FederatedLoginOutcome::Authenticated(_) | FederatedLoginOutcome::RegistrationRequired => {
            return Err(AuthError::storage_unavailable());
        }
        _ => return Err(AuthError::storage_unavailable()),
    };
    let relinked = federation
        .complete_link(CompleteFederatedLinkRequest {
            realm_id,
            access_token: SecretString::new(session.tokens.access_token.expose_secret()),
            link_token: SecretString::new(relink_token.expose_secret()),
            proof: AuthenticatorManagementProof::CurrentMfaSession,
        })
        .await?;
    assert_eq!(relinked.user_id, local.user.id);
    assert!(relinked.revoked_at.is_none());
    let relisted = federation.list_identities(realm_id, &access).await?;
    assert_eq!(relisted.len(), 1);
    assert_eq!(relisted[0].id, relinked.id);
    assert!(
        federation
            .list_identities(realm_id, &SecretString::new("not-a-token"))
            .await
            .is_err()
    );
    let denied = federation
        .unlink_identity(UnlinkFederatedIdentityRequest {
            realm_id,
            access_token: SecretString::new(social.tokens.access_token.expose_secret()),
            issuer: "https://github.com".to_owned(),
            subject: "42424242".to_owned(),
            proof: AuthenticatorManagementProof::CurrentMfaSession,
        })
        .await
        .map_err(|error| error.code());
    assert_eq!(denied, Err(ErrorCode::PermissionDenied));
    let last = store
        .unlink_federated_identity(UnlinkFederatedIdentity {
            realm_id,
            user_id: social.user.id,
            issuer: "https://github.com/".to_owned(),
            subject: "42424242".to_owned(),
            now: Utc::now(),
            audit: AuditRecord::succeeded_user_action(
                realm_id,
                social.user.id,
                AuthEventKind::FederatedIdentityUnlinked,
                Utc::now(),
            ),
        })
        .await?;
    assert!(matches!(
        last,
        UnlinkFederatedIdentityResolution::LastAccessMethod
    ));
    let still_linked = federation
        .begin_verified_login(BeginFederatedLoginRequest {
            realm_id,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "github".to_owned(),
                issuer: "https://github.com".to_owned(),
                subject: "42424242".to_owned(),
                email: None,
                email_evidence: EmailEvidenceGrade::Hint,
            },
        })
        .await?;
    match still_linked {
        FederatedLoginOutcome::Authenticated(authentication) => {
            assert_eq!(authentication.user.id, social.user.id);
        }
        _ => return Err(AuthError::storage_unavailable()),
    }

    concurrent_identity_races(auth, store).await?;
    Ok(())
}

async fn concurrent_identity_races<S>(
    auth: Arc<AuthService>,
    store: Arc<S>,
) -> Result<(), AuthError>
where
    S: AuthStore + EmailOtpStore + FederationStore + 'static,
{
    let federation = |auth: Arc<AuthService>, store: Arc<S>| {
        FederationService::new(
            auth,
            store,
            Arc::new(OsTokenGenerator),
            FederationConfig::default(),
        )
    };
    let realm_id = RealmId::new();
    let subject_email = "race-subject@example.com";
    let subject_request = |realm_id| BeginFederatedLoginRequest {
        realm_id,
        device: DeviceContext::default(),
        remember_me: false,
        claims: VerifiedFederatedClaims {
            provider_id: "google".to_owned(),
            issuer: "https://accounts.google.com".to_owned(),
            subject: "race-subject-1".to_owned(),
            email: Some(subject_email.to_owned()),
            email_evidence: EmailEvidenceGrade::Authoritative,
        },
    };
    let left = federation(auth.clone(), store.clone())?;
    let right = federation(auth.clone(), store.clone())?;
    let (first, second) = tokio::join!(
        left.begin_verified_login(subject_request(realm_id)),
        right.begin_verified_login(subject_request(realm_id)),
    );
    let first_id = federated_user_id(first?)?;
    let second_id = federated_user_id(second?)?;
    assert_eq!(first_id, second_id);
    let stored = store
        .find_user_by_email(realm_id, subject_email)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(stored.user.id, first_id);

    let password_email = "race-password@example.com";
    let password_realm = RealmId::new();
    let social = federation(auth.clone(), store.clone())?;
    let (registered, federated_result) = tokio::join!(
        auth.register(RegisterRequest {
            realm_id: password_realm,
            email: password_email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        }),
        social.begin_verified_login(BeginFederatedLoginRequest {
            realm_id: password_realm,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
                subject: "race-password-subject".to_owned(),
                email: Some(password_email.to_owned()),
                email_evidence: EmailEvidenceGrade::Authoritative,
            },
        }),
    );
    let owner = store
        .find_user_by_email(password_realm, password_email)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    if let Ok(registration) = &registered {
        assert_eq!(registration.user.id, owner.user.id);
    }
    if let Ok(outcome) = federated_result {
        assert_eq!(federated_user_id(outcome)?, owner.user.id);
    } else {
        assert!(registered.is_ok());
    }

    let otp_email = "race-otp-federation@example.com";
    let otp_realm = RealmId::new();
    let otp_auth = Arc::new(
        AuthService::builder()
            .store(store.clone())
            .email_otp_store(store.clone())
            .email_otp_engine(Arc::new(Blake3EmailOtpEngine::new(SecretBytes::new(
                vec![0x44; 32],
            ))?))
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(Arc::new(XChaCha20Vault::new(
                "test-v1",
                vec![VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?],
            )?))
            .config(AuthConfig {
                email_otp_mode: EmailOtpMode::SignInOrSignUp,
                ..AuthConfig::default()
            })
            .build()?,
    );
    let otp_code = otp_auth
        .request_email_otp(RequestEmailOtpRequest {
            realm_id: otp_realm,
            email: otp_email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?
        .code
        .expose_secret()
        .to_owned();
    let otp_social = federation(Arc::clone(&otp_auth), store.clone())?;
    let (completed, federated_otp) = tokio::join!(
        otp_auth.complete_email_otp(CompleteEmailOtpRequest {
            realm_id: otp_realm,
            email: otp_email.to_owned(),
            code: SecretString::new(otp_code),
            remember_me: false,
            device: DeviceContext::default(),
        }),
        otp_social.begin_verified_login(BeginFederatedLoginRequest {
            realm_id: otp_realm,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
                subject: "race-otp-federation-subject".to_owned(),
                email: Some(otp_email.to_owned()),
                email_evidence: EmailEvidenceGrade::Authoritative,
            },
        }),
    );
    let otp_owner = store
        .find_user_by_email(otp_realm, otp_email)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert!(
        completed.is_ok() || federated_otp.is_ok(),
        "email OTP and federation must leave one owner"
    );
    if let Ok(authentication) = &completed {
        assert_eq!(authentication.user.id, otp_owner.user.id);
    }
    if let Ok(outcome) = federated_otp {
        assert_eq!(federated_user_id(outcome)?, otp_owner.user.id);
    }

    let triple_email = "race-password-otp-federation@example.com";
    let triple_realm = RealmId::new();
    let triple_code = otp_auth
        .request_email_otp(RequestEmailOtpRequest {
            realm_id: triple_realm,
            email: triple_email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?
        .code
        .expose_secret()
        .to_owned();
    let triple_social = federation(Arc::clone(&otp_auth), store.clone())?;
    let (triple_registered, triple_completed, triple_federated) = tokio::join!(
        otp_auth.register(RegisterRequest {
            realm_id: triple_realm,
            email: triple_email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        }),
        otp_auth.complete_email_otp(CompleteEmailOtpRequest {
            realm_id: triple_realm,
            email: triple_email.to_owned(),
            code: SecretString::new(triple_code),
            remember_me: false,
            device: DeviceContext::default(),
        }),
        triple_social.begin_verified_login(BeginFederatedLoginRequest {
            realm_id: triple_realm,
            device: DeviceContext::default(),
            remember_me: false,
            claims: VerifiedFederatedClaims {
                provider_id: "google".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
                subject: "race-password-otp-federation-subject".to_owned(),
                email: Some(triple_email.to_owned()),
                email_evidence: EmailEvidenceGrade::Authoritative,
            },
        }),
    );
    let triple_owner = store
        .find_user_by_email(triple_realm, triple_email)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert!(
        triple_registered.is_ok() || triple_completed.is_ok() || triple_federated.is_ok(),
        "password, email OTP and federation must leave one owner"
    );
    if let Ok(registration) = &triple_registered {
        assert_eq!(registration.user.id, triple_owner.user.id);
    }
    if let Ok(authentication) = &triple_completed {
        assert_eq!(authentication.user.id, triple_owner.user.id);
    }
    if let Ok(outcome) = triple_federated {
        assert_eq!(federated_user_id(outcome)?, triple_owner.user.id);
    }
    Ok(())
}

fn federated_user_id(outcome: FederatedLoginOutcome) -> Result<sdk_auth_types::UserId, AuthError> {
    match outcome {
        FederatedLoginOutcome::Authenticated(authentication) => Ok(authentication.user.id),
        FederatedLoginOutcome::LinkRequired(link) => Ok(link.user_id),
        FederatedLoginOutcome::RegistrationRequired => Err(AuthError::storage_unavailable()),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn test_totp(base32: &str, unix_seconds: i64) -> Result<String, AuthError> {
    let seed = decode_base32(base32)?;
    let counter = u64::try_from(unix_seconds).map_err(|_| AuthError::crypto_failure())? / 30;
    let mut mac = Hmac::<Sha1>::new_from_slice(&seed).map_err(|_| AuthError::crypto_failure())?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", binary % 1_000_000))
}

fn decode_base32(value: &str) -> Result<Vec<u8>, AuthError> {
    let mut output = Vec::with_capacity(value.len() * 5 / 8);
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in value.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(AuthError::invalid_input()),
        };
        buffer = (buffer << 5) | u32::from(digit);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if output.len() == 20 {
        Ok(output)
    } else {
        Err(AuthError::invalid_input())
    }
}
