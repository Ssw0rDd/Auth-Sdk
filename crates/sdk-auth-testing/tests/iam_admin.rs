//! IAM administration edges: toggles deny at once, malformed or conflicting
//! intent is refused before anything is persisted, API keys stay within their
//! owner and bounds, and nothing works before the realm is bootstrapped.

use std::sync::Arc;

use chrono::{Duration, TimeZone as _, Utc};
use sdk_auth_authorization::{PermissionKey, PrincipalId, RoleKey};
use sdk_auth_core::{
    ApplicationPermissionSpec, AuthConfig, AuthorizationCredential, AuthorizeRequest,
    BeginTotpEnrollmentRequest, Clock as _, ConfirmTotpEnrollmentRequest, IamAdminProof,
    LoginOutcome, LoginRequest, MfaManagementProof, ReconcileApplicationRole, RegisterRequest,
    SdkAuth, SecondFactorProof,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString, UserId};

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const PASSWORD: &str = "correct horse battery staple";

struct Account {
    user_id: UserId,
    access_token: String,
    totp_seed: String,
}

struct Fixture {
    sdk: SdkAuth,
    clock: Arc<ManualClock>,
    realm_id: RealmId,
    admin: Account,
}

impl Fixture {
    async fn new() -> Result<Self, AuthError> {
        Self::build(true).await
    }

    async fn build(bootstrap: bool) -> Result<Self, AuthError> {
        let clock = Arc::new(ManualClock::new(
            Utc.with_ymd_and_hms(2026, 12, 8, 11, 0, 0)
                .single()
                .ok_or_else(AuthError::storage_unavailable)?,
        ));
        let sdk = sdk_with(
            Arc::clone(&clock),
            AuthConfig {
                session_preset: sdk_auth_core::SessionPreset::Custom,
                access_token_ttl: Duration::hours(4),
                ..AuthConfig::default()
            },
        )?;
        let realm_id = RealmId::new();
        let admin = enrolled(&sdk, &clock, realm_id, "iam-admin@example.com").await?;
        let fixture = Self {
            sdk,
            clock,
            realm_id,
            admin,
        };
        if bootstrap {
            fixture
                .sdk
                .iam()
                .bootstrap_realm(fixture.proof(&fixture.admin)?)
                .await?;
        }
        Ok(fixture)
    }

    fn proof(&self, account: &Account) -> Result<IamAdminProof, AuthError> {
        self.clock.advance(Duration::seconds(30))?;
        let code = test_totp(&account.totp_seed, self.clock.now().timestamp())?;
        Ok(IamAdminProof::new(
            self.realm_id,
            SecretString::new(&account.access_token),
            MfaManagementProof {
                password: SecretString::new(PASSWORD),
                second_factor: SecondFactorProof::Totp(SecretString::new(code)),
            },
        ))
    }

    async fn authorize(&self, account: &Account, permission: &str) -> Option<ErrorCode> {
        let key = match PermissionKey::parse(permission) {
            Ok(key) => key,
            Err(error) => return Some(error.code()),
        };
        self.sdk
            .authorization()
            .authorize(AuthorizeRequest::new(
                self.realm_id,
                AuthorizationCredential::UserAccessToken(SecretString::new(&account.access_token)),
                key,
            ))
            .await
            .err()
            .map(|error| error.code())
    }

    async fn authorize_key(&self, raw_key: &str, permission: &str) -> Option<ErrorCode> {
        let key = match PermissionKey::parse(permission) {
            Ok(key) => key,
            Err(error) => return Some(error.code()),
        };
        self.sdk
            .authorization()
            .authorize(AuthorizeRequest::new(
                self.realm_id,
                AuthorizationCredential::ApiKey(SecretString::new(raw_key)),
                key,
            ))
            .await
            .err()
            .map(|error| error.code())
    }
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

fn spec(key: &str, description: &str) -> Result<ApplicationPermissionSpec, AuthError> {
    Ok(ApplicationPermissionSpec {
        key: PermissionKey::parse(key)?,
        description: description.to_owned(),
    })
}

fn desired(
    role_key: &str,
    name: &str,
    permissions: Vec<ApplicationPermissionSpec>,
    principals: Vec<PrincipalId>,
) -> Result<ReconcileApplicationRole, AuthError> {
    Ok(ReconcileApplicationRole {
        role_key: RoleKey::parse(role_key)?,
        name: name.to_owned(),
        description: "Application role".to_owned(),
        permissions,
        principals,
    })
}

fn sdk_with(clock: Arc<ManualClock>, config: AuthConfig) -> Result<SdkAuth, AuthError> {
    SdkAuth::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "iam-v1",
            vec![VaultKey::new("iam-v1", SecretBytes::new(vec![0x6B; 32]))?],
        )?))
        .clock(clock)
        .auth_config(config)
        .build()
}

/// Registers an account, optionally verifies it, and signs in with the
/// password only. Returns the access token.
async fn password_session(
    sdk: &SdkAuth,
    realm_id: RealmId,
    email: &str,
    verify: bool,
) -> Result<String, AuthError> {
    let registration = sdk
        .identity()
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    if verify {
        sdk.identity()
            .verify_email(
                realm_id,
                &SecretString::new(registration.verification.token.expose_secret()),
            )
            .await?;
    }
    let outcome = sdk
        .authentication()
        .login(LoginRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?;
    let LoginOutcome::Authenticated(authentication) = outcome else {
        return Err(AuthError::storage_unavailable());
    };
    Ok(authentication
        .tokens
        .access_token
        .expose_secret()
        .to_owned())
}

fn step_up(
    realm_id: RealmId,
    access_token: &str,
    password: &str,
    second_factor: SecondFactorProof,
) -> IamAdminProof {
    IamAdminProof::new(
        realm_id,
        SecretString::new(access_token),
        MfaManagementProof {
            password: SecretString::new(password),
            second_factor,
        },
    )
}

async fn enrolled(
    sdk: &SdkAuth,
    clock: &ManualClock,
    realm_id: RealmId,
    email: &str,
) -> Result<Account, AuthError> {
    let registration = sdk
        .identity()
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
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
    let outcome = sdk
        .authentication()
        .login(LoginRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?;
    let LoginOutcome::Authenticated(authentication) = outcome else {
        return Err(AuthError::storage_unavailable());
    };
    let access_token = authentication
        .tokens
        .access_token
        .expose_secret()
        .to_owned();
    let enrollment = sdk
        .mfa()
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(&access_token),
            password: SecretString::new(PASSWORD),
            issuer: "SDK Auth IAM".to_owned(),
        })
        .await?;
    let totp_seed = enrollment.base32_secret.expose_secret().to_owned();
    sdk.mfa()
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(&access_token),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(&totp_seed, clock.now().timestamp())?),
            trust_current_device: false,
        })
        .await?;
    Ok(Account {
        user_id: authentication.user.id,
        access_token,
        totp_seed,
    })
}

#[tokio::test]
async fn toggling_a_permission_or_role_takes_effect_immediately() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let iam = fixture.sdk.iam();
    let permission = iam
        .register_permission(
            fixture.proof(&fixture.admin)?,
            PermissionKey::parse("reports:read")?,
            "Read reports",
        )
        .await?;
    let role = iam
        .create_role(
            fixture.proof(&fixture.admin)?,
            RoleKey::parse("report_reader")?,
            "Report reader",
            "Reads reports",
        )
        .await?;
    assert!(
        iam.set_role_permission(
            fixture.proof(&fixture.admin)?,
            role.id(),
            permission.id(),
            true
        )
        .await?
    );
    assert!(
        iam.set_principal_role(
            fixture.proof(&fixture.admin)?,
            PrincipalId::User(fixture.admin.user_id),
            role.id(),
            true,
        )
        .await?
    );
    assert_eq!(
        fixture.authorize(&fixture.admin, "reports:read").await,
        None
    );

    assert!(
        iam.set_permission_enabled(fixture.proof(&fixture.admin)?, permission.id(), false)
            .await?
    );
    assert_eq!(
        fixture.authorize(&fixture.admin, "reports:read").await,
        Some(ErrorCode::PermissionDenied),
        "a disabled permission denies even while its role still grants it"
    );
    let listed = iam.list_permissions(fixture.proof(&fixture.admin)?).await?;
    let stored = listed
        .iter()
        .find(|candidate| candidate.id() == permission.id())
        .ok_or_else(AuthError::storage_unavailable)?;
    assert!(!stored.enabled());
    assert!(
        iam.set_permission_enabled(fixture.proof(&fixture.admin)?, permission.id(), true)
            .await?
    );
    assert_eq!(
        fixture.authorize(&fixture.admin, "reports:read").await,
        None
    );

    assert!(
        iam.set_role_enabled(fixture.proof(&fixture.admin)?, role.id(), false)
            .await?
    );
    assert_eq!(
        fixture.authorize(&fixture.admin, "reports:read").await,
        Some(ErrorCode::PermissionDenied),
        "a disabled role grants nothing"
    );
    let roles = iam.list_roles(fixture.proof(&fixture.admin)?).await?;
    assert!(
        roles
            .iter()
            .any(|candidate| candidate.id() == role.id() && !candidate.enabled())
    );
    assert!(
        iam.set_role_enabled(fixture.proof(&fixture.admin)?, role.id(), true)
            .await?
    );
    assert_eq!(
        fixture.authorize(&fixture.admin, "reports:read").await,
        None
    );

    assert!(
        iam.set_role_permission(
            fixture.proof(&fixture.admin)?,
            role.id(),
            permission.id(),
            false
        )
        .await?
    );
    assert_eq!(
        fixture.authorize(&fixture.admin, "reports:read").await,
        Some(ErrorCode::PermissionDenied),
        "a revoked grant denies"
    );
    Ok(())
}

#[tokio::test]
async fn only_an_administrator_may_toggle_permissions_and_roles() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let iam = fixture.sdk.iam();
    let permission = iam
        .register_permission(
            fixture.proof(&fixture.admin)?,
            PermissionKey::parse("reports:export")?,
            "Export reports",
        )
        .await?;
    let role = iam
        .create_role(
            fixture.proof(&fixture.admin)?,
            RoleKey::parse("report_exporter")?,
            "Report exporter",
            "Exports reports",
        )
        .await?;
    let member = enrolled(
        &fixture.sdk,
        &fixture.clock,
        fixture.realm_id,
        "iam-member@example.com",
    )
    .await?;

    let permission_toggle = iam
        .set_permission_enabled(fixture.proof(&member)?, permission.id(), false)
        .await;
    assert_eq!(
        permission_toggle.err().map(|error| error.code()),
        Some(ErrorCode::PermissionDenied)
    );
    let role_toggle = iam
        .set_role_enabled(fixture.proof(&member)?, role.id(), false)
        .await;
    assert_eq!(
        role_toggle.err().map(|error| error.code()),
        Some(ErrorCode::PermissionDenied)
    );

    // A wrong second factor is refused for the administrator too.
    fixture.clock.advance(Duration::seconds(30))?;
    let valid = test_totp(&fixture.admin.totp_seed, fixture.clock.now().timestamp())?;
    let wrong: String = valid
        .chars()
        .filter_map(|digit| digit.to_digit(10))
        .map(|digit| char::from_digit((digit + 1) % 10, 10).unwrap_or('0'))
        .collect();
    let stale = IamAdminProof::new(
        fixture.realm_id,
        SecretString::new(&fixture.admin.access_token),
        MfaManagementProof {
            password: SecretString::new(PASSWORD),
            second_factor: SecondFactorProof::Totp(SecretString::new(wrong)),
        },
    );
    assert!(
        iam.set_role_enabled(stale, role.id(), false).await.is_err(),
        "the toggle requires a valid second factor"
    );
    let roles = iam.list_roles(fixture.proof(&fixture.admin)?).await?;
    assert!(
        roles
            .iter()
            .any(|candidate| candidate.id() == role.id() && candidate.enabled()),
        "refused toggles change nothing"
    );
    Ok(())
}

#[tokio::test]
async fn iam_changes_before_bootstrap_report_an_uninitialized_realm() -> Result<(), AuthError> {
    let fixture = Fixture::build(false).await?;
    let iam = fixture.sdk.iam();

    let early = iam
        .register_permission(
            fixture.proof(&fixture.admin)?,
            PermissionKey::parse("reports:read")?,
            "Read reports",
        )
        .await;
    assert_eq!(code(early), Some(ErrorCode::RealmNotInitialized));
    assert_eq!(
        code(iam.list_roles(fixture.proof(&fixture.admin)?).await),
        Some(ErrorCode::RealmNotInitialized)
    );

    iam.bootstrap_realm(fixture.proof(&fixture.admin)?).await?;
    iam.register_permission(
        fixture.proof(&fixture.admin)?,
        PermissionKey::parse("reports:read")?,
        "Read reports",
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn catalog_text_with_control_characters_or_bad_lengths_is_refused() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let iam = fixture.sdk.iam();
    let permission_key = PermissionKey::parse("reports:read")?;
    let role_key = RoleKey::parse("report_reader")?;

    for description in ["Read\u{0}reports".to_owned(), "d".repeat(513)] {
        let refused = iam
            .register_permission(
                fixture.proof(&fixture.admin)?,
                permission_key.clone(),
                description,
            )
            .await;
        assert_eq!(code(refused), Some(ErrorCode::InvalidInput));
    }
    for name in [
        "   ".to_owned(),
        "n".repeat(81),
        "Report\nreader".to_owned(),
    ] {
        let role = iam
            .create_role(
                fixture.proof(&fixture.admin)?,
                role_key.clone(),
                name.clone(),
                "Reads reports",
            )
            .await;
        assert_eq!(code(role), Some(ErrorCode::InvalidInput), "role {name:?}");
        let account = iam
            .create_service_account(fixture.proof(&fixture.admin)?, name.clone(), "Batch worker")
            .await;
        assert_eq!(
            code(account),
            Some(ErrorCode::InvalidInput),
            "service account {name:?}"
        );
    }

    let permissions = iam.list_permissions(fixture.proof(&fixture.admin)?).await?;
    assert!(!permissions.iter().any(|item| item.key() == &permission_key));
    let roles = iam.list_roles(fixture.proof(&fixture.admin)?).await?;
    assert!(!roles.iter().any(|item| item.key() == &role_key));
    assert!(
        iam.list_service_accounts(fixture.proof(&fixture.admin)?)
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn reconciliation_refuses_malformed_or_conflicting_intent() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let iam = fixture.sdk.iam();
    let admin = PrincipalId::User(fixture.admin.user_id);
    let reports = || spec("reports:list", "List reports");

    for (case, request) in [
        (
            "no permissions",
            desired("report_viewer", "Viewer", vec![], vec![admin])?,
        ),
        (
            "no principals",
            desired("report_viewer", "Viewer", vec![reports()?], vec![])?,
        ),
        (
            "blank description",
            desired(
                "report_viewer",
                "Viewer",
                vec![spec("reports:list", "   ")?],
                vec![admin],
            )?,
        ),
        (
            "repeated principal",
            desired(
                "report_viewer",
                "Viewer",
                vec![reports()?],
                vec![admin, admin],
            )?,
        ),
        (
            "repeated permission",
            desired(
                "report_viewer",
                "Viewer",
                vec![reports()?, reports()?],
                vec![admin],
            )?,
        ),
        (
            "blank description after a valid permission",
            desired(
                "report_viewer",
                "Viewer",
                vec![reports()?, spec("reports:edit", "   ")?],
                vec![admin],
            )?,
        ),
        (
            "control character",
            desired(
                "report_viewer",
                "Viewer",
                vec![spec("reports:list", "List\u{7}reports")?],
                vec![admin],
            )?,
        ),
    ] {
        let refused = iam
            .reconcile_application_role(fixture.proof(&fixture.admin)?, request)
            .await;
        assert_eq!(code(refused), Some(ErrorCode::InvalidInput), "{case}");
    }
    let listed = iam.list_permissions(fixture.proof(&fixture.admin)?).await?;
    assert!(
        !listed
            .iter()
            .any(|item| item.key().as_str() == "reports:list"),
        "refused intents create no catalog entry"
    );

    // A refused name writes nothing either, and converges when retried.
    let unnamed = desired("report_viewer", " ", vec![reports()?], vec![admin])?;
    assert_eq!(
        code(
            iam.reconcile_application_role(fixture.proof(&fixture.admin)?, unnamed)
                .await
        ),
        Some(ErrorCode::InvalidInput)
    );
    let listed = iam.list_permissions(fixture.proof(&fixture.admin)?).await?;
    assert!(
        listed
            .iter()
            .all(|item| item.key().as_str() != "reports:list")
    );
    let reconciled = iam
        .reconcile_application_role(
            fixture.proof(&fixture.admin)?,
            desired(
                "report_viewer",
                "Report viewer",
                vec![reports()?],
                vec![admin],
            )?,
        )
        .await?;
    assert_eq!(reconciled.permissions.len(), 1);
    assert_eq!(
        fixture.authorize(&fixture.admin, "reports:list").await,
        None
    );

    // A disabled permission is never silently re-enabled.
    let purge = iam
        .register_permission(
            fixture.proof(&fixture.admin)?,
            PermissionKey::parse("reports:purge")?,
            "Purge reports",
        )
        .await?;
    assert!(
        iam.set_permission_enabled(fixture.proof(&fixture.admin)?, purge.id(), false)
            .await?
    );
    let with_disabled = desired(
        "report_admin",
        "Report admin",
        vec![spec("reports:purge", "Purge reports")?],
        vec![admin],
    )?;
    assert_eq!(
        code(
            iam.reconcile_application_role(fixture.proof(&fixture.admin)?, with_disabled)
                .await
        ),
        Some(ErrorCode::Conflict)
    );

    // Reserved and disabled roles are not reconciled.
    let reserved = desired("realm_owner", "Owner", vec![reports()?], vec![admin])?;
    assert_eq!(
        code(
            iam.reconcile_application_role(fixture.proof(&fixture.admin)?, reserved)
                .await
        ),
        Some(ErrorCode::Conflict)
    );
    assert!(
        iam.set_role_enabled(fixture.proof(&fixture.admin)?, reconciled.role.id(), false)
            .await?
    );
    let disabled_role = desired(
        "report_viewer",
        "Report viewer",
        vec![reports()?],
        vec![admin],
    )?;
    assert_eq!(
        code(
            iam.reconcile_application_role(fixture.proof(&fixture.admin)?, disabled_role)
                .await
        ),
        Some(ErrorCode::Conflict)
    );
    assert_eq!(
        fixture.authorize(&fixture.admin, "reports:list").await,
        Some(ErrorCode::PermissionDenied),
        "the refused reconciliation did not re-enable the role"
    );
    Ok(())
}

#[tokio::test]
async fn personal_api_keys_stay_within_their_owner_scope_and_bounds() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let iam = fixture.sdk.iam();
    let owner = PrincipalId::User(fixture.admin.user_id);
    let audit_read = || PermissionKey::parse("iam.audit:read");

    let issued = iam
        .create_api_key(
            fixture.proof(&fixture.admin)?,
            owner,
            "admin-cli",
            vec![audit_read()?],
            None,
        )
        .await?;
    assert_eq!(issued.key.principal(), owner);
    let raw_key = issued.credential.expose_secret().to_owned();
    assert!(
        !format!("{issued:?}").contains(&raw_key),
        "the grant never prints its credential"
    );
    assert_eq!(
        fixture.authorize_key(&raw_key, "iam.audit:read").await,
        None
    );
    assert_eq!(
        fixture.authorize_key(&raw_key, "iam.roles:manage").await,
        Some(ErrorCode::PermissionDenied),
        "a key is limited to its scopes even when its owner holds more"
    );
    assert_eq!(
        fixture
            .authorize_key("not-an-api-key", "iam.audit:read")
            .await,
        Some(ErrorCode::TokenInvalid)
    );

    let member = enrolled(
        &fixture.sdk,
        &fixture.clock,
        fixture.realm_id,
        "iam-key-member@example.com",
    )
    .await?;
    let impersonation = iam
        .create_api_key(
            fixture.proof(&fixture.admin)?,
            PrincipalId::User(member.user_id),
            "impersonation",
            vec![audit_read()?],
            None,
        )
        .await;
    assert_eq!(
        code(impersonation),
        Some(ErrorCode::PermissionDenied),
        "not even the realm owner mints a key for another person"
    );

    for (case, name, scopes, ttl) in [
        ("no scopes", "admin-cli", vec![], None),
        (
            "zero lifetime",
            "admin-cli",
            vec![audit_read()?],
            Some(Duration::zero()),
        ),
        (
            "over a year",
            "admin-cli",
            vec![audit_read()?],
            Some(Duration::days(366)),
        ),
        ("blank name", "  ", vec![audit_read()?], None),
    ] {
        let refused = iam
            .create_api_key(fixture.proof(&fixture.admin)?, owner, name, scopes, ttl)
            .await;
        assert_eq!(code(refused), Some(ErrorCode::InvalidInput), "{case}");
    }

    for grace in [Duration::seconds(-1), Duration::hours(25)] {
        let refused = iam
            .rotate_api_key(fixture.proof(&fixture.admin)?, issued.key.id(), grace, None)
            .await;
        assert_eq!(
            code(refused),
            Some(ErrorCode::InvalidInput),
            "grace {grace}"
        );
    }
    assert!(
        iam.revoke_api_key(fixture.proof(&fixture.admin)?, issued.key.id())
            .await?
    );
    let revived = iam
        .rotate_api_key(
            fixture.proof(&fixture.admin)?,
            issued.key.id(),
            Duration::zero(),
            None,
        )
        .await;
    assert_eq!(
        code(revived),
        Some(ErrorCode::InvalidCredentials),
        "rotation never revives a revoked key"
    );
    assert!(
        fixture
            .authorize_key(&raw_key, "iam.audit:read")
            .await
            .is_some()
    );
    let listed = iam
        .list_api_keys(fixture.proof(&fixture.admin)?, owner)
        .await?;
    assert_eq!(listed.len(), 1, "refused requests persisted no key");
    assert!(listed[0].revoked_at().is_some());
    Ok(())
}

#[tokio::test]
async fn iam_step_up_refuses_replayed_or_unknown_second_factors() -> Result<(), AuthError> {
    let fixture = Fixture::new().await?;
    let iam = fixture.sdk.iam();
    let admin = &fixture.admin;
    fixture.clock.advance(Duration::seconds(30))?;
    let totp = test_totp(&admin.totp_seed, fixture.clock.now().timestamp())?;
    let with = |second_factor| {
        step_up(
            fixture.realm_id,
            &admin.access_token,
            PASSWORD,
            second_factor,
        )
    };

    iam.list_roles(with(SecondFactorProof::Totp(SecretString::new(&totp))))
        .await?;
    assert_eq!(
        code(
            iam.list_roles(with(SecondFactorProof::Totp(SecretString::new(&totp))))
                .await
        ),
        Some(ErrorCode::SecondFactorInvalid),
        "a TOTP code proves one step-up only"
    );
    assert_eq!(
        code(
            iam.list_roles(with(SecondFactorProof::RecoveryCode(SecretString::new(
                "ABCD-EFGH-JKMN-PQRS"
            ))))
            .await
        ),
        Some(ErrorCode::SecondFactorInvalid),
        "an unknown recovery code is refused"
    );

    // Wrong passwords lock the step-up before any second factor is checked.
    let mut outcomes = Vec::new();
    for _ in 0..8 {
        fixture.clock.advance(Duration::seconds(1))?;
        let attempt = step_up(
            fixture.realm_id,
            &admin.access_token,
            "not the account password",
            SecondFactorProof::Totp(SecretString::new("000000")),
        );
        outcomes.push(code(iam.list_roles(attempt).await));
    }
    assert_eq!(outcomes.first(), Some(&Some(ErrorCode::InvalidCredentials)));
    assert_eq!(outcomes.last(), Some(&Some(ErrorCode::RateLimited)));
    assert_eq!(
        code(iam.list_roles(fixture.proof(admin)?).await),
        Some(ErrorCode::RateLimited),
        "the lock holds even for a correct proof"
    );
    Ok(())
}

#[tokio::test]
async fn iam_step_up_needs_a_verified_account_with_a_second_factor() -> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 8, 13, 0, 0)
            .single()
            .ok_or_else(AuthError::storage_unavailable)?,
    ));
    let sdk = sdk_with(
        clock,
        AuthConfig {
            require_verified_email: false,
            ..AuthConfig::default()
        },
    )?;
    let realm_id = RealmId::new();

    let unverified = password_session(&sdk, realm_id, "iam-unverified@example.com", false).await?;
    let refused = sdk
        .iam()
        .bootstrap_realm(step_up(
            realm_id,
            &unverified,
            PASSWORD,
            SecondFactorProof::Totp(SecretString::new("123456")),
        ))
        .await;
    assert_eq!(code(refused), Some(ErrorCode::AccountUnverified));

    let without_mfa = password_session(&sdk, realm_id, "iam-no-mfa@example.com", true).await?;
    let refused = sdk
        .iam()
        .bootstrap_realm(step_up(
            realm_id,
            &without_mfa,
            PASSWORD,
            SecondFactorProof::Totp(SecretString::new("123456")),
        ))
        .await;
    assert_eq!(code(refused), Some(ErrorCode::MfaNotEnrolled));
    Ok(())
}
