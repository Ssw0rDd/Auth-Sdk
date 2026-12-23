//! The session presets of `AuthConfig::with_session_preset`: what the NIST
//! levels cap (idle time, absolute lifetime, remember-me) and what a bad time
//! says at construction.

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::Clock as _;
use sdk_auth_core::{
    AuthConfig, AuthService, Authentication, LoginOutcome, LoginRequest, RefreshRequest,
    RegisterRequest, SessionOverrides, SessionPreset,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};

const PASSWORD: &str = "correct horse battery staple";

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn service(clock: &Arc<ManualClock>, config: AuthConfig) -> Result<AuthService, AuthError> {
    let vault = XChaCha20Vault::new(
        "presets-v1",
        vec![VaultKey::new(
            "presets-v1",
            SecretBytes::new(vec![9_u8; 32]),
        )?],
    )?;
    AuthService::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(vault))
        .clock(Arc::clone(clock) as Arc<dyn sdk_auth_core::Clock>)
        .config(config)
        .build()
}

fn preset(preset: SessionPreset) -> AuthConfig {
    AuthConfig::default().with_session_preset(preset)
}

async fn account(service: &AuthService, realm_id: RealmId) -> Result<(), AuthError> {
    let registration = service
        .register(RegisterRequest {
            realm_id,
            email: "preset@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    service
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await
}

async fn login(
    service: &AuthService,
    realm_id: RealmId,
    remember_me: bool,
) -> Result<Authentication, AuthError> {
    match service
        .login(LoginRequest {
            realm_id,
            email: "preset@example.com".to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?
    {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(AuthError::invalid_credentials()),
    }
}

async fn refresh(
    service: &AuthService,
    realm_id: RealmId,
    session: &Authentication,
) -> Result<Authentication, ErrorCode> {
    service
        .refresh(RefreshRequest {
            realm_id,
            refresh_token: SecretString::new(session.tokens.refresh_token.expose_secret()),
        })
        .await
        .map_err(|error| error.code())
}

fn access(session: &Authentication) -> SecretString {
    SecretString::new(session.tokens.access_token.expose_secret())
}

#[tokio::test]
async fn s1_an_aal2_session_idle_for_31_minutes_neither_authenticates_nor_refreshes()
-> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(&clock, preset(SessionPreset::Aal2))?;
    let realm = RealmId::new();
    account(&service, realm).await?;
    let first = login(&service, realm, false).await?;
    // Use at 29 minutes keeps it alive (the access token lasts 10, so refresh).
    clock.advance(Duration::minutes(29))?;
    let first = refresh(&service, realm, &first)
        .await
        .map_err(|code| AuthError::new(code, "refresh within the idle time failed", false))?;
    service.validate_access(realm, &access(&first)).await?;
    clock.advance(Duration::minutes(31))?;
    assert_eq!(
        service
            .validate_access(realm, &access(&first))
            .await
            .map_err(|e| e.code())
            .err(),
        Some(ErrorCode::TokenInvalid)
    );
    assert_eq!(
        refresh(&service, realm, &first).await.err(),
        Some(ErrorCode::TokenExpired),
        "the refresh token is still within its life, but the session is idle"
    );
    Ok(())
}

#[tokio::test]
async fn s2_an_aal2_session_in_use_every_nine_minutes_still_ends_at_twelve_hours()
-> Result<(), AuthError> {
    let t0 = start()?;
    let clock = Arc::new(ManualClock::new(t0));
    let service = service(&clock, preset(SessionPreset::Aal2))?;
    let realm = RealmId::new();
    account(&service, realm).await?;
    let mut current = login(&service, realm, false).await?;
    let ends = t0 + Duration::hours(12);
    assert_eq!(current.tokens.session_expires_at, ends);
    while clock.now() + Duration::minutes(9) < ends {
        clock.advance(Duration::minutes(9))?;
        current = refresh(&service, realm, &current)
            .await
            .map_err(|code| AuthError::new(code, "refresh within the session failed", false))?;
        assert!(current.tokens.access_expires_at <= ends);
        assert_eq!(
            current.tokens.session_expires_at, ends,
            "the cap never moves"
        );
    }
    clock.advance(Duration::minutes(10))?;
    assert!(clock.now() > ends);
    assert_eq!(
        service
            .validate_access(realm, &access(&current))
            .await
            .map_err(|e| e.code())
            .err(),
        Some(ErrorCode::TokenInvalid)
    );
    assert!(refresh(&service, realm, &current).await.is_err());
    Ok(())
}

#[tokio::test]
async fn s3_a_burst_writes_last_seen_once_per_touch_and_idle_counts_from_it()
-> Result<(), AuthError> {
    let t0 = start()?;
    let clock = Arc::new(ManualClock::new(t0));
    let service = service(&clock, preset(SessionPreset::Aal2))?;
    let realm = RealmId::new();
    account(&service, realm).await?;
    let first = login(&service, realm, false).await?;
    clock.advance(Duration::seconds(61))?;
    let touched = t0 + Duration::seconds(61);
    for _ in 0..1000 {
        let seen = service.validate_access(realm, &access(&first)).await?;
        assert_eq!(seen.session.last_seen_at, touched);
    }
    clock.advance(Duration::seconds(30))?;
    let seen = service.validate_access(realm, &access(&first)).await?;
    assert_eq!(
        seen.session.last_seen_at, touched,
        "inside the touch interval"
    );
    // 30 minutes after the last write, not after the last request.
    clock.advance(Duration::minutes(30))?;
    assert!(
        service
            .validate_access(realm, &access(&first))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn s4_aal2_and_aal3_ignore_remember_me_and_aal1_honours_it() -> Result<(), AuthError> {
    for (level, remembered) in [
        (SessionPreset::Aal2, false),
        (SessionPreset::Aal3, false),
        (SessionPreset::Aal1, true),
    ] {
        let clock = Arc::new(ManualClock::new(start()?));
        let service = service(&clock, preset(level))?;
        assert_eq!(service.remember_me_available(), remembered, "{level:?}");
        let realm = RealmId::new();
        account(&service, realm).await?;
        let plain = login(&service, realm, false).await?;
        let asked = login(&service, realm, true).await?;
        assert_eq!(
            asked.tokens.session_expires_at == plain.tokens.session_expires_at,
            !remembered,
            "{level:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn s6_refreshing_an_idle_session_is_no_reuse_and_ends_no_other_session()
-> Result<(), AuthError> {
    let clock = Arc::new(ManualClock::new(start()?));
    let service = service(&clock, preset(SessionPreset::Aal2))?;
    let realm = RealmId::new();
    account(&service, realm).await?;
    let idle = login(&service, realm, false).await?;
    clock.advance(Duration::minutes(20))?;
    let busy = login(&service, realm, false).await?;
    clock.advance(Duration::minutes(15))?;
    // `idle` has been quiet for 35 minutes, `busy` for 15.
    assert_eq!(
        refresh(&service, realm, &idle).await.err(),
        Some(ErrorCode::TokenExpired)
    );
    // The same stale token again: still just expired, never the reuse path.
    assert_eq!(
        refresh(&service, realm, &idle).await.err(),
        Some(ErrorCode::TokenExpired)
    );
    let renewed = refresh(&service, realm, &busy)
        .await
        .map_err(|code| AuthError::new(code, "the active session was ended", false))?;
    service.validate_access(realm, &access(&renewed)).await?;
    Ok(())
}

#[test]
fn s5_a_time_outside_the_preset_names_the_variable_and_never_the_value() {
    let seconds = |value: i64| Some(Duration::seconds(value));
    let cases = [
        (
            SessionPreset::Aal2,
            SessionOverrides {
                session_ttl: seconds(86_401),
                ..SessionOverrides::default()
            },
            "SDK_AUTH_SESSION_TTL_SECONDS",
        ),
        (
            SessionPreset::Aal2,
            SessionOverrides {
                remember_me_ttl: seconds(43_200),
                ..SessionOverrides::default()
            },
            "SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS",
        ),
        (
            SessionPreset::Aal3,
            SessionOverrides {
                idle_timeout: Some(seconds(901)),
                ..SessionOverrides::default()
            },
            "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS",
        ),
        (
            SessionPreset::Aal1,
            SessionOverrides {
                idle_timeout: Some(None),
                ..SessionOverrides::default()
            },
            "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS",
        ),
        (
            SessionPreset::Aal3,
            SessionOverrides {
                access_token_ttl: seconds(301),
                ..SessionOverrides::default()
            },
            "SDK_AUTH_SESSION_ACCESS_TTL_SECONDS",
        ),
    ];
    for (level, overrides, name) in cases {
        let error = AuthConfig::default()
            .with_session(level, overrides)
            .err()
            .map(|error| (error.code(), error.to_string()));
        let (code, message) = error.unwrap_or((ErrorCode::Internal, String::new()));
        assert_eq!(code, ErrorCode::Misconfigured, "{name}");
        assert!(message.contains(name), "{name}: {message}");
        for digits in ["86401", "43200", "901", "301"] {
            assert!(!message.contains(digits), "{name}: {message}");
        }
    }
    // The edges and the 0.9 setting pass.
    let edges = AuthConfig::default().with_session(
        SessionPreset::Aal2,
        SessionOverrides {
            session_ttl: seconds(86_400),
            idle_timeout: Some(seconds(3_600)),
            ..SessionOverrides::default()
        },
    );
    assert!(edges.is_ok());
    let nine = AuthConfig::default().with_session(
        SessionPreset::Custom,
        SessionOverrides {
            idle_timeout: Some(None),
            ..SessionOverrides::default()
        },
    );
    assert!(nine.is_ok_and(|config| config.session_idle_timeout.is_none()));
}
