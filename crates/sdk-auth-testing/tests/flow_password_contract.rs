//! A password-only session and its final Flow CAS must share one commit.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{Duration, Utc};
use sdk_auth_core::{
    AccessTokenRecord, AuthFlow, AuthFlowIntent, AuthFlowMutation, AuthFlowStatus, AuthFlowStep,
    AuthFlowStepKind, AuthFlowStore, AuthService, AuthStore, BeginTotpEnrollmentRequest,
    CompleteLoginRequest, CompleteMfaLogin, ConfirmTotpEnrollmentRequest, CreateSession,
    FlowBoundMfaCompletion, FlowBoundPasswordChallenge, FlowBoundPasswordLogin,
    FlowReceiptOperation, LoginOutcome, LoginRequest, MfaChallengeLookup, MfaCompletionOutcome,
    MfaFlowBinding, MutateAuthFlow, PasswordLoginGuard, PrimaryAuthMethod, RefreshRequest,
    RegisterRequest, SecondFactorMethod, SecondFactorProof, StoredMfaLoginChallenge,
    VerifiedMfaProof,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault, digest_token_text,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::{SqliteAuthStore, SqliteMigrator};
use sdk_auth_types::{
    AuditRecord, AuthEventKind, AuthenticationMethod, DeviceContext, RealmId, SecretBytes,
    SecretString, Session, SessionId, TokenFamilyId,
};

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

fn service<S>(store: Arc<S>) -> Result<AuthService, AuthError>
where
    S: AuthStore + AuthFlowStore + 'static,
{
    AuthService::builder()
        .store(store)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "flow-contract",
            vec![VaultKey::new(
                "flow-contract",
                SecretBytes::new(vec![0x51; 32]),
            )?],
        )?))
        .build()
}

pub async fn exercise<S>(store: Arc<S>, peer_store: Arc<S>) -> Result<(), AuthError>
where
    S: AuthStore + AuthFlowStore + 'static,
{
    let auth = service(store.clone())?;
    let peer_auth = service(peer_store)?;
    let realm_id = RealmId::new();
    let registration = auth
        .register(RegisterRequest {
            realm_id,
            email: "flow-password@example.test".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    auth.verify_email(
        realm_id,
        &SecretString::new(registration.verification.token.expose_secret()),
    )
    .await?;
    let stored = store
        .find_password_user_by_email(realm_id, "flow-password@example.test")
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let now = Utc::now();
    let flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(flow.clone()).await?;
    let access_token = SecretString::new("flow-password-access-token-1");
    let session = CreateSession {
        session: Session {
            realm_id,
            id: SessionId::new(),
            user_id: registration.user.id,
            device: DeviceContext::default(),
            authentication_method: AuthenticationMethod::Password,
            second_factor_verified_at: None,
            created_at: now + Duration::seconds(1),
            last_seen_at: now + Duration::seconds(1),
            expires_at: now + Duration::hours(1),
            revoked_at: None,
        },
        family_id: TokenFamilyId::new(),
        access: AccessTokenRecord {
            digest: digest_token_text(&access_token),
            expires_at: now + Duration::minutes(10),
        },
        refresh_digest: digest_token_text(&SecretString::new("flow-password-refresh-token-1")),
        audit: AuditRecord::succeeded_user_action(
            realm_id,
            registration.user.id,
            AuthEventKind::LoginSucceeded,
            now + Duration::seconds(1),
        )
        .published(),
        new_device: None,
    };
    let command = FlowBoundPasswordLogin {
        guard: PasswordLoginGuard {
            realm_id,
            user_id: registration.user.id,
            revision: stored.revision,
            expected_factor_id: None,
        },
        session: session.clone(),
        flow: MutateAuthFlow {
            realm_id,
            flow_id: flow.id(),
            expected_revision: 0,
            mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
            now: now + Duration::seconds(1),
        },
        receipt: None,
    };
    let (first, second) = tokio::join!(
        store.commit_flow_password_login(command.clone()),
        store.commit_flow_password_login(command.clone()),
    );
    let outcomes = [first, second];
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| outcome
                .as_ref()
                .is_err_and(|error| error.code() == ErrorCode::Conflict))
            .count(),
        1
    );
    let completed = outcomes
        .into_iter()
        .find_map(Result::ok)
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(completed.status(), AuthFlowStatus::Completed);
    assert_eq!(completed.revision(), 1);
    assert!(
        store
            .authenticate_access(
                realm_id,
                digest_token_text(&access_token),
                sdk_auth_core::SessionCheck::at(now + Duration::seconds(2))
            )
            .await?
            .is_some()
    );
    assert!(matches!(
        store
            .commit_flow_password_login(command.clone())
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));

    // A session insert failure must roll back the Flow transition too.
    let fresh = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(fresh.clone()).await?;
    let mut duplicate_session = command;
    duplicate_session.flow.flow_id = fresh.id();
    assert!(duplicate_session.validate().is_ok());
    assert!(
        store
            .commit_flow_password_login(duplicate_session)
            .await
            .is_err()
    );
    assert_eq!(
        store
            .find_auth_flow(realm_id, fresh.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .status(),
        AuthFlowStatus::Pending
    );

    // The application service uses the same atomic port after real password
    // verification; it never advances a Flow by a separate call.
    let service_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(service_flow.clone()).await?;
    let outcome = auth
        .login_in_flow(
            LoginRequest {
                realm_id,
                email: "flow-password@example.test".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            },
            service_flow.id(),
            0,
        )
        .await?;
    let active = match outcome {
        LoginOutcome::Authenticated(authentication) => *authentication,
        _ => return Err(AuthError::storage_unavailable()),
    };
    assert_eq!(
        store
            .find_auth_flow(realm_id, service_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .status(),
        AuthFlowStatus::Completed
    );

    let retry_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(retry_flow.clone()).await?;
    let retry_key = SecretString::new("password-flow-retry-key-with-32-plus-random-bytes");
    let login_request = |password: &str| LoginRequest {
        realm_id,
        email: "flow-password@example.test".to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    };
    let first = auth
        .login_in_flow_idempotent(
            login_request("correct horse battery staple"),
            retry_flow.id(),
            0,
            &retry_key,
        )
        .await?;
    let LoginOutcome::Authenticated(first) = first else {
        return Err(AuthError::storage_unavailable());
    };
    let first_session_id = first.session.id;
    let first_access = first.tokens.access_token.expose_secret().to_owned();
    let first_refresh = first.tokens.refresh_token.expose_secret().to_owned();
    drop(first);
    let replay = peer_auth
        .login_in_flow_idempotent(
            login_request("correct horse battery staple"),
            retry_flow.id(),
            0,
            &retry_key,
        )
        .await?;
    let LoginOutcome::Authenticated(replay) = replay else {
        return Err(AuthError::storage_unavailable());
    };
    assert_eq!(replay.session.id, first_session_id);
    assert_eq!(replay.tokens.access_token.expose_secret(), first_access);
    assert_eq!(replay.tokens.refresh_token.expose_secret(), first_refresh);
    assert!(matches!(
        auth.login_in_flow_idempotent(
            login_request("wrong password"),
            retry_flow.id(),
            0,
            &retry_key,
        )
        .await
        .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));
    assert!(matches!(
        auth.login_in_flow_idempotent(
            login_request("correct horse battery staple"),
            retry_flow.id(),
            0,
            &SecretString::new("another-password-flow-retry-key-with-32-bytes"),
        )
        .await
        .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));
    let rotated = auth
        .refresh(RefreshRequest {
            realm_id,
            refresh_token: SecretString::new(first_refresh),
        })
        .await?;
    assert!(matches!(
        peer_auth
            .login_in_flow_idempotent(
                login_request("correct horse battery staple"),
                retry_flow.id(),
                0,
                &retry_key,
            )
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    ));
    auth.refresh(RefreshRequest {
        realm_id,
        refresh_token: SecretString::new(rotated.tokens.refresh_token.expose_secret()),
    })
    .await?;
    auth.logout(realm_id, &SecretString::new(first_access.clone()))
        .await?;
    assert!(matches!(
        auth.login_in_flow_idempotent(
            login_request("correct horse battery staple"),
            retry_flow.id(),
            0,
            &retry_key,
        )
        .await
        .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    ));

    let simultaneous_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(simultaneous_flow.clone()).await?;
    let simultaneous_key = SecretString::new("simultaneous-password-retry-key-with-32-bytes");
    let (left, right) = tokio::join!(
        auth.login_in_flow_idempotent(
            login_request("correct horse battery staple"),
            simultaneous_flow.id(),
            0,
            &simultaneous_key,
        ),
        peer_auth.login_in_flow_idempotent(
            login_request("correct horse battery staple"),
            simultaneous_flow.id(),
            0,
            &simultaneous_key,
        ),
    );
    let (LoginOutcome::Authenticated(left), LoginOutcome::Authenticated(right)) = (left?, right?)
    else {
        return Err(AuthError::storage_unavailable());
    };
    assert_eq!(left.session.id, right.session.id);
    assert_eq!(
        left.tokens.access_token.expose_secret(),
        right.tokens.access_token.expose_secret()
    );
    assert_eq!(
        left.tokens.refresh_token.expose_secret(),
        right.tokens.refresh_token.expose_secret()
    );

    let rejected_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(rejected_flow.clone()).await?;
    assert!(matches!(
        auth.login_in_flow(
            LoginRequest {
                realm_id,
                email: "flow-password@example.test".to_owned(),
                password: SecretString::new("wrong password"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            },
            rejected_flow.id(),
            0,
        )
        .await
        .map_err(|error| error.code()),
        Err(ErrorCode::InvalidCredentials)
    ));
    assert_eq!(
        store
            .find_auth_flow(realm_id, rejected_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .status(),
        AuthFlowStatus::Pending
    );

    let enrollment = auth
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(active.tokens.access_token.expose_secret()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "SDK Auth Flow Contract".to_owned(),
        })
        .await?;
    let code = test_totp(
        enrollment.base32_secret.expose_secret(),
        Utc::now().timestamp(),
    )?;
    let activation = auth
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(active.tokens.access_token.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(code.clone()),
            trust_current_device: false,
        })
        .await?;
    let recovery_code = activation
        .recovery_codes
        .first()
        .ok_or_else(AuthError::storage_unavailable)?
        .expose_secret()
        .to_owned();
    let retry_recovery_code = activation
        .recovery_codes
        .get(1)
        .ok_or_else(AuthError::storage_unavailable)?
        .expose_secret()
        .to_owned();
    let factor = store
        .find_totp_factor(realm_id, registration.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let current_counter =
        u64::try_from(Utc::now().timestamp()).map_err(|_| AuthError::crypto_failure())? / 30;
    let fresh_counter =
        current_counter.max(factor.last_accepted_counter.unwrap_or(0).saturating_add(1));
    let login_code = test_totp(
        enrollment.base32_secret.expose_secret(),
        i64::try_from(fresh_counter.saturating_mul(30)).map_err(|_| AuthError::crypto_failure())?,
    )?;

    let retry_mfa_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::Totp],
            },
        ],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(retry_mfa_flow.clone()).await?;
    let sessions_before_mfa = auth
        .list_sessions(
            realm_id,
            &SecretString::new(active.tokens.access_token.expose_secret()),
        )
        .await?
        .len();
    let retry_mfa_key = SecretString::new("mfa-primary-retry-key-with-32-plus-random-bytes");
    let retry_mfa_request = |password: &str| LoginRequest {
        realm_id,
        email: "flow-password@example.test".to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    };
    let first_mfa = auth
        .login_in_flow_idempotent(
            retry_mfa_request("correct horse battery staple"),
            retry_mfa_flow.id(),
            0,
            &retry_mfa_key,
        )
        .await?;
    let LoginOutcome::SecondFactorRequired(first_mfa) = first_mfa else {
        return Err(AuthError::storage_unavailable());
    };
    let first_mfa_token = first_mfa.token.expose_secret().to_owned();
    let replay_mfa = peer_auth
        .login_in_flow_idempotent(
            retry_mfa_request("correct horse battery staple"),
            retry_mfa_flow.id(),
            0,
            &retry_mfa_key,
        )
        .await?;
    let LoginOutcome::SecondFactorRequired(replay_mfa) = replay_mfa else {
        return Err(AuthError::storage_unavailable());
    };
    assert_eq!(replay_mfa.token.expose_secret(), first_mfa_token);
    assert_eq!(replay_mfa.methods, vec![SecondFactorMethod::Totp]);
    assert_eq!(
        store
            .find_auth_flow(realm_id, retry_mfa_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .revision(),
        1
    );
    // A pending mandatory step never produces a session, so there is no
    // "session with pending tasks" state to gate: the password proof and its
    // replay left the session count untouched.
    assert_eq!(
        auth.list_sessions(
            realm_id,
            &SecretString::new(active.tokens.access_token.expose_secret()),
        )
        .await?
        .len(),
        sessions_before_mfa
    );
    assert!(matches!(
        auth.login_in_flow_idempotent(
            retry_mfa_request("wrong password"),
            retry_mfa_flow.id(),
            0,
            &retry_mfa_key,
        )
        .await
        .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));
    // The service advanced this Flow on the real clock, so a cancel stamped
    // from the fixed `now` would predate it by more than `MAX_CLOCK_SKEW`
    // (refused as a clock behind) once the steps above take that long, as
    // they do under load.
    store
        .mutate_auth_flow(MutateAuthFlow {
            realm_id,
            flow_id: retry_mfa_flow.id(),
            expected_revision: 1,
            mutation: AuthFlowMutation::Cancel,
            now: Utc::now(),
        })
        .await?;
    assert!(matches!(
        auth.login_in_flow_idempotent(
            retry_mfa_request("correct horse battery staple"),
            retry_mfa_flow.id(),
            0,
            &retry_mfa_key,
        )
        .await
        .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    ));

    let unavailable_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::Totp],
            },
        ],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(unavailable_flow.clone()).await?;
    let pending = auth
        .login_in_flow(
            LoginRequest {
                realm_id,
                email: "flow-password@example.test".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            },
            unavailable_flow.id(),
            0,
        )
        .await?;
    let challenge = match pending {
        LoginOutcome::SecondFactorRequired(challenge) => challenge,
        _ => return Err(AuthError::storage_unavailable()),
    };
    assert_eq!(
        store
            .find_auth_flow(realm_id, unavailable_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .revision(),
        1
    );
    // A legacy login for the same user may replace its own pending challenge,
    // but it must not erase a separate Flow-bound attempt.
    assert!(matches!(
        auth.login(LoginRequest {
            realm_id,
            email: "flow-password@example.test".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            remember_me: false,
            trusted_device_token: None,
            device: DeviceContext::default(),
            device_token: None,
        })
        .await?,
        LoginOutcome::SecondFactorRequired(_)
    ));
    assert!(matches!(
        store
            .load_mfa_login_challenge(
                realm_id,
                digest_token_text(&SecretString::new(challenge.token.expose_secret())),
                Utc::now(),
            )
            .await?,
        MfaChallengeLookup::Active { .. }
    ));
    let completion = || CompleteLoginRequest {
        realm_id,
        challenge_token: SecretString::new(challenge.token.expose_secret()),
        proof: SecondFactorProof::Totp(SecretString::new(login_code.clone())),
        trust_device: false,
    };
    assert!(matches!(
        auth.complete_login_in_flow(completion(), sdk_auth_types::AuthFlowId::new(), 1)
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::SecondFactorInvalid)
    ));
    assert!(matches!(
        auth.complete_login(completion())
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::SecondFactorInvalid)
    ));
    let (first, second) = tokio::join!(
        auth.complete_login_in_flow(completion(), unavailable_flow.id(), 1),
        auth.complete_login_in_flow(completion(), unavailable_flow.id(), 1),
    );
    assert_eq!(
        [first.is_ok(), second.is_ok()]
            .iter()
            .filter(|ok| **ok)
            .count(),
        1
    );
    assert_eq!(
        store
            .find_auth_flow(realm_id, unavailable_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .status(),
        AuthFlowStatus::Completed
    );

    let recovery_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::RecoveryCode],
            },
        ],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(recovery_flow.clone()).await?;
    let pending = auth
        .login_in_flow(
            LoginRequest {
                realm_id,
                email: "flow-password@example.test".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            },
            recovery_flow.id(),
            0,
        )
        .await?;
    let recovery_challenge = match pending {
        LoginOutcome::SecondFactorRequired(challenge) => challenge,
        _ => return Err(AuthError::storage_unavailable()),
    };
    assert_eq!(
        recovery_challenge.methods,
        vec![SecondFactorMethod::RecoveryCode]
    );
    let recovery_request = || CompleteLoginRequest {
        realm_id,
        challenge_token: SecretString::new(recovery_challenge.token.expose_secret()),
        proof: SecondFactorProof::RecoveryCode(SecretString::new(recovery_code.clone())),
        trust_device: true,
    };
    let recovered = auth
        .complete_login_in_flow(recovery_request(), recovery_flow.id(), 1)
        .await?;
    assert_eq!(
        recovered.session.authentication_method,
        AuthenticationMethod::PasswordRecoveryCode
    );
    assert!(recovered.trusted_device_grant.is_some());
    assert_eq!(
        store
            .find_auth_flow(realm_id, recovery_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .status(),
        AuthFlowStatus::Completed
    );
    assert!(
        auth.complete_login_in_flow(recovery_request(), recovery_flow.id(), 1)
            .await
            .is_err()
    );

    let retry_completion_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::RecoveryCode],
            },
        ],
        now,
        now + Duration::minutes(5),
    )?;
    store
        .create_auth_flow(retry_completion_flow.clone())
        .await?;
    let pending = auth
        .login_in_flow_idempotent(
            retry_mfa_request("correct horse battery staple"),
            retry_completion_flow.id(),
            0,
            &SecretString::new("retry-recovery-primary-key-with-32-bytes"),
        )
        .await?;
    let LoginOutcome::SecondFactorRequired(retry_challenge) = pending else {
        return Err(AuthError::storage_unavailable());
    };
    let completion_key = SecretString::new("retry-recovery-completion-key-with-32-bytes");
    let retry_completion = |code: &str| CompleteLoginRequest {
        realm_id,
        challenge_token: SecretString::new(retry_challenge.token.expose_secret()),
        proof: SecondFactorProof::RecoveryCode(SecretString::new(code)),
        trust_device: false,
    };
    let (first_completion, concurrent_completion) = tokio::join!(
        auth.complete_login_in_flow_idempotent(
            retry_completion(&retry_recovery_code),
            retry_completion_flow.id(),
            1,
            &completion_key,
        ),
        peer_auth.complete_login_in_flow_idempotent(
            retry_completion(&retry_recovery_code),
            retry_completion_flow.id(),
            1,
            &completion_key,
        ),
    );
    let first_completion = first_completion?;
    let concurrent_completion = concurrent_completion?;
    assert_eq!(
        concurrent_completion.session.id,
        first_completion.session.id
    );
    assert_eq!(
        concurrent_completion.tokens.access_token.expose_secret(),
        first_completion.tokens.access_token.expose_secret()
    );
    let first_completion_session = first_completion.session.id;
    let first_completion_access = first_completion
        .tokens
        .access_token
        .expose_secret()
        .to_owned();
    let first_completion_refresh = first_completion
        .tokens
        .refresh_token
        .expose_secret()
        .to_owned();
    drop(first_completion);
    let replay_completion = peer_auth
        .complete_login_in_flow_idempotent(
            retry_completion(&retry_recovery_code),
            retry_completion_flow.id(),
            1,
            &completion_key,
        )
        .await?;
    assert_eq!(replay_completion.session.id, first_completion_session);
    assert_eq!(
        replay_completion.tokens.access_token.expose_secret(),
        first_completion_access
    );
    assert_eq!(
        replay_completion.tokens.refresh_token.expose_secret(),
        first_completion_refresh
    );
    assert!(matches!(
        auth.complete_login_in_flow_idempotent(
            retry_completion("different-recovery-proof"),
            retry_completion_flow.id(),
            1,
            &completion_key,
        )
        .await
        .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));
    auth.logout(realm_id, &SecretString::new(first_completion_access))
        .await?;
    assert!(matches!(
        auth.complete_login_in_flow_idempotent(
            retry_completion(&retry_recovery_code),
            retry_completion_flow.id(),
            1,
            &completion_key,
        )
        .await
        .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    ));

    // A legacy completion must never turn a Flow-bound challenge into a
    // session while leaving the Flow pending.
    let mfa_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::Totp],
            },
        ],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(mfa_flow.clone()).await?;
    let challenge_token = SecretString::new("flow-bound-mfa-challenge-token");
    let bound = FlowBoundPasswordChallenge {
        guard: PasswordLoginGuard {
            realm_id,
            user_id: registration.user.id,
            revision: stored.revision,
            expected_factor_id: Some(factor.id),
        },
        challenge: StoredMfaLoginChallenge {
            digest: digest_token_text(&challenge_token),
            realm_id,
            user_id: registration.user.id,
            device: DeviceContext::default(),
            remember_me: false,
            attempts: 0,
            max_attempts: 5,
            expires_at: now + Duration::minutes(5),
            created_at: now + Duration::seconds(1),
            flow_binding: Some(MfaFlowBinding {
                flow_id: mfa_flow.id(),
                expected_revision: 1,
            }),
        },
        flow: MutateAuthFlow {
            realm_id,
            flow_id: mfa_flow.id(),
            expected_revision: 0,
            mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
            now: now + Duration::seconds(1),
        },
        appended_second_factor: None,
        receipt: None,
    };
    assert_eq!(
        store
            .commit_flow_password_challenge(bound.clone())
            .await?
            .revision(),
        1
    );
    assert!(matches!(
        store
            .commit_flow_password_challenge(bound)
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));
    let lookup = store
        .load_mfa_login_challenge(
            realm_id,
            digest_token_text(&challenge_token),
            now + Duration::seconds(2),
        )
        .await?;
    assert!(
        matches!(lookup, MfaChallengeLookup::Active { challenge, .. }
        if challenge.flow_binding == Some(MfaFlowBinding { flow_id: mfa_flow.id(), expected_revision: 1 }))
    );
    let legacy_completion = CompleteMfaLogin {
        challenge_digest: digest_token_text(&challenge_token),
        proof: VerifiedMfaProof::RecoveryCode(digest_token_text(&SecretString::new("unused"))),
        session,
        trusted_device: None,
        events: Vec::new(),
        now: now + Duration::seconds(2),
    };
    for _ in 0..2 {
        assert!(matches!(
            store.complete_mfa_login(legacy_completion.clone()).await?,
            MfaCompletionOutcome::Invalid
        ));
    }
    assert!(matches!(
        store
            .load_mfa_login_challenge(
                realm_id,
                digest_token_text(&challenge_token),
                now + Duration::seconds(2),
            )
            .await?,
        MfaChallengeLookup::Active { .. }
    ));
    assert_eq!(
        store
            .find_auth_flow(realm_id, mfa_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .revision(),
        1
    );
    // A collision after proof validation must roll back counter, challenge and
    // Flow together. Reuse the earlier session ID to force the insert failure.
    let final_now = now + Duration::seconds(2);
    let mut failing_session = legacy_completion.session.clone();
    failing_session.session.authentication_method = AuthenticationMethod::PasswordTotp;
    failing_session.session.second_factor_verified_at = Some(final_now);
    failing_session.session.created_at = final_now;
    failing_session.session.last_seen_at = final_now;
    failing_session.audit = AuditRecord::succeeded_user_action(
        realm_id,
        registration.user.id,
        AuthEventKind::LoginSucceeded,
        final_now,
    )
    .published();
    let final_command = FlowBoundMfaCompletion {
        completion: CompleteMfaLogin {
            challenge_digest: digest_token_text(&challenge_token),
            proof: VerifiedMfaProof::Totp {
                factor_id: factor.id,
                counter: fresh_counter + 1,
            },
            session: failing_session,
            trusted_device: None,
            events: Vec::new(),
            now: final_now,
        },
        flow: MutateAuthFlow {
            realm_id,
            flow_id: mfa_flow.id(),
            expected_revision: 1,
            mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifySecondFactor),
            now: final_now,
        },
        receipt: None,
    };
    assert!(
        store
            .complete_flow_mfa_login(final_command.clone())
            .await
            .is_err()
    );
    assert_eq!(
        store
            .find_auth_flow(realm_id, mfa_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .revision(),
        1
    );
    assert!(matches!(store.load_mfa_login_challenge(
        realm_id, digest_token_text(&challenge_token), final_now,
    ).await?, MfaChallengeLookup::Active { factor, .. }
        if factor.last_accepted_counter == Some(fresh_counter)));

    let mut retry = final_command;
    retry.completion.session.session.id = SessionId::new();
    retry.completion.session.access.digest =
        digest_token_text(&SecretString::new("flow-mfa-retry-access"));
    retry.completion.session.refresh_digest =
        digest_token_text(&SecretString::new("flow-mfa-retry-refresh"));
    assert!(matches!(
        store.complete_flow_mfa_login(retry.clone()).await?,
        MfaCompletionOutcome::Completed { .. }
    ));
    assert_eq!(
        store
            .find_auth_flow(realm_id, mfa_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .status(),
        AuthFlowStatus::Completed
    );
    assert!(matches!(
        store.complete_flow_mfa_login(retry).await?,
        MfaCompletionOutcome::Reused
    ));

    let cancelled_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::Totp],
            },
        ],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(cancelled_flow.clone()).await?;
    let cancelled_token = SecretString::new("cancelled-flow-mfa-challenge");
    store
        .commit_flow_password_challenge(FlowBoundPasswordChallenge {
            guard: PasswordLoginGuard {
                realm_id,
                user_id: registration.user.id,
                revision: stored.revision,
                expected_factor_id: Some(factor.id),
            },
            challenge: StoredMfaLoginChallenge {
                digest: digest_token_text(&cancelled_token),
                realm_id,
                user_id: registration.user.id,
                device: DeviceContext::default(),
                remember_me: false,
                attempts: 0,
                max_attempts: 5,
                expires_at: now + Duration::minutes(5),
                created_at: now + Duration::seconds(3),
                flow_binding: Some(MfaFlowBinding {
                    flow_id: cancelled_flow.id(),
                    expected_revision: 1,
                }),
            },
            flow: MutateAuthFlow {
                realm_id,
                flow_id: cancelled_flow.id(),
                expected_revision: 0,
                mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
                now: now + Duration::seconds(3),
            },
            appended_second_factor: None,
            receipt: None,
        })
        .await?;
    store
        .mutate_auth_flow(MutateAuthFlow {
            realm_id,
            flow_id: cancelled_flow.id(),
            expected_revision: 1,
            mutation: AuthFlowMutation::Cancel,
            now: now + Duration::seconds(4),
        })
        .await?;
    let mut cancelled_completion = legacy_completion.clone();
    cancelled_completion.challenge_digest = digest_token_text(&cancelled_token);
    cancelled_completion.proof = VerifiedMfaProof::Totp {
        factor_id: factor.id,
        counter: fresh_counter + 2,
    };
    cancelled_completion.session.session.id = SessionId::new();
    cancelled_completion.session.session.authentication_method = AuthenticationMethod::PasswordTotp;
    cancelled_completion
        .session
        .session
        .second_factor_verified_at = Some(now + Duration::seconds(5));
    cancelled_completion.session.session.created_at = now + Duration::seconds(5);
    cancelled_completion.session.session.last_seen_at = now + Duration::seconds(5);
    cancelled_completion.session.access.digest =
        digest_token_text(&SecretString::new("cancelled-flow-access"));
    cancelled_completion.session.refresh_digest =
        digest_token_text(&SecretString::new("cancelled-flow-refresh"));
    cancelled_completion.session.audit = AuditRecord::succeeded_user_action(
        realm_id,
        registration.user.id,
        AuthEventKind::LoginSucceeded,
        now + Duration::seconds(5),
    )
    .published();
    cancelled_completion.now = now + Duration::seconds(5);
    assert!(matches!(
        store
            .complete_flow_mfa_login(FlowBoundMfaCompletion {
                completion: cancelled_completion,
                flow: MutateAuthFlow {
                    realm_id,
                    flow_id: cancelled_flow.id(),
                    expected_revision: 1,
                    mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifySecondFactor),
                    now: now + Duration::seconds(5),
                },
                receipt: None,
            })
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::Conflict)
    ));
    assert!(matches!(
        store
            .load_mfa_login_challenge(
                realm_id,
                digest_token_text(&cancelled_token),
                now + Duration::seconds(5),
            )
            .await?,
        MfaChallengeLookup::Active { .. }
    ));

    // Cancellation and MFA completion compete for the same Flow revision.
    // Whichever wins must commit all of its effects and none of the other's.
    for cancel_first in [false, true] {
        let counter_before_race = store
            .find_totp_factor(realm_id, registration.user.id)
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .last_accepted_counter
            .ok_or_else(AuthError::storage_unavailable)?;
        let race_flow = AuthFlow::new(
            realm_id,
            AuthFlowIntent::SignIn,
            vec![
                AuthFlowStep::VerifyPrimary {
                    methods: vec![PrimaryAuthMethod::Password],
                },
                AuthFlowStep::VerifySecondFactor {
                    methods: vec![SecondFactorMethod::Totp],
                },
            ],
            now,
            now + Duration::minutes(5),
        )?;
        store.create_auth_flow(race_flow.clone()).await?;
        let race_challenge_token =
            SecretString::new(format!("race-flow-mfa-challenge-{cancel_first}"));
        let race_challenge_digest = digest_token_text(&race_challenge_token);
        store
            .commit_flow_password_challenge(FlowBoundPasswordChallenge {
                guard: PasswordLoginGuard {
                    realm_id,
                    user_id: registration.user.id,
                    revision: stored.revision,
                    expected_factor_id: Some(factor.id),
                },
                challenge: StoredMfaLoginChallenge {
                    digest: race_challenge_digest,
                    realm_id,
                    user_id: registration.user.id,
                    device: DeviceContext::default(),
                    remember_me: false,
                    attempts: 0,
                    max_attempts: 5,
                    expires_at: now + Duration::minutes(5),
                    created_at: now + Duration::seconds(6),
                    flow_binding: Some(MfaFlowBinding {
                        flow_id: race_flow.id(),
                        expected_revision: 1,
                    }),
                },
                flow: MutateAuthFlow {
                    realm_id,
                    flow_id: race_flow.id(),
                    expected_revision: 0,
                    mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
                    now: now + Duration::seconds(6),
                },
                appended_second_factor: None,
                receipt: None,
            })
            .await?;
        let race_now = now + Duration::seconds(7);
        let race_access_token = SecretString::new(format!("race-flow-access-{cancel_first}"));
        let mut race_completion = legacy_completion.clone();
        race_completion.challenge_digest = race_challenge_digest;
        race_completion.proof = VerifiedMfaProof::Totp {
            factor_id: factor.id,
            counter: counter_before_race + 1,
        };
        race_completion.session.session.id = SessionId::new();
        race_completion.session.family_id = TokenFamilyId::new();
        race_completion.session.session.authentication_method = AuthenticationMethod::PasswordTotp;
        race_completion.session.session.second_factor_verified_at = Some(race_now);
        race_completion.session.session.created_at = race_now;
        race_completion.session.session.last_seen_at = race_now;
        race_completion.session.access.digest = digest_token_text(&race_access_token);
        race_completion.session.refresh_digest = digest_token_text(&SecretString::new(format!(
            "race-flow-refresh-{cancel_first}"
        )));
        race_completion.session.audit = AuditRecord::succeeded_user_action(
            realm_id,
            registration.user.id,
            AuthEventKind::LoginSucceeded,
            race_now,
        )
        .published();
        race_completion.now = race_now;
        let completion_future = store.complete_flow_mfa_login(FlowBoundMfaCompletion {
            completion: race_completion,
            flow: MutateAuthFlow {
                realm_id,
                flow_id: race_flow.id(),
                expected_revision: 1,
                mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifySecondFactor),
                now: race_now,
            },
            receipt: None,
        });
        let cancel_future = store.mutate_auth_flow(MutateAuthFlow {
            realm_id,
            flow_id: race_flow.id(),
            expected_revision: 1,
            mutation: AuthFlowMutation::Cancel,
            now: race_now,
        });
        let (completion_result, cancel_result) = if cancel_first {
            let (cancel_result, completion_result) = tokio::join!(cancel_future, completion_future);
            (completion_result, cancel_result)
        } else {
            tokio::join!(completion_future, cancel_future)
        };
        let completed = matches!(
            completion_result,
            Ok(MfaCompletionOutcome::Completed { .. })
        );
        let cancelled = cancel_result.is_ok();
        assert_ne!(completed, cancelled, "exactly one Flow transition must win");
        let race_state = store
            .find_auth_flow(realm_id, race_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        assert_eq!(race_state.revision(), 2);
        let race_access = store
            .authenticate_access(
                realm_id,
                digest_token_text(&race_access_token),
                sdk_auth_core::SessionCheck::at(race_now),
            )
            .await?;
        let race_challenge = store
            .load_mfa_login_challenge(realm_id, race_challenge_digest, race_now)
            .await?;
        if completed {
            assert!(matches!(
                cancel_result.map_err(|error| error.code()),
                Err(ErrorCode::Conflict)
            ));
            assert_eq!(race_state.status(), AuthFlowStatus::Completed);
            assert!(race_access.is_some());
            assert!(!matches!(race_challenge, MfaChallengeLookup::Active { .. }));
        } else {
            assert!(matches!(
                completion_result.map_err(|error| error.code()),
                Err(ErrorCode::Conflict)
            ));
            assert_eq!(race_state.status(), AuthFlowStatus::Cancelled);
            assert!(race_access.is_none());
            assert!(matches!(race_challenge, MfaChallengeLookup::Active { .. }));
        }
        let factor_after_race = store
            .find_totp_factor(realm_id, registration.user.id)
            .await?
            .ok_or_else(AuthError::storage_unavailable)?;
        assert_eq!(
            factor_after_race.last_accepted_counter,
            Some(counter_before_race + u64::from(completed))
        );
    }
    for limit in [0, 1001] {
        assert!(matches!(
            store
                .redact_expired_flow_receipts(now, limit)
                .await
                .map_err(|error| error.code()),
            Err(ErrorCode::InvalidInput)
        ));
    }
    assert_eq!(store.redact_expired_flow_receipts(now, 100).await?, 0);
    let cutoff = now + Duration::minutes(6);
    assert!(store.redact_expired_flow_receipts(cutoff, 100).await? >= 1);
    assert_eq!(store.redact_expired_flow_receipts(cutoff, 100).await?, 0);
    assert!(matches!(
        store
            .find_flow_receipt(
                realm_id,
                simultaneous_flow.id(),
                FlowReceiptOperation::PasswordPrimary,
            )
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    ));
    assert!(matches!(
        peer_auth
            .login_in_flow_idempotent(
                login_request("correct horse battery staple"),
                simultaneous_flow.id(),
                0,
                &simultaneous_key,
            )
            .await
            .map_err(|error| error.code()),
        Err(ErrorCode::TokenReused)
    ));

    let plain = auth
        .register(RegisterRequest {
            realm_id,
            email: "flow-plain@example.test".to_owned(),
            password: SecretString::new("another correct horse battery"),
            device: Default::default(),
        })
        .await?;
    auth.verify_email(
        realm_id,
        &SecretString::new(plain.verification.token.expose_secret()),
    )
    .await?;
    let shared_plan = vec![AuthFlowStep::VerifyPrimary {
        methods: vec![PrimaryAuthMethod::Password],
    }];
    let plain_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        shared_plan.clone(),
        now,
        now + Duration::minutes(10),
    )?;
    let mfa_conditional = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        shared_plan,
        now,
        now + Duration::minutes(10),
    )?;
    store.create_auth_flow(plain_flow.clone()).await?;
    store.create_auth_flow(mfa_conditional.clone()).await?;
    assert!(
        store
            .find_auth_flow(realm_id, mfa_conditional.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .snapshot()
            .steps
            .iter()
            .all(|step| !matches!(step, AuthFlowStep::VerifySecondFactor { .. }))
    );
    let plain_login = auth
        .login_in_flow(
            LoginRequest {
                realm_id,
                email: "flow-plain@example.test".to_owned(),
                password: SecretString::new("another correct horse battery"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            },
            plain_flow.id(),
            0,
        )
        .await?;
    assert!(matches!(plain_login, LoginOutcome::Authenticated(_)));
    assert_eq!(
        store
            .find_auth_flow(realm_id, plain_flow.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .status(),
        AuthFlowStatus::Completed
    );
    let conditional_key = SecretString::new("conditional-mfa-retry-key-32-bytes-minimum");
    let conditional_request = |password: &str| LoginRequest {
        realm_id,
        email: "flow-password@example.test".to_owned(),
        password: SecretString::new(password),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    };
    let first_conditional = auth
        .login_in_flow_idempotent(
            conditional_request("correct horse battery staple"),
            mfa_conditional.id(),
            0,
            &conditional_key,
        )
        .await?;
    let LoginOutcome::SecondFactorRequired(first_challenge) = first_conditional else {
        return Err(AuthError::storage_unavailable());
    };
    let persisted = store
        .find_auth_flow(realm_id, mfa_conditional.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(persisted.snapshot().steps.len(), 2);
    assert!(matches!(
        persisted.current_step(),
        Some(AuthFlowStep::VerifySecondFactor { .. })
    ));
    assert_eq!(persisted.status(), AuthFlowStatus::Pending);
    let replayed = auth
        .login_in_flow_idempotent(
            conditional_request("correct horse battery staple"),
            mfa_conditional.id(),
            0,
            &conditional_key,
        )
        .await?;
    let LoginOutcome::SecondFactorRequired(replayed_challenge) = replayed else {
        return Err(AuthError::storage_unavailable());
    };
    assert_eq!(first_challenge.methods, replayed_challenge.methods);
    assert_eq!(
        store
            .find_auth_flow(realm_id, mfa_conditional.id())
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .revision(),
        1
    );

    let rollback_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(10),
    )?;
    store.create_auth_flow(rollback_flow.clone()).await?;
    let stored_mfa = store
        .find_password_user_by_email(realm_id, "flow-password@example.test")
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let factor = store
        .find_totp_factor(realm_id, registration.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert!(
        store
            .commit_flow_password_challenge(FlowBoundPasswordChallenge {
                guard: PasswordLoginGuard {
                    realm_id,
                    user_id: registration.user.id,
                    revision: stored_mfa.revision,
                    expected_factor_id: Some(factor.id),
                },
                challenge: StoredMfaLoginChallenge {
                    digest: digest_token_text(&SecretString::new("rollback-conditional-challenge")),
                    realm_id,
                    user_id: registration.user.id,
                    device: DeviceContext::default(),
                    remember_me: false,
                    attempts: 0,
                    max_attempts: 5,
                    expires_at: now + Duration::minutes(5),
                    created_at: now + Duration::seconds(8),
                    flow_binding: Some(MfaFlowBinding {
                        flow_id: rollback_flow.id(),
                        expected_revision: 1,
                    }),
                },
                appended_second_factor: Some(vec![]),
                flow: MutateAuthFlow {
                    realm_id,
                    flow_id: rollback_flow.id(),
                    expected_revision: 0,
                    mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
                    now: now + Duration::seconds(8),
                },
                receipt: None,
            })
            .await
            .is_err()
    );
    let unchanged = store
        .find_auth_flow(realm_id, rollback_flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(unchanged.revision(), 0);
    assert_eq!(unchanged.snapshot().steps.len(), 1);
    assert_eq!(unchanged.status(), AuthFlowStatus::Pending);
    assert!(matches!(
        store
            .load_mfa_login_challenge(
                realm_id,
                digest_token_text(&SecretString::new("rollback-conditional-challenge")),
                now + Duration::seconds(8),
            )
            .await?,
        MfaChallengeLookup::Invalid
    ));

    let race_flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(10),
    )?;
    store.create_auth_flow(race_flow.clone()).await?;
    let (submitted, cancelled) = tokio::join!(
        store.commit_flow_password_challenge(FlowBoundPasswordChallenge {
            guard: PasswordLoginGuard {
                realm_id,
                user_id: registration.user.id,
                revision: stored_mfa.revision,
                expected_factor_id: Some(factor.id),
            },
            challenge: StoredMfaLoginChallenge {
                digest: digest_token_text(&SecretString::new("conditional-race-challenge")),
                realm_id,
                user_id: registration.user.id,
                device: DeviceContext::default(),
                remember_me: false,
                attempts: 0,
                max_attempts: 5,
                expires_at: now + Duration::minutes(5),
                created_at: now + Duration::seconds(9),
                flow_binding: Some(MfaFlowBinding {
                    flow_id: race_flow.id(),
                    expected_revision: 1,
                }),
            },
            appended_second_factor: Some(vec![
                SecondFactorMethod::Totp,
                SecondFactorMethod::RecoveryCode,
            ]),
            flow: MutateAuthFlow {
                realm_id,
                flow_id: race_flow.id(),
                expected_revision: 0,
                mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
                now: now + Duration::seconds(9),
            },
            receipt: None,
        }),
        store.mutate_auth_flow(MutateAuthFlow {
            realm_id,
            flow_id: race_flow.id(),
            expected_revision: 0,
            mutation: AuthFlowMutation::Cancel,
            now: now + Duration::seconds(9),
        }),
    );
    let wins = [submitted.is_ok(), cancelled.is_ok()]
        .into_iter()
        .filter(|won| *won)
        .count();
    assert_eq!(wins, 1);
    let raced = store
        .find_auth_flow(realm_id, race_flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    if submitted.is_ok() {
        assert_eq!(raced.snapshot().steps.len(), 2);
        assert_eq!(raced.status(), AuthFlowStatus::Pending);
    } else {
        assert_eq!(raced.snapshot().steps.len(), 1);
        assert_eq!(raced.status(), AuthFlowStatus::Cancelled);
    }

    Ok(())
}

#[tokio::test]
async fn memory_password_session_and_flow_are_atomic() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_password_session_and_flow_are_atomic() -> Result<(), AuthError> {
    let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
    let path = directory.path().join("flow-replay.db");
    SqliteMigrator::migrate(&path)?;
    exercise(
        Arc::new(SqliteAuthStore::open(&path)?),
        Arc::new(SqliteAuthStore::open(&path)?),
    )
    .await
}
