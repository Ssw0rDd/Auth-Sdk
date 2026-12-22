//! Two nodes share one store and their clocks disagree.
//!
//! Up to `MAX_CLOCK_SKEW` behind the node that last wrote a flow, a node
//! completes the next step and the flow keeps the later time. Further behind,
//! the step fails retryably and leaves the flow, the sessions and the second
//! factor as they were. Expiry has no tolerance.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::Arc;

use chrono::{DateTime, Duration, SubsecRound as _, Utc};
use sdk_auth_core::{
    AdvanceAuthFlow, AuthFlow, AuthFlowIntent, AuthFlowService, AuthFlowStatus, AuthFlowStep,
    AuthFlowStepKind, AuthFlowStore, AuthService, AuthStore, BeginTotpEnrollmentRequest,
    CancelAuthFlow, Clock as _, CompleteLoginRequest, ConfirmTotpEnrollmentRequest, LoginOutcome,
    LoginRequest, PrimaryAuthMethod, RegisterRequest, SecondFactorMethod, SecondFactorProof,
    StartAuthFlow,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::{SqliteAuthStore, SqliteMigrator};
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{AuthFlowId, DeviceContext, RealmId, SecretBytes, SecretString};

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const EMAIL: &str = "clock-skew@example.test";
const PASSWORD: &str = "correct horse battery staple";

const BEHIND: Option<(ErrorCode, &str, bool)> = Some((
    ErrorCode::DependencyUnavailable,
    "authentication flow clock is behind",
    true,
));

/// One application node: its own clock, sharing the store and vault keys.
struct Node {
    clock: Arc<ManualClock>,
    auth: AuthService,
    flows: AuthFlowService,
}

fn node<S>(store: Arc<S>, now: DateTime<Utc>) -> Result<Node, AuthError>
where
    S: AuthStore + AuthFlowStore + 'static,
{
    let clock = Arc::new(ManualClock::new(now));
    let auth = AuthService::builder()
        .store(store.clone())
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "clock-skew",
            vec![VaultKey::new(
                "clock-skew",
                SecretBytes::new(vec![0x5c; 32]),
            )?],
        )?))
        .clock(clock.clone())
        .build()?;
    let flows = AuthFlowService::new(store, clock.clone(), Duration::minutes(10))?;
    Ok(Node { clock, auth, flows })
}

fn set(clock: &ManualClock, at: DateTime<Utc>) -> Result<(), AuthError> {
    clock.advance(at - clock.now())
}

fn login(realm_id: RealmId) -> LoginRequest {
    LoginRequest {
        realm_id,
        email: EMAIL.to_owned(),
        password: SecretString::new(PASSWORD),
        remember_me: false,
        trusted_device_token: None,
        device: DeviceContext::default(),
        device_token: None,
    }
}

fn start(realm_id: RealmId, steps: Vec<AuthFlowStep>) -> StartAuthFlow {
    StartAuthFlow {
        realm_id,
        intent: AuthFlowIntent::SignIn,
        steps,
    }
}

fn password_step() -> AuthFlowStep {
    AuthFlowStep::VerifyPrimary {
        methods: vec![PrimaryAuthMethod::Password],
    }
}

fn refusal<T>(result: &Result<T, AuthError>) -> Option<(ErrorCode, &str, bool)> {
    result
        .as_ref()
        .err()
        .map(|error| (error.code(), error.message(), error.retryable()))
}

async fn stored<S>(store: &S, realm_id: RealmId, flow_id: AuthFlowId) -> Result<AuthFlow, AuthError>
where
    S: AuthFlowStore + ?Sized,
{
    store
        .find_auth_flow(realm_id, flow_id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)
}

pub async fn exercise<S>(store: Arc<S>, peer_store: Arc<S>) -> Result<(), AuthError>
where
    S: AuthStore + AuthFlowStore + 'static,
{
    // Whole milliseconds: the stores keep microseconds, Windows clocks more.
    let origin = Utc::now().trunc_subsecs(3);
    let ahead = node(store.clone(), origin)?;
    let behind = node(peer_store, origin - Duration::milliseconds(500))?;
    let realm_id = RealmId::new();
    let registration = ahead
        .auth
        .register(RegisterRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    ahead
        .auth
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;

    // 500 ms behind the node that started the flow: the password step
    // completes and the flow keeps the starting node's time.
    let flow = ahead
        .flows
        .start(start(realm_id, vec![password_step()]))
        .await?;
    let LoginOutcome::Authenticated(signed_in) = behind
        .auth
        .login_in_flow(login(realm_id), flow.id(), 0)
        .await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    let done = stored(&*store, realm_id, flow.id()).await?;
    assert_eq!(
        (done.status(), done.revision(), done.updated_at()),
        (AuthFlowStatus::Completed, 1, flow.updated_at())
    );
    let access = || SecretString::new(signed_in.tokens.access_token.expose_secret());

    // The retry receipt the lagging node wrote replays on the other node.
    let retry_key = SecretString::new("clock-skew-retry-key-with-32-plus-random-bytes");
    let flow = ahead
        .flows
        .start(start(realm_id, vec![password_step()]))
        .await?;
    let first = behind
        .auth
        .login_in_flow_idempotent(login(realm_id), flow.id(), 0, &retry_key)
        .await?;
    let replayed = ahead
        .auth
        .login_in_flow_idempotent(login(realm_id), flow.id(), 0, &retry_key)
        .await?;
    let (LoginOutcome::Authenticated(first), LoginOutcome::Authenticated(replayed)) =
        (first, replayed)
    else {
        return Err(AuthError::storage_unavailable());
    };
    assert_eq!(replayed.session.id, first.session.id);
    assert_eq!(
        replayed.tokens.refresh_token.expose_secret(),
        first.tokens.refresh_token.expose_secret()
    );

    // A cancel 1.5 s behind the last writer goes through and keeps its time.
    set(&ahead.clock, origin + Duration::seconds(1))?;
    let plain = ahead
        .flows
        .start(start(realm_id, vec![AuthFlowStep::Identify]))
        .await?;
    let cancelled = behind
        .flows
        .cancel(CancelAuthFlow {
            realm_id,
            flow_id: plain.id(),
            expected_revision: 0,
        })
        .await?;
    assert_eq!(
        (
            cancelled.status(),
            cancelled.revision(),
            cancelled.updated_at()
        ),
        (AuthFlowStatus::Cancelled, 1, plain.updated_at())
    );

    // 10 s behind: every flow step fails retryably and changes nothing.
    let sessions = ahead.auth.list_sessions(realm_id, &access()).await?.len();
    set(&behind.clock, ahead.clock.now() - Duration::seconds(10))?;
    let flow = ahead
        .flows
        .start(start(realm_id, vec![password_step()]))
        .await?;
    let plain = ahead
        .flows
        .start(start(realm_id, vec![AuthFlowStep::Identify]))
        .await?;
    assert_eq!(
        refusal(
            &behind
                .auth
                .login_in_flow(login(realm_id), flow.id(), 0)
                .await
        ),
        BEHIND
    );
    assert_eq!(
        refusal(
            &behind
                .flows
                .advance(AdvanceAuthFlow {
                    realm_id,
                    flow_id: plain.id(),
                    expected_revision: 0,
                    expected_step: AuthFlowStepKind::Identify,
                })
                .await
        ),
        BEHIND
    );
    assert_eq!(
        refusal(
            &behind
                .flows
                .cancel(CancelAuthFlow {
                    realm_id,
                    flow_id: plain.id(),
                    expected_revision: 0,
                })
                .await
        ),
        BEHIND
    );
    for unchanged in [&flow, &plain] {
        assert_eq!(
            stored(&*store, realm_id, unchanged.id()).await?.snapshot(),
            unchanged.snapshot()
        );
    }
    assert_eq!(
        ahead.auth.list_sessions(realm_id, &access()).await?.len(),
        sessions
    );
    // Back within the tolerance, the same step goes through.
    set(&behind.clock, ahead.clock.now() - Duration::seconds(1))?;
    let LoginOutcome::Authenticated(_) = behind
        .auth
        .login_in_flow(login(realm_id), flow.id(), 0)
        .await?
    else {
        return Err(AuthError::storage_unavailable());
    };

    // Password on the lagging node, second factor on the node ahead. A
    // second-factor attempt from too far behind leaves the code unspent.
    let enrollment = ahead
        .auth
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: access(),
            password: SecretString::new(PASSWORD),
            issuer: "SDK Auth Clock Skew".to_owned(),
        })
        .await?;
    let secret = enrollment.base32_secret.expose_secret().to_owned();
    ahead
        .auth
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: access(),
            enrollment_id: enrollment.id,
            code: SecretString::new(test_totp(&secret, ahead.clock.now().timestamp())?),
            trust_current_device: false,
        })
        .await?;
    // A later TOTP step, so the enrollment code is not replayed.
    set(&ahead.clock, ahead.clock.now() + Duration::seconds(60))?;
    set(
        &behind.clock,
        ahead.clock.now() - Duration::milliseconds(500),
    )?;
    let mfa_flow = ahead
        .flows
        .start(start(
            realm_id,
            vec![
                password_step(),
                AuthFlowStep::VerifySecondFactor {
                    methods: vec![SecondFactorMethod::Totp],
                },
            ],
        ))
        .await?;
    let LoginOutcome::SecondFactorRequired(challenge) = behind
        .auth
        .login_in_flow(login(realm_id), mfa_flow.id(), 0)
        .await?
    else {
        return Err(AuthError::storage_unavailable());
    };
    let primary_done = stored(&*store, realm_id, mfa_flow.id()).await?;
    assert_eq!(
        (primary_done.revision(), primary_done.updated_at()),
        (1, mfa_flow.updated_at())
    );
    let code = test_totp(&secret, ahead.clock.now().timestamp())?;
    let complete = || CompleteLoginRequest {
        realm_id,
        challenge_token: SecretString::new(challenge.token.expose_secret()),
        proof: SecondFactorProof::Totp(SecretString::new(code.clone())),
        trust_device: false,
    };
    set(&behind.clock, ahead.clock.now() - Duration::seconds(10))?;
    assert_eq!(
        refusal(
            &behind
                .auth
                .complete_login_in_flow(complete(), mfa_flow.id(), 1)
                .await
        ),
        BEHIND
    );
    assert_eq!(
        stored(&*store, realm_id, mfa_flow.id()).await?.snapshot(),
        primary_done.snapshot()
    );
    ahead
        .auth
        .complete_login_in_flow(complete(), mfa_flow.id(), 1)
        .await?;
    let completed = stored(&*store, realm_id, mfa_flow.id()).await?;
    assert_eq!(
        (
            completed.status(),
            completed.revision(),
            completed.updated_at()
        ),
        (AuthFlowStatus::Completed, 2, ahead.clock.now())
    );

    // Expiry is judged on each node's own clock, with no tolerance: a node
    // 3 s behind still answers "expired", not "clock behind".
    let late = ahead
        .flows
        .start(start(realm_id, vec![AuthFlowStep::Identify]))
        .await?;
    set(&ahead.clock, late.expires_at() + Duration::seconds(3))?;
    set(&behind.clock, late.expires_at())?;
    let expired = behind
        .flows
        .advance(AdvanceAuthFlow {
            realm_id,
            flow_id: late.id(),
            expected_revision: 0,
            expected_step: AuthFlowStepKind::Identify,
        })
        .await;
    assert_eq!(
        refusal(&expired).map(|(code, _, retryable)| (code, retryable)),
        Some((ErrorCode::TokenExpired, false))
    );
    Ok(())
}

#[tokio::test]
async fn memory_nodes_with_skewed_clocks_share_flows() -> Result<(), AuthError> {
    let store = Arc::new(MemoryAuthStore::new());
    exercise(store.clone(), store).await
}

#[tokio::test]
async fn sqlite_nodes_with_skewed_clocks_share_flows() -> Result<(), AuthError> {
    let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
    let path = directory.path().join("clock-skew.db");
    SqliteMigrator::migrate(&path)?;
    exercise(
        Arc::new(SqliteAuthStore::open(&path)?),
        Arc::new(SqliteAuthStore::open(&path)?),
    )
    .await
}
