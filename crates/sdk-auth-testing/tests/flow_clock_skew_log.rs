//! The warning for a node too far behind the last flow writer.
//!
//! Anyone who reaches a lagging node can trigger it, so it goes out once a
//! minute per process and carries time figures, the operation and the realm
//! only. The limit is process-wide: keep this file to one test, or a line from
//! another test in the binary would take this one's place.

use std::io;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, SubsecRound as _, Utc};
use sdk_auth_core::{
    AdvanceAuthFlow, AuthFlowIntent, AuthFlowService, AuthFlowStep, AuthFlowStepKind, AuthService,
    LoginRequest, PrimaryAuthMethod, RegisterRequest, StartAuthFlow,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};
use tracing_subscriber::util::SubscriberInitExt as _;

const EMAIL: &str = "canary-skew-user@example.test";
const PASSWORD: &str = "correct horse battery staple";

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("log sink poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn node(
    store: Arc<MemoryAuthStore>,
    now: DateTime<Utc>,
) -> Result<(AuthService, AuthFlowService), AuthError> {
    let clock = Arc::new(ManualClock::new(now));
    let auth = AuthService::builder()
        .store(store.clone())
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "clock-skew-log",
            vec![VaultKey::new(
                "clock-skew-log",
                SecretBytes::new(vec![0x6d; 32]),
            )?],
        )?))
        .clock(clock.clone())
        .build()?;
    Ok((
        auth,
        AuthFlowService::new(store, clock, Duration::minutes(10))?,
    ))
}

#[tokio::test]
async fn a_lagging_node_logs_one_line_with_time_figures_only() -> Result<(), AuthError> {
    let sink = Sink::default();
    let writer = sink.clone();
    let _logging = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .finish()
        .set_default();

    let store = Arc::new(MemoryAuthStore::new());
    let origin = Utc::now().trunc_subsecs(3);
    let (ahead, ahead_flows) = node(store.clone(), origin)?;
    let (behind, behind_flows) = node(store, origin - Duration::seconds(3))?;
    let realm_id = RealmId::new();
    let registration = ahead
        .register(RegisterRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    ahead
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let behind_error = |error: &AuthError| {
        (error.code(), error.message(), error.retryable())
            == (
                ErrorCode::DependencyUnavailable,
                "authentication flow clock is behind",
                true,
            )
    };

    let retry_key = "CANARY-SKEW-RETRY-KEY-with-32-plus-random-bytes";
    let password_flow = ahead_flows
        .start(StartAuthFlow {
            realm_id,
            intent: AuthFlowIntent::SignIn,
            steps: vec![AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            }],
        })
        .await?;
    let refused = behind
        .login_in_flow_idempotent(
            LoginRequest {
                realm_id,
                email: EMAIL.to_owned(),
                password: SecretString::new(PASSWORD),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            },
            password_flow.id(),
            0,
            &SecretString::new(retry_key),
        )
        .await;
    assert!(refused.as_ref().is_err_and(behind_error));
    let mut canaries = vec![
        password_flow.id().to_string(),
        registration.user.id.to_string(),
        EMAIL.to_owned(),
        "canary-skew-user".to_owned(),
        retry_key.to_owned(),
        PASSWORD.to_owned(),
    ];
    for _ in 1..100 {
        let flow = ahead_flows
            .start(StartAuthFlow {
                realm_id,
                intent: AuthFlowIntent::SignIn,
                steps: vec![AuthFlowStep::Identify],
            })
            .await?;
        let refused = behind_flows
            .advance(AdvanceAuthFlow {
                realm_id,
                flow_id: flow.id(),
                expected_revision: 0,
                expected_step: AuthFlowStepKind::Identify,
            })
            .await;
        assert!(refused.as_ref().is_err_and(behind_error));
        canaries.push(flow.id().to_string());
    }

    let logged = String::from_utf8(
        sink.0
            .lock()
            .map_err(|_| AuthError::storage_unavailable())?
            .clone(),
    )
    .map_err(|_| AuthError::invalid_input())?;
    let message = "authentication flow clock differs from the last writer ";
    let lines: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains(message))
        .collect();
    assert_eq!(lines.len(), 1, "{logged}");
    let fields =
        lines
            .first()
            .and_then(|line| line.split_once(message))
            .map(|(level_and_spans, fields)| {
                (level_and_spans.trim_start().starts_with("WARN"), fields)
            });
    let expected = format!(
        "skew_ms=3000 tolerance_ms=2000 operation=\"password\" realm_id={realm_id} suppressed=0"
    );
    assert_eq!(fields, Some((true, expected.as_str())));
    for canary in &canaries {
        assert!(
            !logged.contains(canary.as_str()),
            "{canary} reached the log"
        );
    }
    Ok(())
}
