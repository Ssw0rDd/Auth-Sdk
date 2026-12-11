//! A refused password leaves only its reason: the error's `Display`, `Debug`
//! and JSON and every log line at TRACE carry neither the password nor the
//! context words it matched, whether they came from the email, the host's
//! list or the service name.

use std::io;
use std::sync::{Arc, Mutex};

use sdk_auth_core::{AuthConfig, AuthService, RegisterRequest, ResetPasswordRequest};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, PasswordRejectedReason};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString};
use sdk_auth_validation::PasswordPolicy;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::util::SubscriberInitExt as _;

const EMAIL: &str = "zxqcanary.vlorb@exemplo.com";
const HOST_WORD: &str = "Quintarelo";
const APP_NAME: &str = "Brolvex";
/// Pieces that must never show: the email's words and the service's.
const CANARIES: [&str; 5] = ["zxqcanary", "vlorb", "exemplo", "quintarelo", "brolvex"];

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

fn service() -> Result<AuthService, AuthError> {
    let policy = PasswordPolicy::recommended()
        .with_context_words([HOST_WORD])
        .map_err(|_| AuthError::invalid_input())?
        .with_app_name(APP_NAME);
    AuthService::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "no-echo",
            vec![VaultKey::new("no-echo", SecretBytes::new(vec![0x5a; 32]))?],
        )?))
        .config(AuthConfig {
            password_policy: policy,
            ..AuthConfig::default()
        })
        .build()
}

fn register(realm_id: RealmId, password: &str) -> RegisterRequest {
    RegisterRequest {
        realm_id,
        email: EMAIL.to_owned(),
        password: SecretString::new(password),
        device: DeviceContext::default(),
    }
}

fn assert_silent(text: &str, password: &str) {
    let lowered = text.to_ascii_lowercase();
    assert!(
        !lowered.contains(&password.to_ascii_lowercase()),
        "the password leaked"
    );
    for canary in CANARIES {
        assert!(!lowered.contains(canary), "a context word leaked: {canary}");
    }
}

#[tokio::test]
async fn a_refusal_names_the_reason_and_nothing_it_matched() -> Result<(), AuthError> {
    let sink = Sink::default();
    let writer = sink.clone();
    let _logging = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(LevelFilter::TRACE)
        .with_span_events(FmtSpan::FULL)
        .with_ansi(false)
        .without_time()
        .finish()
        .set_default();
    let service = service()?;
    let realm = RealmId::new();

    let mut refusals = Vec::new();
    for password in ["zxqcanary.vlorb2026", "Quintarelo2024!", "BROLVEX-1999"] {
        let error = service
            .register(register(realm, password))
            .await
            .err()
            .ok_or_else(AuthError::invalid_input)?;
        refusals.push((password, error));
    }
    let short = "zxqcanary";
    let error = service
        .check_password(realm, Some(EMAIL), &SecretString::new(short))
        .err()
        .ok_or_else(AuthError::invalid_input)?;
    refusals.push((short, error));

    service
        .register(register(realm, "Correct-Horse-Battery-9"))
        .await?;
    let reset = service
        .request_password_reset(realm, EMAIL.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let in_context = "Zxqcanary_Vlorb-77";
    let error = service
        .reset_password(ResetPasswordRequest {
            realm_id: realm,
            reset_token: SecretString::new(reset.token.expose_secret()),
            new_password: SecretString::new(in_context),
            device: Default::default(),
        })
        .await
        .err()
        .ok_or_else(AuthError::invalid_input)?;
    refusals.push((in_context, error));

    let reasons: Vec<Option<PasswordRejectedReason>> = refusals
        .iter()
        .map(|(_, error)| error.password_rejected_reason())
        .collect();
    assert_eq!(
        reasons,
        [
            Some(PasswordRejectedReason::Context),
            Some(PasswordRejectedReason::Context),
            Some(PasswordRejectedReason::Context),
            Some(PasswordRejectedReason::TooShort),
            Some(PasswordRejectedReason::Context),
        ]
    );
    for (password, error) in &refusals {
        let reason = error
            .password_rejected_reason()
            .ok_or_else(AuthError::invalid_input)?;
        assert_eq!(error.to_string(), format!("password_rejected:{reason}"));
        assert_silent(&error.to_string(), password);
        assert_silent(&format!("{error:?}"), password);
        let json = serde_json::to_string(error).map_err(|_| AuthError::invalid_input())?;
        assert_silent(&json, password);
    }

    let logged = sink
        .0
        .lock()
        .map_err(|_| AuthError::invalid_input())?
        .clone();
    let logged = String::from_utf8_lossy(&logged);
    assert!(
        logged.contains("sdk_auth.reset_password"),
        "TRACE missed the spans"
    );
    for (password, _) in &refusals {
        assert_silent(&logged, password);
    }
    Ok(())
}
