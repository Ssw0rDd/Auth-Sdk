//! `sdk-auth-server reseal`: after it, the key that sealed a second factor
//! before the root key can be removed, and the person still signs in.

use std::collections::HashMap;
use std::process::{Command, Output};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sdk_auth::prelude::*;
use sdk_auth::{
    AuthKitBuilder, BeginTotpEnrollmentRequest, ConfirmTotpEnrollmentRequest, LoginOutcome,
};
use sdk_auth_server::config::ServerConfig;

// The name the shared helper below imports the error type from.
extern crate sdk_auth as sdk_auth_error;
#[path = "../../sdk-auth-testing/tests/support/totp.rs"]
mod totp_support;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Env = HashMap<String, String>;

const REALM: &str = "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e";
const EMAIL: &str = "ada@example.com";
const PASSWORD: &str = "correct horse battery staple";
const VAULT_KEY: &str = "SDK_AUTH_VAULT_KEY_B64";

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn reseal(env: &Env) -> TestResult<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sdk-auth-server"));
    for (name, _) in std::env::vars() {
        if name.starts_with("SDK_AUTH_") {
            command.env_remove(name);
        }
    }
    Ok(command.arg("reseal").envs(env).output()?)
}

async fn kit(env: &Env) -> Result<AuthKit, AuthError> {
    AuthKitBuilder::from_env_source(env).await?.build().await
}

async fn password(kit: &AuthKit, realm_id: RealmId) -> Result<LoginOutcome, AuthError> {
    kit.authentication()
        .login(LoginRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await
}

/// The code `steps` 30-second steps from now; each step is accepted once.
fn code(seed: &str, steps: i64) -> Result<SecretString, AuthError> {
    let at = chrono::Utc::now().timestamp() + steps * 30;
    totp_support::test_totp(seed, at).map(SecretString::new)
}

async fn enroll(kit: &AuthKit, realm_id: RealmId) -> TestResult<String> {
    let registration = kit
        .identity()
        .register(RegisterRequest {
            realm_id,
            email: EMAIL.to_owned(),
            password: SecretString::new(PASSWORD),
            device: DeviceContext::default(),
        })
        .await?;
    let token = SecretString::new(registration.verification.token.expose_secret());
    kit.identity().verify_email(realm_id, &token).await?;
    let LoginOutcome::Authenticated(session) = password(kit, realm_id).await? else {
        return Err("a second factor before enrolling one".into());
    };
    let access_token = || SecretString::new(session.tokens.access_token.expose_secret());
    let enrollment = kit
        .mfa()
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: access_token(),
            password: SecretString::new(PASSWORD),
            issuer: "Example".to_owned(),
        })
        .await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    kit.mfa()
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id,
            access_token: access_token(),
            enrollment_id: enrollment.id,
            code: code(&seed, 0)?,
            trust_current_device: false,
        })
        .await?;
    Ok(seed)
}

async fn second_factor(kit: &AuthKit, realm_id: RealmId, seed: &str) -> TestResult {
    let LoginOutcome::SecondFactorRequired(challenge) = password(kit, realm_id).await? else {
        return Err("no second factor asked".into());
    };
    kit.authentication()
        .complete_login(CompleteLoginRequest {
            realm_id,
            challenge_token: SecretString::new(challenge.token.expose_secret()),
            proof: SecondFactorProof::Totp(code(seed, 1)?),
            trust_device: false,
        })
        .await?;
    Ok(())
}

async fn adopt(database: &str) -> TestResult {
    let mut env: Env = [
        ("SDK_AUTH_SQLITE_PATH", database.to_owned()),
        (VAULT_KEY, key(0x31)),
        ("SDK_AUTH_BFF_KEY_B64", key(0x32)),
        ("SDK_AUTH_BFF_INDEX_KEY_B64", key(0x33)),
        ("SDK_AUTH_NETWORK_HASH_KEY_B64", key(0x34)),
        ("SDK_AUTH_PUBLIC_ORIGIN", "https://app.example".to_owned()),
        ("SDK_AUTH_REALM_ID", REALM.to_owned()),
        ("SDK_AUTH_BREACH_CHECK", "off".to_owned()),
        ("SDK_AUTH_LOG", "off".to_owned()),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .collect();
    let realm_id = ServerConfig::from_env(&env)?.realm_id;
    sdk_auth::env::migrate(&env).await?;
    let seed = enroll(&kit(&env).await?, realm_id).await?;

    env.insert("SDK_AUTH_ROOT_KEY_B64".to_owned(), key(0x42));
    env.insert("SDK_AUTH_ROOT_KEY_GENERATION".to_owned(), "1".to_owned());
    let root_only = {
        let mut env = env.clone();
        env.remove(VAULT_KEY);
        env
    };
    let early = second_factor(&kit(&root_only).await?, realm_id, &seed).await;
    assert!(
        early.is_err(),
        "the factor opened without the key it is under"
    );

    for expected in [
        "resealed 1 second factors under root:1",
        "resealed 0 second factors under root:1",
    ] {
        let output = reseal(&env)?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), expected);
    }
    second_factor(&kit(&root_only).await?, realm_id, &seed).await
}

#[tokio::test]
async fn an_older_key_can_go_after_a_reseal() -> TestResult {
    let directory = std::env::temp_dir().join(format!("sdk-auth-reseal-{}", RealmId::new()));
    std::fs::create_dir_all(&directory)?;
    let outcome = adopt(&directory.join("auth.db").to_string_lossy()).await;
    let _ = std::fs::remove_dir_all(&directory);
    outcome
}
