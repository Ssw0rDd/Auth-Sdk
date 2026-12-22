//! Complete account lifecycle against the in-memory store.
//!
//! Run with `cargo run -p sdk-auth --example quickstart`.
//! In production replace `ephemeral_dev_keys()` with
//! `.vault_key(sdk_auth::keys::vault_key_from_env()?)` and the memory store
//! with `storage::sqlite(..)` or `storage::postgres(..)`.

use sdk_auth::prelude::*;
use sdk_auth::storage;

#[tokio::main]
async fn main() -> Result<(), AuthError> {
    let auth = AuthKit::builder()
        .ephemeral_dev_keys()
        .store(storage::memory())
        .build()
        .await?;
    println!("enabled methods: {:?}", auth.methods().primary);

    let realm = RealmId::new();
    let email = "ada@example.com";
    let password = || SecretString::new("a long and unique passphrase 42");

    // 1. Sign up. The host emails `verification.token` to `recipient_email`.
    let registration = auth
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: password(),
            device: Default::default(),
        })
        .await?;
    println!(
        "registered {} — verification sent to {}",
        registration.user.id, registration.verification.recipient_email
    );

    // 2. The user clicks the link; the host passes the token back.
    let token = SecretString::new(registration.verification.token.expose_secret());
    auth.identity().verify_email(realm, &token).await?;

    // 3. Sign in. Accounts with TOTP get `SecondFactorRequired` instead.
    let outcome = auth
        .authentication()
        .login(LoginRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: password(),
            remember_me: false,
            device: DeviceContext {
                name: Some("Quickstart".to_owned()),
                ..DeviceContext::default()
            },
            trusted_device_token: None,
            device_token: None,
        })
        .await?;
    let LoginOutcome::Authenticated(session) = outcome else {
        println!("second factor required");
        return Ok(());
    };
    let access = SecretString::new(session.tokens.access_token.expose_secret());

    // 4. Every authenticated request validates the opaque access token.
    let validated = auth
        .authentication()
        .validate_access(realm, &access)
        .await?;
    println!("signed in as {}", validated.user.email.as_str());

    // 5. Account security page: list devices, then sign out.
    let sessions = auth.sessions().list(realm, &access).await?;
    println!("{} active session(s)", sessions.len());
    auth.sessions().logout(realm, &access).await?;

    let after_logout = auth.authentication().validate_access(realm, &access).await;
    println!("token after logout rejected: {}", after_logout.is_err());
    Ok(())
}
