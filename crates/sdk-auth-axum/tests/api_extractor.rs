//! `AuthUser` and `AuthUser::require` protecting a host's own routes, through
//! a real router and an in-memory SDK.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use axum::routing::get;
use http_body_util::BodyExt;
use sdk_auth::chrono::Utc;
use sdk_auth::types::{RealmId, SecretString};
use sdk_auth::{
    AuthError, AuthKit, BeginTotpEnrollmentRequest, ConfirmTotpEnrollmentRequest, ErrorCode,
    IamAdminProof, LoginOutcome, LoginRequest, MfaManagementProof, RegisterRequest,
    SecondFactorProof,
};
use sdk_auth_axum::{ApiAuth, AuthUser};
use serde_json::{Value, json};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const PASSWORD: &str = "a long and unique passphrase 42";

struct Api {
    kit: Arc<AuthKit>,
    realm: RealmId,
    app: Router,
}

async fn me(user: AuthUser) -> Response {
    sdk_auth_axum::response::json(
        StatusCode::OK,
        &json!({
            "userId": user.user().id.to_string(),
            "sessionId": user.session().id.to_string(),
            "debug": format!("{user:?}"),
        }),
    )
}

async fn guarded(user: AuthUser, permission: &'static str) -> Response {
    match user.require(permission).await {
        Ok(()) => sdk_auth_axum::response::json(StatusCode::OK, &json!({ "allowed": true })),
        Err(response) => response,
    }
}

async fn api() -> TestResult<Api> {
    let kit = Arc::new(
        AuthKit::builder()
            .breach_check_off()
            .ephemeral_dev_keys()
            .store(sdk_auth::storage::memory())
            .build()
            .await?,
    );
    let realm = RealmId::new();
    let app = Router::new()
        .route("/me", get(me))
        .route(
            "/roles",
            get(|user: AuthUser| guarded(user, "iam.roles:manage")),
        )
        .route(
            "/billing",
            get(|user: AuthUser| guarded(user, "billing:read")),
        )
        .route(
            "/malformed",
            get(|user: AuthUser| guarded(user, "Not A Permission")),
        )
        .route(
            "/state",
            get(|State(auth): State<ApiAuth>| async move { format!("{auth:?}") }),
        )
        .with_state(ApiAuth::new(Arc::clone(&kit), realm));
    Ok(Api { kit, realm, app })
}

struct Reply {
    status: StatusCode,
    challenge: Option<String>,
    body: Value,
    text: String,
}

impl Reply {
    fn error(&self) -> Option<&str> {
        self.body.get("error").and_then(Value::as_str)
    }
}

async fn call(app: &Router, path: &str, authorization: &[&str]) -> TestResult<Reply> {
    let mut request = Request::builder().uri(path);
    for value in authorization {
        request = request.header(header::AUTHORIZATION, *value);
    }
    let response = app.clone().oneshot(request.body(Body::empty())?).await?;
    let status = response.status();
    let challenge = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if status != StatusCode::OK || path != "/state" {
        // Every answer the extractor builds carries the security headers.
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store, max-age=0"),
            "{path} {status}"
        );
    }
    let bytes = response.into_body().collect().await?.to_bytes();
    let text = String::from_utf8(bytes.to_vec())?;
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok(Reply {
        status,
        challenge,
        body,
        text,
    })
}

/// Registers, verifies and signs in `email`; the access token.
async fn signed_in(api: &Api, email: &str) -> TestResult<SecretString> {
    let registration = api
        .kit
        .identity()
        .register(RegisterRequest {
            realm_id: api.realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            device: Default::default(),
        })
        .await?;
    api.kit
        .identity()
        .verify_email(
            api.realm,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let outcome = api
        .kit
        .authentication()
        .login(LoginRequest {
            realm_id: api.realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: Default::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?;
    match outcome {
        LoginOutcome::Authenticated(authentication) => Ok(SecretString::new(
            authentication.tokens.access_token.expose_secret(),
        )),
        _ => Err("unexpected second factor".into()),
    }
}

fn bearer(token: &SecretString) -> String {
    format!("Bearer {}", token.expose_secret())
}

#[tokio::test]
async fn a_missing_or_malformed_header_is_a_plain_bearer_challenge() -> TestResult {
    let api = api().await?;
    for headers in [
        vec![],
        vec!["Basic dXNlcjpwYXNz"],
        vec!["Bearer"],
        vec!["Bearer abc", "Bearer def"],
    ] {
        let reply = call(&api.app, "/me", &headers).await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{headers:?}");
        assert_eq!(reply.error(), Some("authentication_required"));
        assert_eq!(reply.challenge.as_deref(), Some("Bearer"), "{headers:?}");
    }
    Ok(())
}

#[tokio::test]
async fn an_unknown_token_is_reported_as_invalid_and_never_echoed() -> TestResult {
    let api = api().await?;
    let reply = call(&api.app, "/me", &["Bearer not-a-real-access-token"]).await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.error(), Some("authentication_required"));
    assert_eq!(
        reply.challenge.as_deref(),
        Some("Bearer error=\"invalid_token\"")
    );
    assert!(!reply.text.contains("not-a-real-access-token"));
    Ok(())
}

#[tokio::test]
async fn a_valid_token_reaches_the_handler_without_leaking_into_debug() -> TestResult {
    let api = api().await?;
    let token = signed_in(&api, "ada@example.com").await?;
    let reply = call(&api.app, "/me", &[&bearer(&token)]).await?;
    assert_eq!(reply.status, StatusCode::OK);
    let validation = api
        .kit
        .authentication()
        .validate_access(api.realm, &token)
        .await?;
    assert_eq!(
        reply.body["userId"],
        json!(validation.user.id.to_string()),
        "the handler sees the token's user"
    );
    assert_eq!(
        reply.body["sessionId"],
        json!(validation.session.id.to_string())
    );
    let debug = reply.body["debug"].as_str().ok_or("no debug")?;
    assert!(debug.starts_with("AuthUser"), "{debug}");
    assert!(
        !debug.contains(token.expose_secret()),
        "the access token stays out of Debug"
    );

    let state = call(&api.app, "/state", &[]).await?;
    assert!(state.text.starts_with("ApiAuth"), "{}", state.text);
    assert!(state.text.contains(&api.realm.to_string()));
    Ok(())
}

#[tokio::test]
async fn a_revoked_session_is_an_invalid_token() -> TestResult {
    let api = api().await?;
    let token = signed_in(&api, "bo@example.com").await?;
    assert_eq!(
        call(&api.app, "/me", &[&bearer(&token)]).await?.status,
        StatusCode::OK
    );
    api.kit.sessions().logout(api.realm, &token).await?;
    let reply = call(&api.app, "/me", &[&bearer(&token)]).await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        reply.challenge.as_deref(),
        Some("Bearer error=\"invalid_token\"")
    );
    Ok(())
}

#[tokio::test]
async fn a_malformed_permission_is_a_server_error_not_a_grant() -> TestResult {
    let api = api().await?;
    let token = signed_in(&api, "cy@example.com").await?;
    let reply = call(&api.app, "/malformed", &[&bearer(&token)]).await?;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(reply.error(), Some("temporarily_unavailable"));
    Ok(())
}

/// RFC 6238 code of a base32 secret for the current 30-second step.
fn totp(secret: &str) -> TestResult<String> {
    use hmac::{Hmac, KeyInit as _, Mac as _};
    let mut bits: u32 = 0;
    let mut count = 0_u32;
    let mut seed = Vec::new();
    for byte in secret.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err("not base32".into()),
        };
        bits = (bits << 5) | u32::from(value);
        count += 5;
        if count >= 8 {
            count -= 8;
            seed.push(u8::try_from((bits >> count) & 0xff)?);
            bits &= (1 << count) - 1;
        }
    }
    let counter = u64::try_from(Utc::now().timestamp() / 30)?;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&seed)?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest.get(19).ok_or("short digest")? & 0x0f);
    let window: [u8; 4] = digest
        .get(offset..offset + 4)
        .ok_or("short digest")?
        .try_into()?;
    Ok(format!(
        "{:06}",
        (u32::from_be_bytes(window) & 0x7fff_ffff) % 1_000_000
    ))
}

#[tokio::test]
async fn permissions_fail_closed_before_iam_and_are_enforced_after() -> TestResult {
    let api = api().await?;
    let token = signed_in(&api, "admin@example.com").await?;

    // Without IAM in the realm nothing can be decided: 503, never a grant.
    let reply = call(&api.app, "/roles", &[&bearer(&token)]).await?;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error(), Some("temporarily_unavailable"));

    // The first administrator bootstraps IAM with a second factor.
    let enrollment = api
        .kit
        .mfa()
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: api.realm,
            access_token: SecretString::new(token.expose_secret()),
            password: SecretString::new(PASSWORD),
            issuer: "api.example".to_owned(),
        })
        .await?;
    let activation = api
        .kit
        .mfa()
        .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
            realm_id: api.realm,
            access_token: SecretString::new(token.expose_secret()),
            enrollment_id: enrollment.id,
            code: SecretString::new(totp(enrollment.base32_secret.expose_secret())?),
            trust_current_device: false,
        })
        .await?;
    let recovery = activation
        .recovery_codes
        .first()
        .ok_or("no recovery code")?;
    api.kit
        .iam()
        .bootstrap_realm(IamAdminProof::new(
            api.realm,
            SecretString::new(token.expose_secret()),
            MfaManagementProof {
                password: SecretString::new(PASSWORD),
                second_factor: SecondFactorProof::RecoveryCode(SecretString::new(
                    recovery.expose_secret(),
                )),
            },
        ))
        .await?;

    let granted = call(&api.app, "/roles", &[&bearer(&token)]).await?;
    assert_eq!(granted.status, StatusCode::OK);
    assert_eq!(granted.body, json!({ "allowed": true }));

    let denied = call(&api.app, "/billing", &[&bearer(&token)]).await?;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.error(), Some("request_rejected"));

    // Another account of the realm holds no administration permission.
    let other = signed_in(&api, "member@example.com").await?;
    let reply = call(&api.app, "/roles", &[&bearer(&other)]).await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn a_disabled_account_loses_access_at_once() -> TestResult {
    let api = api().await?;
    let token = signed_in(&api, "di@example.com").await?;
    let user_id = api
        .kit
        .authentication()
        .validate_access(api.realm, &token)
        .await?
        .user
        .id;
    assert!(api.kit.identity().disable(api.realm, user_id).await?);
    let reply = call(&api.app, "/me", &[&bearer(&token)]).await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        reply.challenge.as_deref(),
        Some("Bearer error=\"invalid_token\"")
    );
    let code = api
        .kit
        .authentication()
        .validate_access(api.realm, &token)
        .await
        .err()
        .map(|error: AuthError| error.code());
    assert!(code.is_some_and(|code| code != ErrorCode::StorageUnavailable));
    Ok(())
}
