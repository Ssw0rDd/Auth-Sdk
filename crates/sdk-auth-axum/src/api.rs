//! Protecting your own routes with SDK-Auth access tokens.
//!
//! ```ignore
//! async fn invoices(user: AuthUser) -> Result<String, Response> {
//!     user.require("billing:read").await?;
//!     Ok(format!("invoices of {}", user.user().id))
//! }
//! let app = Router::new()
//!     .route("/invoices", get(invoices))
//!     .with_state(ApiAuth::new(kit, realm_id));
//! ```

use std::fmt;
use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use sdk_auth::types::{RealmId, SecretString, Session, User};
use sdk_auth::{
    AccessValidation, AuthError, AuthKit, AuthorizationCredential, AuthorizeRequest, ErrorCode,
};
use sdk_auth_authorization::PermissionKey;

use crate::response::{busy, problem, rate_limited};

/// What the extractors need: the kit and the realm your API serves.
#[derive(Clone)]
pub struct ApiAuth {
    kit: Arc<AuthKit>,
    realm_id: RealmId,
}

impl ApiAuth {
    /// Binds the extractors to one realm.
    #[must_use]
    pub const fn new(kit: Arc<AuthKit>, realm_id: RealmId) -> Self {
        Self { kit, realm_id }
    }
}

impl fmt::Debug for ApiAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApiAuth")
            .field("realm_id", &self.realm_id)
            .finish_non_exhaustive()
    }
}

/// A request that carried a valid `Authorization: Bearer <access token>`.
///
/// Rejects with `401` and `WWW-Authenticate: Bearer` when the header is
/// missing, malformed, expired or revoked; `429` when rate limited; `503`
/// when the store is unavailable, with `Retry-After` when it is only busy.
/// The token never appears in a response.
pub struct AuthUser {
    validation: AccessValidation,
    token: SecretString,
    auth: ApiAuth,
}

impl AuthUser {
    /// The authenticated user.
    #[must_use]
    pub const fn user(&self) -> &User {
        &self.validation.user
    }

    /// The session the token belongs to.
    #[must_use]
    pub const fn session(&self) -> &Session {
        &self.validation.session
    }

    /// Requires one exact IAM permission. Rejects with `403 request_rejected`
    /// when the user lacks it.
    pub async fn require(&self, permission: &str) -> Result<(), Response> {
        let permission = PermissionKey::parse(permission)
            .map_err(|_| problem(StatusCode::INTERNAL_SERVER_ERROR, "temporarily_unavailable"))?;
        let request = AuthorizeRequest::new(
            self.auth.realm_id,
            AuthorizationCredential::UserAccessToken(SecretString::new(self.token.expose_secret())),
            permission,
        );
        match self.auth.kit.authorization().authorize(request).await {
            Ok(_) => Ok(()),
            Err(error) if error.code() == ErrorCode::PermissionDenied => {
                Err(problem(StatusCode::FORBIDDEN, "request_rejected"))
            }
            Err(error) => Err(rejection(&error)),
        }
    }
}

impl fmt::Debug for AuthUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthUser")
            .field("user_id", &self.validation.user.id)
            .field("session_id", &self.validation.session.id)
            .finish_non_exhaustive()
    }
}

impl<S> FromRequestParts<S> for AuthUser
where
    ApiAuth: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = ApiAuth::from_ref(state);
        let token = bearer(parts).ok_or_else(|| unauthorized(false))?;
        match auth
            .kit
            .authentication()
            .validate_access(auth.realm_id, &token)
            .await
        {
            Ok(validation) => Ok(Self {
                validation,
                token,
                auth,
            }),
            Err(error) => Err(rejection(&error)),
        }
    }
}

/// The token of the single `Authorization: Bearer` header, if well formed.
fn bearer(parts: &Parts) -> Option<SecretString> {
    let mut values = parts.headers.get_all(AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let value = value.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.len() > 4_096
        || !token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    Some(SecretString::new(token))
}

/// `401` with the RFC 6750 challenge. `invalid_token` only when a token was
/// presented, so a missing header is not reported as an error.
fn unauthorized(presented: bool) -> Response {
    let mut response = problem(StatusCode::UNAUTHORIZED, "authentication_required");
    let challenge = if presented {
        "Bearer error=\"invalid_token\""
    } else {
        "Bearer"
    };
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
    response
}

fn rejection(error: &AuthError) -> Response {
    match error.code() {
        ErrorCode::RateLimited => rate_limited(1),
        ErrorCode::PoolExhausted => busy(),
        ErrorCode::StorageUnavailable
        | ErrorCode::DependencyUnavailable
        | ErrorCode::SchemaIncompatible
        | ErrorCode::MigrationIncomplete
        | ErrorCode::RealmNotInitialized
        | ErrorCode::CryptoFailure
        | ErrorCode::Misconfigured
        | ErrorCode::Internal
        | ErrorCode::OutboxClaimInvalid => {
            problem(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        _ => unauthorized(true),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Request;
    use axum::http::header::RETRY_AFTER;

    use super::*;

    fn parts(values: &[&str]) -> Parts {
        let mut builder = Request::builder();
        for value in values {
            builder = builder.header(AUTHORIZATION, *value);
        }
        let (parts, ()) = builder
            .body(())
            .map(Request::into_parts)
            .unwrap_or_else(|_| {
                let (parts, ()) = Request::new(()).into_parts();
                (parts, ())
            });
        parts
    }

    #[test]
    fn only_one_well_formed_bearer_header_is_accepted() {
        assert!(bearer(&parts(&["Bearer abc.DEF-123"])).is_some());
        assert!(bearer(&parts(&["bearer abc"])).is_some());
        assert!(bearer(&parts(&[])).is_none());
        assert!(bearer(&parts(&["Basic abc"])).is_none());
        assert!(bearer(&parts(&["Bearer "])).is_none());
        assert!(bearer(&parts(&["Bearer a b"])).is_none());
        assert!(bearer(&parts(&["Bearer abc", "Bearer def"])).is_none());
        let long = format!("Bearer {}", "a".repeat(4_097));
        assert!(bearer(&parts(&[&long])).is_none());
    }

    #[test]
    fn a_missing_token_is_not_reported_as_invalid() {
        let missing = unauthorized(false);
        let invalid = unauthorized(true);
        assert_eq!(
            missing.headers().get(WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer"))
        );
        assert_eq!(
            invalid.headers().get(WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer error=\"invalid_token\""))
        );
    }

    #[test]
    fn only_a_full_pool_asks_for_a_retry() {
        for full in [AuthError::hashing_busy(), AuthError::pool_exhausted()] {
            let response = rejection(&full);
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response.headers().get(RETRY_AFTER),
                Some(&HeaderValue::from_static("1"))
            );
        }
        for down in [
            AuthError::storage_unavailable(),
            AuthError::dependency_unavailable(),
        ] {
            let response = rejection(&down);
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers().get(RETRY_AFTER), None);
        }
    }
}
