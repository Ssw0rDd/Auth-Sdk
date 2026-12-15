//! Responses shared by every route: the security headers and error bodies of
//! `docs/openapi/bff.yaml`, identical to the TypeScript BFF's.

use axum::body::Body;
use axum::http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, PRAGMA, REFERRER_POLICY,
    RETRY_AFTER, VARY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use sdk_auth::PasswordRejectedReason;
use serde::Serialize;

const CROSS_ORIGIN_RESOURCE_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-resource-policy");
const CROSS_ORIGIN_OPENER_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-opener-policy");
const PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");

/// Adds the headers every auth response carries: never cached, never framed,
/// never sniffed, never sent with a referrer, in a browsing context of its
/// own. The permissions policy leaves the passkey features at their default.
pub fn security_headers(headers: &mut HeaderMap) {
    for (name, value) in [
        (CACHE_CONTROL, "no-store, max-age=0"),
        (
            CONTENT_SECURITY_POLICY,
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
        (CROSS_ORIGIN_OPENER_POLICY, "same-origin"),
        (CROSS_ORIGIN_RESOURCE_POLICY, "same-origin"),
        (
            PERMISSIONS_POLICY,
            "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
        ),
        (PRAGMA, "no-cache"),
        (REFERRER_POLICY, "no-referrer"),
        (VARY, "Origin, Sec-Fetch-Site"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (X_FRAME_OPTIONS, "DENY"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

fn response(status: StatusCode, body: Body) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    security_headers(response.headers_mut());
    response
}

/// JSON body with the security headers.
pub fn json<T: Serialize>(status: StatusCode, body: &T) -> Response {
    match serde_json::to_vec(body) {
        Ok(bytes) => {
            let mut response = response(status, Body::from(bytes));
            response.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            );
            response
        }
        Err(_) => problem(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    }
}

/// Empty body (`204`, `202` without detail).
pub(crate) fn empty(status: StatusCode) -> Response {
    response(status, Body::empty())
}

#[derive(Serialize)]
struct Problem {
    error: &'static str,
}

/// `{"error": code}`, the only error shape of the browser contract.
pub fn problem(status: StatusCode, code: &'static str) -> Response {
    json(status, &Problem { error: code })
}

#[derive(Serialize)]
struct PasswordRejected {
    error: &'static str,
    reason: PasswordRejectedReason,
}

/// `400 {"error":"password_rejected","reason":...}`, byte for byte the
/// TypeScript BFF's. Only the closed reason leaves. For one release a
/// compromised password keeps the `password_compromised` code, with the
/// reason added.
pub(crate) fn password_rejected(reason: PasswordRejectedReason) -> Response {
    let error = match reason {
        PasswordRejectedReason::Compromised => "password_compromised",
        PasswordRejectedReason::TooShort
        | PasswordRejectedReason::TooLong
        | PasswordRejectedReason::Pattern
        | PasswordRejectedReason::TooCommon
        | PasswordRejectedReason::Context => "password_rejected",
    };
    json(StatusCode::BAD_REQUEST, &PasswordRejected { error, reason })
}

/// `429 rate_limited` with `Retry-After`.
pub(crate) fn rate_limited(retry_after_seconds: u64) -> Response {
    let mut response = problem(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    response.headers_mut().insert(
        RETRY_AFTER,
        HeaderValue::from(retry_after_seconds.clamp(1, 3_600)),
    );
    response
}

/// `503 temporarily_unavailable` with `Retry-After: 1`, for a bounded pool
/// (password hashing or storage connections) that stayed full: the server is
/// busy, not broken. The TypeScript BFF sends the same answer.
pub(crate) fn busy() -> Response {
    let mut response = problem(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

/// `503 temporarily_unavailable` with `Retry-After: 5`, for a new password
/// the breach source could not look up while the check is `strict`. The
/// TypeScript BFF sends the same answer.
pub(crate) fn breach_unavailable() -> Response {
    let mut response = problem(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    response
}

/// `405 method_not_allowed` with `Allow`.
pub(crate) fn method_not_allowed(allow: &'static str) -> Response {
    let mut response = problem(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static(allow));
    response
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;

    #[tokio::test]
    async fn a_password_refusal_is_the_bff_body_byte_for_byte() -> Result<(), axum::Error> {
        for reason in PasswordRejectedReason::ALL {
            let response = password_rejected(reason);
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                response.headers().get(CONTENT_TYPE),
                Some(&HeaderValue::from_static("application/json; charset=utf-8"))
            );
            let body = response.into_body().collect().await?.to_bytes();
            // `JSON.stringify({ error, reason })` in `packages/bff/src/core.ts`.
            let error = if reason == PasswordRejectedReason::Compromised {
                "password_compromised"
            } else {
                "password_rejected"
            };
            assert_eq!(
                body.as_ref(),
                format!(r#"{{"error":"{error}","reason":"{reason}"}}"#).as_bytes()
            );
        }
        Ok(())
    }
}
