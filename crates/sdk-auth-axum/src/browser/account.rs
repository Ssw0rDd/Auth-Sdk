//! Account routes behind a browser session: the security summary, the
//! session list and session revocation.
//!
//! Each route reads the session under its lease, so a concurrent refresh
//! cannot race it, and answers like the TypeScript BFF:
//!
//! - **No session cookie:** `401 authentication_required`.
//! - **Session ended:** the same, and the cookie leaves.
//! - **Token rejected by the core:** `401 authentication_failed`.
//! - **Undecided** (store, crypto): `503`, with `Retry-After` when a
//!   bounded pool is only full.

use axum::extract::{Request, State as Extract};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use chrono::Utc;
use sdk_auth::AuthError;
use sdk_auth::types::{Session, SessionId};
use serde::Serialize;

use super::http::{iso, js_len, read_json};
use super::registration::drop_ceremonies;
use super::session::{Resolved, resolve_locked};
use super::{
    Failure, LEASE, Shared, State, failure, invalid_input, invalid_request, not_found_response,
    password_change_required, password_reset_required, request_rejected, unavailable,
};
use crate::response::{breach_unavailable, busy, empty, json, problem, rate_limited};
use crate::store::Lease;

/// Sessions per page, as in the TypeScript BFF.
const PAGE: usize = 32;
/// Longest device name shown, in UTF-16 units.
const MAX_DEVICE_NAME: usize = 255;

/// A browser session opened for one account operation. Its lease is held
/// until the response is built.
pub(super) struct Opened {
    _lease: Lease,
    /// Cookie handle of the browser session.
    pub(super) handle: String,
    pub(super) session: Resolved,
}

pub(super) fn authentication_required() -> Response {
    problem(StatusCode::UNAUTHORIZED, "authentication_required")
}

/// How an account route answers a core error.
pub(super) fn answer(error: &AuthError) -> Response {
    match failure(error) {
        Failure::RateLimited => rate_limited(1),
        Failure::InvalidInput => invalid_input(error),
        Failure::Rejected => problem(StatusCode::UNAUTHORIZED, "authentication_failed"),
        // The session stays and no link goes out: the client starts the
        // reset.
        Failure::PasswordChangeRequired => password_change_required(),
        Failure::PasswordResetRequired => password_reset_required(),
        Failure::Busy => busy(),
        Failure::SourceDown => breach_unavailable(),
        Failure::Unavailable => unavailable(),
    }
}

pub(super) async fn open(state: &State, headers: &HeaderMap) -> Result<Opened, Response> {
    let Some(handle) = state.cookie(headers, &state.cookies.session) else {
        return Err(authentication_required());
    };
    let lease = state
        .sessions
        .lease(&handle, LEASE)
        .await
        .map_err(|_| unavailable())?;
    match resolve_locked(state, &handle).await {
        Ok(Some(session)) => Ok(Opened {
            _lease: lease,
            handle,
            session,
        }),
        Ok(None) => {
            let mut response = authentication_required();
            state.clear_session_cookie(&mut response);
            Err(response)
        }
        Err(error) => Err(answer(&error)),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecurityView {
    email_verified: bool,
    has_password: bool,
    mfa_enabled: bool,
}

/// `GET /account/security`: what the account has, read from the store.
pub(super) async fn security(Extract(state): Extract<Shared>, headers: HeaderMap) -> Response {
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    match state
        .kit
        .identity()
        .security_state(state.config.realm_id, &opened.session.access)
        .await
    {
        Ok(view) => json(
            StatusCode::OK,
            &SecurityView {
                email_verified: view.email_verified,
                has_password: view.has_password,
                mfa_enabled: view.mfa_enabled,
            },
        ),
        Err(error) => answer(&error),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionView {
    id: String,
    current: bool,
    created_at: String,
    last_seen_at: String,
    expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionPage {
    sessions: Vec<SessionView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
}

/// A UUID as the TypeScript BFF accepts one: hyphenated, version 1 to 8,
/// RFC 4122 variant.
pub(super) fn uuid_shaped(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            14 => (b'1'..=b'8').contains(byte),
            19 => matches!(byte.to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_hexdigit(),
        })
}

fn session_id(value: &str) -> Option<SessionId> {
    if uuid_shaped(value) {
        SessionId::parse(value).ok()
    } else {
        None
    }
}

/// The query of `GET /sessions`: nothing, or exactly one `cursor` holding a
/// session id. `None` for anything else.
fn cursor(uri: &Uri) -> Option<Option<SessionId>> {
    let mut cursor = None;
    for (key, value) in url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()) {
        if key != "cursor" || cursor.is_some() {
            return None;
        }
        cursor = Some(session_id(&value)?);
    }
    Some(cursor)
}

fn session_view(session: &Session, current: SessionId) -> SessionView {
    SessionView {
        id: session.id.to_string(),
        current: session.id == current,
        created_at: iso(session.created_at),
        last_seen_at: iso(session.last_seen_at),
        expires_at: iso(session.expires_at),
        device_name: session
            .device
            .name
            .clone()
            .filter(|name| js_len(name) <= MAX_DEVICE_NAME),
    }
}

/// `GET /sessions[?cursor=<id>]`: the account's active sessions, newest
/// first, 32 a page. `nextCursor` is the last id of a full page.
pub(super) async fn list(
    Extract(state): Extract<Shared>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let Some(cursor) = cursor(&uri) else {
        return invalid_request();
    };
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let mut sessions = match state
        .kit
        .sessions()
        .list(state.config.realm_id, &opened.session.access)
        .await
    {
        Ok(sessions) => sessions,
        Err(error) => return answer(&error),
    };
    let now = Utc::now();
    sessions.retain(|session| session.revoked_at.is_none() && session.expires_at > now);
    sessions.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| right.id.as_uuid().cmp(&left.id.as_uuid()))
    });
    let start = match cursor {
        None => 0,
        Some(cursor) => match sessions.iter().position(|session| session.id == cursor) {
            Some(index) => index + 1,
            // That session ended between two pages.
            None => return invalid_request(),
        },
    };
    let more = sessions.len() > start + PAGE;
    let page: Vec<SessionView> = sessions
        .iter()
        .skip(start)
        .take(PAGE)
        .map(|session| session_view(session, opened.session.session_id))
        .collect();
    let next_cursor = if more {
        page.last().map(|session| session.id.clone())
    } else {
        None
    };
    json(
        StatusCode::OK,
        &SessionPage {
            sessions: page,
            next_cursor,
        },
    )
}

/// Deletes the browser session record; the SDK session is already revoked,
/// so a failure only leaves a record that no longer validates.
pub(super) async fn forget(state: &State, handle: &str, response: &mut Response) {
    if state.sessions.delete(handle).await.is_err() {
        tracing::debug!("browser session record left to expire after revocation");
    }
    state.end_browser_session(response);
}

/// `POST /sessions/revoke` `{"id"}`: ends one session of the account; `404`
/// when the account has no such active session. Ending the current one
/// signs this browser out.
pub(super) async fn revoke(Extract(state): Extract<Shared>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if !state.valid_mutation(&parts.headers) {
        return request_rejected();
    }
    let Some(body) = read_json(&parts.headers, body, state.config.max_json_bytes).await else {
        return invalid_request();
    };
    let target = match (body.only(&["id"]), session_id(body.text("id"))) {
        (true, Some(target)) => target,
        _ => return invalid_request(),
    };
    let opened = match open(&state, &parts.headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    match state
        .kit
        .sessions()
        .revoke(state.config.realm_id, &opened.session.access, target)
        .await
    {
        Ok(false) => not_found_response(),
        Ok(true) if target == opened.session.session_id => {
            let mut response = empty(StatusCode::NO_CONTENT);
            forget(&state, &opened.handle, &mut response).await;
            response
        }
        Ok(true) => empty(StatusCode::NO_CONTENT),
        Err(error) => answer(&error),
    }
}

/// `POST /sessions/revoke-others`: ends every other session of the account
/// and returns how many were active.
pub(super) async fn revoke_others(Extract(state): Extract<Shared>, headers: HeaderMap) -> Response {
    if !state.valid_mutation(&headers) {
        return request_rejected();
    }
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    match state
        .kit
        .sessions()
        .revoke_others(state.config.realm_id, &opened.session.access)
        .await
    {
        Ok(revoked) => json(StatusCode::OK, &serde_json::json!({ "revoked": revoked })),
        Err(error) => answer(&error),
    }
}

/// `POST /logout/all`: ends every session of the account, this one
/// included, and the sign-in steps this browser has under way.
pub(super) async fn logout_everywhere(
    Extract(state): Extract<Shared>,
    headers: HeaderMap,
) -> Response {
    if !state.valid_mutation(&headers) {
        return request_rejected();
    }
    let opened = match open(&state, &headers).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    if let Err(error) = state
        .kit
        .sessions()
        .revoke_all(state.config.realm_id, &opened.session.access)
        .await
    {
        return answer(&error);
    }
    let mut response = empty(StatusCode::NO_CONTENT);
    forget(&state, &opened.handle, &mut response).await;
    drop(opened);
    drop_ceremonies(&state, &headers, &mut response).await;
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_follow_the_typescript_pattern() {
        assert!(session_id("0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e").is_some());
        assert!(session_id("0192F0C4-5B1E-7C4A-9D2E-3F4A5B6C7D8E").is_some());
        for refused in [
            "",
            "invalid",
            "0192f0c45b1e7c4a9d2e3f4a5b6c7d8e",
            "{0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e}",
            "0192f0c4-5b1e-0c4a-9d2e-3f4a5b6c7d8e",
            "0192f0c4-5b1e-7c4a-7d2e-3f4a5b6c7d8e",
            "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8g",
            "urn:uuid:0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e",
        ] {
            assert!(session_id(refused).is_none(), "{refused}");
        }
    }

    #[test]
    fn the_session_query_takes_one_cursor_and_nothing_else() {
        let id = "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e";
        let parse = |query: &str| -> Option<Option<SessionId>> {
            let uri: Uri = format!("/sessions{query}").parse().ok()?;
            cursor(&uri)
        };
        assert_eq!(parse(""), Some(None));
        assert_eq!(parse("?"), Some(None));
        assert_eq!(
            parse(&format!("?cursor={id}")),
            Some(SessionId::parse(id).ok())
        );
        for refused in [
            "?cursor=invalid".to_owned(),
            "?cursor=".to_owned(),
            "?owner=someone-else".to_owned(),
            format!("?cursor={id}&cursor={id}"),
            format!("?cursor={id}&x=1"),
        ] {
            assert_eq!(parse(&refused), None, "{refused}");
        }
    }
}
