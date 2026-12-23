//! Request parsing and cookies of the browser routes, byte-for-byte the
//! rules of the TypeScript BFF (`packages/bff/src/index.ts`).

use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, SecondsFormat, Utc};
use rand_core::{OsRng, RngCore};
use sdk_auth::AuthError;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use super::State;

const CSRF_HEADER: HeaderName = HeaderName::from_static("x-csrf-token");
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// `^[A-Za-z0-9_-]{32,512}$`: CSRF tokens, cookie handles and email links.
pub(super) fn valid_token(value: &str) -> bool {
    (32..=512).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// 32 random bytes, base64url without padding.
pub(super) fn random_token() -> Result<String, AuthError> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    OsRng
        .try_fill_bytes(bytes.as_mut())
        .map_err(|_| AuthError::crypto_failure())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes.as_ref()))
}

/// Length as JavaScript counts it (UTF-16 code units), so both servers
/// accept exactly the same inputs.
pub(super) fn js_len(value: &str) -> usize {
    value.encode_utf16().count()
}

/// `String.prototype.trim`: Unicode white space plus the byte-order mark.
pub(super) fn js_trim(value: &str) -> &str {
    value.trim_matches(|character: char| character.is_whitespace() || character == '\u{feff}')
}

/// `Date.prototype.toISOString`.
pub(super) fn iso(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The value of a header sent exactly once. A repeated header reads as
/// absent, like the comma-joined value a Fetch `Headers.get` would compare.
fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

/// A cookie sent exactly once; a name sent twice (cookie tossing from a
/// sibling subdomain) reads as absent.
pub(super) fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for header in headers.get_all(COOKIE) {
        let header = String::from_utf8_lossy(header.as_bytes());
        for part in header.split(';') {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            if key.trim() != name {
                continue;
            }
            if found.is_some() {
                return None;
            }
            found = Some(value.trim().to_owned());
        }
    }
    found
}

/// `SameSite` attribute of a cookie.
#[derive(Clone, Copy)]
pub(super) enum SameSite {
    Lax,
    Strict,
    /// Only for the callback of a provider that posts a form from its site.
    #[cfg(feature = "oauth")]
    None,
}

impl SameSite {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
            #[cfg(feature = "oauth")]
            Self::None => "None",
        }
    }
}

fn append_cookie(response: &mut Response, cookie: &str) {
    // Names and values are this module's own constants and base64url
    // tokens, which are always valid header bytes.
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(SET_COOKIE, value);
    }
}

/// Whole seconds until `expires_at`, rounded up, at least one.
pub(super) fn seconds_until_ceil(expires_at: DateTime<Utc>) -> u64 {
    let millis = (expires_at - Utc::now()).num_milliseconds().max(0);
    u64::try_from(millis).unwrap_or(0).div_ceil(1_000).max(1)
}

/// Whole seconds until `expires_at`, rounded down, at least one.
pub(super) fn seconds_until_floor(expires_at: DateTime<Utc>) -> u64 {
    let millis = (expires_at - Utc::now()).num_milliseconds().max(0);
    (u64::try_from(millis).unwrap_or(0) / 1_000).max(1)
}

impl State {
    /// A token-shaped cookie of this BFF, sent once.
    pub(super) fn cookie(&self, headers: &HeaderMap, name: &str) -> Option<String> {
        read_cookie(headers, name).filter(|value| valid_token(value))
    }

    pub(super) fn set_cookie(
        &self,
        response: &mut Response,
        name: &str,
        value: &str,
        http_only: bool,
        max_age: Option<u64>,
        same_site: SameSite,
    ) {
        let max_age = max_age.map_or_else(String::new, |seconds| format!("Max-Age={seconds}; "));
        let http_only = if http_only { "HttpOnly; " } else { "" };
        let secure = if self.config.secure { "Secure; " } else { "" };
        append_cookie(
            response,
            &format!(
                "{name}={value}; Path=/; {max_age}{http_only}{secure}SameSite={}; Priority=High",
                same_site.as_str()
            ),
        );
    }

    pub(super) fn clear_cookie(
        &self,
        response: &mut Response,
        name: &str,
        http_only: bool,
        same_site: SameSite,
    ) {
        let http_only = if http_only { "HttpOnly; " } else { "" };
        let secure = if self.config.secure { "Secure; " } else { "" };
        append_cookie(
            response,
            &format!(
                "{name}=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; {http_only}{secure}SameSite={}",
                same_site.as_str()
            ),
        );
    }

    pub(super) fn clear_session_cookie(&self, response: &mut Response) {
        self.clear_cookie(response, &self.cookies.session, true, SameSite::Lax);
    }

    /// This browser's session ends by its own request: the session cookie goes
    /// and, when configured, `Clear-Site-Data` asks the browser to drop the
    /// site's local data. Never call it for a passive expiry or a refusal.
    pub(super) fn end_browser_session(&self, response: &mut Response) {
        self.clear_session_cookie(response);
        if let Some(value) = &self.config.clear_site_data {
            response
                .headers_mut()
                .insert(HeaderName::from_static("clear-site-data"), value.clone());
        }
    }

    pub(super) fn clear_pending_cookie(&self, response: &mut Response) {
        self.clear_cookie(response, &self.cookies.pending, true, SameSite::Strict);
    }

    /// A mutation must come from the exact public origin, from a same-origin
    /// fetch, and carry the double-submit CSRF token in a header.
    pub(super) fn valid_mutation(&self, headers: &HeaderMap) -> bool {
        if single(headers, &ORIGIN) != Some(self.config.origin.as_str()) {
            return false;
        }
        if headers.contains_key(SEC_FETCH_SITE)
            && single(headers, &SEC_FETCH_SITE) != Some("same-origin")
        {
            return false;
        }
        let Some(cookie) = self.cookie(headers, &self.cookies.csrf) else {
            return false;
        };
        let Some(header) = single(headers, &CSRF_HEADER).filter(|value| valid_token(value)) else {
            return false;
        };
        cookie.as_bytes().ct_eq(header.as_bytes()).into()
    }

    /// Waits until `started + floor`, so the answers that must not reveal
    /// whether an account exists take the same time either way.
    pub(super) async fn floored(&self, started: Instant, response: Response) -> Response {
        tokio::time::sleep_until(started + self.config.generic_response_floor).await;
        response
    }
}

/// A JSON object body. String values, nested ones included, are wiped when
/// dropped: they carry passwords and one-time codes.
pub(super) struct JsonObject(Map<String, Value>);

fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(fields) => fields.values_mut().for_each(wipe),
        _ => {}
    }
}

impl Drop for JsonObject {
    fn drop(&mut self) {
        self.0.values_mut().for_each(wipe);
    }
}

/// Read access to a JSON object nested in a body.
#[derive(Clone, Copy)]
pub(super) struct Fields<'a>(&'a Map<String, Value>);

impl<'a> Fields<'a> {
    #[cfg(test)]
    pub(super) const fn new(fields: &'a Map<String, Value>) -> Self {
        Self(fields)
    }

    /// Every key is one of `allowed`.
    pub(super) fn only(self, allowed: &[&str]) -> bool {
        self.0.keys().all(|key| allowed.contains(&key.as_str()))
    }

    /// The string under `key`, or `""` for any other type.
    pub(super) fn text(self, key: &str) -> &'a str {
        self.0.get(key).and_then(Value::as_str).unwrap_or("")
    }

    /// Whether `key` is present, whatever its value.
    pub(super) fn has(self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    /// The object as JSON text.
    pub(super) fn to_json(self) -> String {
        serde_json::to_string(self.0).unwrap_or_default()
    }
}

impl JsonObject {
    /// Whether `key` is present, whatever its value.
    pub(super) fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    /// The whole body, read like a nested object.
    #[cfg(feature = "oauth")]
    pub(super) const fn fields(&self) -> Fields<'_> {
        Fields(&self.0)
    }

    /// The object under `key`, if it is one.
    pub(super) fn object(&self, key: &str) -> Option<Fields<'_>> {
        self.0.get(key).and_then(Value::as_object).map(Fields)
    }

    /// Every key is one of `allowed`.
    pub(super) fn only(&self, allowed: &[&str]) -> bool {
        self.0.keys().all(|key| allowed.contains(&key.as_str()))
    }

    /// The string under `key`, or `""` for any other type.
    pub(super) fn text(&self, key: &str) -> &str {
        self.0.get(key).and_then(Value::as_str).unwrap_or("")
    }

    /// An optional boolean: `Some(false)` when absent, `None` when present
    /// with another type (including `null`).
    pub(super) fn flag(&self, key: &str) -> Option<bool> {
        match self.0.get(key) {
            None => Some(false),
            Some(value) => value.as_bool(),
        }
    }

    /// Exactly `true`.
    pub(super) fn is_true(&self, key: &str) -> bool {
        self.0.get(key).and_then(Value::as_bool) == Some(true)
    }
}

/// A body of `media_type` and at most `limit` bytes.
async fn read_body(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    media_type: &str,
) -> Option<Bytes> {
    let sent = single(headers, &CONTENT_TYPE)?.split(';').next()?.trim();
    if !sent.eq_ignore_ascii_case(media_type) {
        return None;
    }
    if let Some(declared) =
        single(headers, &CONTENT_LENGTH).and_then(|value| value.trim().parse::<u64>().ok())
        && declared > u64::try_from(limit).unwrap_or(u64::MAX)
    {
        return None;
    }
    to_bytes(body, limit).await.ok()
}

/// Reads an `application/json` object of at most `limit` bytes.
pub(super) async fn read_json(headers: &HeaderMap, body: Body, limit: usize) -> Option<JsonObject> {
    let bytes = read_body(headers, body, limit, "application/json").await?;
    match serde_json::from_slice::<Value>(&bytes).ok()? {
        Value::Object(map) => Some(JsonObject(map)),
        _ => None,
    }
}

/// Reads a URL-encoded form of at most `limit` bytes.
#[cfg(feature = "oauth")]
pub(super) async fn read_form(headers: &HeaderMap, body: Body, limit: usize) -> Option<Bytes> {
    read_body(headers, body, limit, "application/x-www-form-urlencoded").await
}

/// Longest response floor accepted, the same cap as the TypeScript BFF.
pub(super) const MAX_RESPONSE_FLOOR: Duration = Duration::from_secs(5);

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            if let Ok(value) = HeaderValue::from_str(value) {
                map.append(HeaderName::from_static(name), value);
            }
        }
        map
    }

    #[test]
    fn tokens_follow_the_shared_pattern() -> Result<(), AuthError> {
        let token = random_token()?;
        assert_eq!(token.len(), 43);
        assert!(valid_token(&token));
        assert!(!valid_token(&"a".repeat(31)));
        assert!(valid_token(&"a".repeat(512)));
        assert!(!valid_token(&"a".repeat(513)));
        assert!(!valid_token(&format!("{}=", "a".repeat(40))));
        assert_ne!(random_token()?, token);
        Ok(())
    }

    #[test]
    fn a_cookie_sent_twice_reads_as_absent() {
        let one = headers(&[("cookie", "a=1; b=2")]);
        assert_eq!(read_cookie(&one, "b").as_deref(), Some("2"));
        assert_eq!(read_cookie(&one, "c"), None);
        let tossed = headers(&[("cookie", "a=1; b=2"), ("cookie", "b=3")]);
        assert_eq!(read_cookie(&tossed, "b"), None);
        let same_header = headers(&[("cookie", "b=2; b=3")]);
        assert_eq!(read_cookie(&same_header, "b"), None);
    }

    #[test]
    fn lengths_and_trimming_match_javascript() {
        assert_eq!(js_len("é"), 1);
        assert_eq!(js_len("😀"), 2);
        assert_eq!(js_trim("\u{feff} a@b.c \n"), "a@b.c");
        let time = DateTime::parse_from_rfc3339("2026-12-07T10:00:00Z")
            .map(|time| time.with_timezone(&Utc))
            .unwrap_or_default();
        assert_eq!(iso(time), "2026-12-07T10:00:00.000Z");
    }

    #[tokio::test]
    async fn json_bodies_are_typed_and_bounded() {
        let json = headers(&[("content-type", "application/json; charset=utf-8")]);
        let parsed = read_json(&json, Body::from(r#"{"a":"x","b":true}"#), 64).await;
        assert!(parsed.as_ref().is_some_and(|body| body.only(&["a", "b"])));
        assert!(parsed.as_ref().is_some_and(|body| !body.only(&["a"])));
        assert_eq!(parsed.as_ref().map(|body| body.text("a")), Some("x"));
        assert_eq!(parsed.as_ref().and_then(|body| body.flag("b")), Some(true));
        assert_eq!(parsed.as_ref().and_then(|body| body.flag("c")), Some(false));

        let null_flag = read_json(&json, Body::from(r#"{"b":null}"#), 64).await;
        assert_eq!(null_flag.and_then(|body| body.flag("b")), None);
        assert!(read_json(&json, Body::from("[1]"), 64).await.is_none());
        assert!(
            read_json(&json, Body::from(r#"{"a":"xxxxxxxx"}"#), 8)
                .await
                .is_none()
        );
        let text = headers(&[("content-type", "text/plain")]);
        assert!(read_json(&text, Body::from("{}"), 64).await.is_none());
        let declared = headers(&[
            ("content-type", "application/json"),
            ("content-length", "99"),
        ]);
        assert!(read_json(&declared, Body::from("{}"), 64).await.is_none());
    }
}
