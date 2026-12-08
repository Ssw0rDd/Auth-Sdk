use std::time::Duration;

use async_trait::async_trait;
use openidconnect::{PkceCodeChallenge, PkceCodeVerifier, reqwest};
use sdk_auth_core::VerifiedFederatedClaims;
use sdk_auth_error::AuthError;
use sdk_auth_types::SecretString;
use serde::Deserialize;
use url::Url;

use crate::{
    GitHubIdentity, ProviderAdapter, ProviderAuthorizationRequest, ProviderCodeExchange,
    dependency_unavailable, invalid_provider_response, map_github_identity,
    validate_opaque_flow_value, validate_pkce_verifier, validate_redirect_uri,
};

const AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
const TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const USER_URL: &str = "https://api.github.com/user";
const EMAILS_URL: &str = "https://api.github.com/user/emails";
/// Current supported GitHub REST API version.
/// <https://docs.github.com/en/rest/about-the-rest-api/api-versions>
const GITHUB_API_VERSION: &str = "2026-03-10";
const MAX_PROVIDER_BODY_BYTES: usize = 256 * 1024;

/// GitHub OAuth application configuration with a fixed callback.
#[derive(Debug)]
pub struct GitHubProviderConfig {
    client_id: String,
    client_secret: SecretString,
    redirect_uri: String,
    user_agent: String,
}

impl GitHubProviderConfig {
    /// Creates a GitHub sign-in configuration.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
        user_agent: impl Into<String>,
    ) -> Result<Self, AuthError> {
        let client_id = client_id.into();
        let redirect_uri = redirect_uri.into();
        let user_agent = user_agent.into();
        if client_id.is_empty()
            || client_id.len() > 512
            || client_secret.is_empty()
            || user_agent.is_empty()
            || user_agent.len() > 256
            || user_agent.chars().any(char::is_control)
        {
            return Err(AuthError::invalid_input());
        }
        validate_redirect_uri(&redirect_uri)?;
        Ok(Self {
            client_id,
            client_secret,
            redirect_uri,
            user_agent,
        })
    }
}

/// GitHub OAuth adapter that revalidates `/user` after every code exchange.
pub struct GitHubProvider {
    config: GitHubProviderConfig,
    http: reqwest::Client,
    endpoints: Endpoints,
}

/// Where the code exchange goes. Always GitHub's own; only the tests of this
/// crate point it elsewhere.
struct Endpoints {
    token: String,
    user: String,
    emails: String,
}

impl GitHubProvider {
    /// Builds a redirect-disabled Rustls HTTP client.
    pub fn new(config: GitHubProviderConfig) -> Result<Self, AuthError> {
        let http = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| dependency_unavailable())?;
        Ok(Self {
            config,
            http,
            endpoints: Endpoints {
                token: TOKEN_URL.to_owned(),
                user: USER_URL.to_owned(),
                emails: EMAILS_URL.to_owned(),
            },
        })
    }

    /// Points the code exchange at a local test server.
    #[cfg(test)]
    fn with_endpoints(mut self, token: &str, user: &str, emails: &str) -> Self {
        self.endpoints = Endpoints {
            token: token.to_owned(),
            user: user.to_owned(),
            emails: emails.to_owned(),
        };
        self
    }
}

#[async_trait]
impl ProviderAdapter for GitHubProvider {
    fn provider_id(&self) -> &str {
        "github"
    }

    fn authorization_url(&self, request: ProviderAuthorizationRequest) -> Result<Url, AuthError> {
        validate_opaque_flow_value(&request.state)?;
        validate_pkce_verifier(&request.pkce_verifier)?;
        let verifier = PkceCodeVerifier::new(request.pkce_verifier.expose_secret().to_owned());
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        let mut url = Url::parse(AUTHORIZE_URL).map_err(|_| AuthError::invalid_input())?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("scope", "read:user user:email")
            .append_pair("state", request.state.expose_secret())
            .append_pair("code_challenge", challenge.as_str())
            .append_pair("code_challenge_method", "S256");
        Ok(url)
    }

    async fn exchange_code(
        &self,
        request: ProviderCodeExchange,
    ) -> Result<VerifiedFederatedClaims, AuthError> {
        if request.code.is_empty() {
            return Err(invalid_provider_response());
        }
        validate_pkce_verifier(&request.pkce_verifier).map_err(|_| invalid_provider_response())?;
        let mut token_response = self
            .http
            .post(&self.endpoints.token)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&[
                ("client_id", self.config.client_id.as_str()),
                ("client_secret", self.config.client_secret.expose_secret()),
                ("code", request.code.expose_secret()),
                ("redirect_uri", self.config.redirect_uri.as_str()),
                ("code_verifier", request.pkce_verifier.expose_secret()),
            ])
            .send()
            .await
            .map_err(|_| dependency_unavailable())?;
        if !token_response.status().is_success() {
            return Err(invalid_provider_response());
        }
        let token: GitHubTokenResponse = read_json_limited(&mut token_response).await?;
        if !token.token_type.eq_ignore_ascii_case("bearer") || token.access_token.is_empty() {
            return Err(invalid_provider_response());
        }
        let access_token = SecretString::new(token.access_token);
        let mut user_response = self
            .http
            .get(&self.endpoints.user)
            .bearer_auth(access_token.expose_secret())
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header(reqwest::header::USER_AGENT, &self.config.user_agent)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await
            .map_err(|_| dependency_unavailable())?;
        if !user_response.status().is_success() {
            return Err(invalid_provider_response());
        }
        let mut identity: GitHubIdentity = read_json_limited(&mut user_response).await?;
        let mut email_response = self
            .http
            .get(&self.endpoints.emails)
            .bearer_auth(access_token.expose_secret())
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header(reqwest::header::USER_AGENT, &self.config.user_agent)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await
            .map_err(|_| dependency_unavailable())?;
        if email_response.status().is_success() {
            identity.emails = read_json_limited(&mut email_response).await?;
        }
        map_github_identity(identity)
    }
}

#[derive(Deserialize)]
struct GitHubTokenResponse {
    access_token: String,
    token_type: String,
}

async fn read_json_limited<T>(response: &mut reqwest::Response) -> Result<T, AuthError>
where
    T: for<'de> Deserialize<'de>,
{
    if response
        .content_length()
        .is_some_and(|length| length > MAX_PROVIDER_BODY_BYTES as u64)
    {
        return Err(invalid_provider_response());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| dependency_unavailable())?
    {
        if body.len().saturating_add(chunk.len()) > MAX_PROVIDER_BODY_BYTES {
            return Err(invalid_provider_response());
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| invalid_provider_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{Canned, Requests, bind_loopback, seen, serve};
    use sdk_auth_core::EmailEvidenceGrade;
    use sdk_auth_error::ErrorCode;

    const VERIFIER: &str = "verifier-verifier-verifier-verifier-verifier-1234";
    const ACCESS_TOKEN: &str = "gho_test_access_token";

    fn json(body: &str) -> Canned {
        Canned::ok(body.as_bytes().to_vec())
    }

    fn token_ok() -> Canned {
        json(&format!(
            r#"{{"access_token":"{ACCESS_TOKEN}","token_type":"bearer"}}"#
        ))
    }

    fn user_ok() -> Canned {
        json(r#"{"id":42,"login":"octo"}"#)
    }

    const MAILBOX: &str = r#"[
        {"email":"old@example.com","primary":false,"verified":true},
        {"email":"octo@example.com","primary":true,"verified":true}
    ]"#;

    /// A provider whose three endpoints are served by `routes`.
    fn provider(
        routes: Vec<(&'static str, Canned)>,
    ) -> Result<(GitHubProvider, Requests), AuthError> {
        let (listener, base) = bind_loopback()?;
        let requests = serve(listener, routes);
        let config = GitHubProviderConfig::new(
            "client-id",
            SecretString::new("client-secret"),
            "https://app.example.com/auth/github/callback",
            "sdk-auth-test",
        )?;
        let provider = GitHubProvider::new(config)?.with_endpoints(
            &format!("{base}/token"),
            &format!("{base}/user"),
            &format!("{base}/emails"),
        );
        Ok((provider, requests))
    }

    async fn exchange(provider: &GitHubProvider) -> Result<VerifiedFederatedClaims, AuthError> {
        provider
            .exchange_code(ProviderCodeExchange {
                code: SecretString::new("authorization-code"),
                nonce: SecretString::new("unused-nonce-unused-nonce-unused-nonce"),
                pkce_verifier: SecretString::new(VERIFIER),
            })
            .await
    }

    fn code_of(result: Result<VerifiedFederatedClaims, AuthError>) -> Option<ErrorCode> {
        result.err().map(|error| error.code())
    }

    #[tokio::test]
    async fn a_code_exchange_yields_the_id_and_the_verified_primary_email() -> Result<(), AuthError>
    {
        let (provider, _) = provider(vec![
            ("/token", token_ok()),
            ("/user", user_ok()),
            ("/emails", json(MAILBOX)),
        ])?;
        let claims = exchange(&provider).await?;
        assert_eq!(claims.provider_id, "github");
        assert_eq!(claims.subject, "42");
        assert_eq!(claims.email.as_deref(), Some("octo@example.com"));
        assert_eq!(claims.email_evidence, EmailEvidenceGrade::Authoritative);
        Ok(())
    }

    #[tokio::test]
    async fn the_requests_carry_the_secrets_in_headers_and_form_never_in_the_url()
    -> Result<(), AuthError> {
        let (provider, requests) = provider(vec![
            ("/token", token_ok()),
            ("/user", user_ok()),
            ("/emails", json(MAILBOX)),
        ])?;
        exchange(&provider).await?;
        let requests = seen(&requests);
        let lines: Vec<&str> = requests
            .iter()
            .map(|request| request.request_line.as_str())
            .collect();
        assert_eq!(
            lines,
            [
                "POST /token HTTP/1.1",
                "GET /user HTTP/1.1",
                "GET /emails HTTP/1.1"
            ]
        );
        for line in lines {
            assert!(
                !line.contains(ACCESS_TOKEN) && !line.contains("client-secret"),
                "{line}"
            );
        }

        let token = &requests[0];
        assert_eq!(token.header("accept"), Some("application/json"));
        let form: std::collections::BTreeMap<_, _> =
            url::form_urlencoded::parse(token.body.as_bytes())
                .into_owned()
                .collect();
        assert_eq!(form.get("client_id").map(String::as_str), Some("client-id"));
        assert_eq!(
            form.get("client_secret").map(String::as_str),
            Some("client-secret")
        );
        assert_eq!(
            form.get("code").map(String::as_str),
            Some("authorization-code")
        );
        assert_eq!(
            form.get("code_verifier").map(String::as_str),
            Some(VERIFIER)
        );
        assert_eq!(
            form.get("redirect_uri").map(String::as_str),
            Some("https://app.example.com/auth/github/callback")
        );

        for call in &requests[1..] {
            let bearer = format!("Bearer {ACCESS_TOKEN}");
            assert_eq!(call.header("authorization"), Some(bearer.as_str()));
            assert_eq!(call.header("accept"), Some("application/vnd.github+json"));
            assert_eq!(call.header("user-agent"), Some("sdk-auth-test"));
            assert_eq!(
                call.header("x-github-api-version"),
                Some(GITHUB_API_VERSION)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_address_that_is_not_primary_and_verified_is_not_reported() -> Result<(), AuthError>
    {
        for mailbox in [
            r#"[{"email":"a@example.com","primary":true,"verified":false}]"#,
            r#"[{"email":"a@example.com","primary":false,"verified":true}]"#,
            "[]",
        ] {
            let (provider, _) = provider(vec![
                ("/token", token_ok()),
                ("/user", user_ok()),
                ("/emails", json(mailbox)),
            ])?;
            let claims = exchange(&provider).await?;
            assert_eq!(claims.email, None, "{mailbox}");
            assert_eq!(claims.email_evidence, EmailEvidenceGrade::Hint, "{mailbox}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_email_listing_still_signs_in_without_an_email() -> Result<(), AuthError> {
        let (provider, _) = provider(vec![
            ("/token", token_ok()),
            ("/user", user_ok()),
            (
                "/emails",
                Canned {
                    status: 403,
                    ..json("{}")
                },
            ),
        ])?;
        let claims = exchange(&provider).await?;
        assert_eq!((claims.subject.as_str(), claims.email), ("42", None));
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_or_odd_token_answer_stops_before_the_user_lookup() -> Result<(), AuthError> {
        for token in [
            Canned {
                status: 401,
                ..token_ok()
            },
            json(r#"{"access_token":"gho_x","token_type":"mac"}"#),
            json(r#"{"access_token":"","token_type":"bearer"}"#),
            json(r#"{"error":"bad_verification_code"}"#),
            json("<html>no</html>"),
        ] {
            let (provider, requests) = provider(vec![("/token", token)])?;
            assert_eq!(
                code_of(exchange(&provider).await),
                Some(ErrorCode::TokenInvalid)
            );
            assert_eq!(
                seen(&requests).len(),
                1,
                "no lookup after a bad token answer"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_bad_user_answer_is_refused() -> Result<(), AuthError> {
        let oversized = vec![b' '; MAX_PROVIDER_BODY_BYTES + 1];
        for user in [
            Canned {
                status: 500,
                ..user_ok()
            },
            json("<html>maintenance</html>"),
            json(r#"{"id":0,"login":"octo"}"#),
            json(r#"{"id":42,"login":""}"#),
            Canned::ok(oversized.clone()),
            Canned {
                announce_length: false,
                ..Canned::ok(oversized)
            },
        ] {
            let (provider, _) = provider(vec![
                ("/token", token_ok()),
                ("/user", user),
                ("/emails", json(MAILBOX)),
            ])?;
            assert_eq!(
                code_of(exchange(&provider).await),
                Some(ErrorCode::TokenInvalid)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unreadable_email_listing_is_refused_rather_than_ignored() -> Result<(), AuthError> {
        let (provider, _) = provider(vec![
            ("/token", token_ok()),
            ("/user", user_ok()),
            ("/emails", json("<html>maintenance</html>")),
        ])?;
        assert_eq!(
            code_of(exchange(&provider).await),
            Some(ErrorCode::TokenInvalid)
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_unreachable_github_is_a_retryable_outage() -> Result<(), AuthError> {
        let (provider, _) = provider(Vec::new())?;
        // Nothing listens once the server's port is released.
        let (closed, base) = bind_loopback()?;
        drop(closed);
        let provider = provider.with_endpoints(
            &format!("{base}/token"),
            &format!("{base}/user"),
            &format!("{base}/emails"),
        );
        let error = exchange(&provider).await.err();
        assert_eq!(
            error.as_ref().map(AuthError::code),
            Some(ErrorCode::DependencyUnavailable)
        );
        assert!(error.is_some_and(|error| error.retryable()));
        Ok(())
    }

    #[tokio::test]
    async fn a_malformed_callback_is_refused_before_any_request() -> Result<(), AuthError> {
        let (provider, requests) = provider(vec![("/token", token_ok())])?;
        for (code, verifier) in [("", VERIFIER), ("authorization-code", "short")] {
            let refused = provider
                .exchange_code(ProviderCodeExchange {
                    code: SecretString::new(code),
                    nonce: SecretString::new("unused-nonce-unused-nonce-unused-nonce"),
                    pkce_verifier: SecretString::new(verifier),
                })
                .await;
            assert_eq!(code_of(refused), Some(ErrorCode::TokenInvalid), "{code:?}");
        }
        assert!(seen(&requests).is_empty());
        Ok(())
    }
}
