//! Server-side OAuth 2.0 and OpenID Connect provider adapters.
#![cfg_attr(docsrs, feature(doc_cfg))]

use async_trait::async_trait;
use sdk_auth_core::{EmailEvidenceGrade, VerifiedFederatedClaims};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::SecretString;
use serde::Deserialize;
use url::{Host, Url};

mod catalog;
mod github;
mod oidc;
mod registry;
#[cfg(test)]
mod test_http;

pub use catalog::{
    BuiltInProvider, CapabilitySupport, ProviderCapabilities, ProviderDescriptor, ProviderId,
    ProviderProtocol, ProviderResponseMode, built_in_adapter_available, built_in_provider,
};
pub use github::{GitHubProvider, GitHubProviderConfig};
pub use oidc::{OidcProvider, OidcProviderConfig};
pub use registry::ProviderRegistry;

/// Secrets retained by a trusted BFF while constructing an authorization request.
#[derive(Debug)]
pub struct ProviderAuthorizationRequest {
    /// Opaque CSRF state persisted server-side only as a digest.
    pub state: SecretString,
    /// OIDC replay-binding nonce. Non-OIDC providers ignore this value.
    pub nonce: SecretString,
    /// RFC 7636 verifier retained server-side; only its S256 challenge is sent.
    pub pkce_verifier: SecretString,
}

/// Secrets presented to a provider adapter after the BFF consumes callback state.
#[derive(Debug)]
pub struct ProviderCodeExchange {
    /// Temporary authorization code returned by the provider.
    pub code: SecretString,
    /// Original OIDC nonce loaded from trusted server-side state.
    pub nonce: SecretString,
    /// Original RFC 7636 verifier loaded from trusted server-side state.
    pub pkce_verifier: SecretString,
}

/// Verified provider protocol boundary used by the BFF orchestration layer.
#[async_trait]
pub trait ProviderAdapter: Send + Sync {
    /// Stable provider configuration key.
    fn provider_id(&self) -> &str;

    /// Constructs the provider authorization URL with state, nonce and PKCE S256.
    fn authorization_url(&self, request: ProviderAuthorizationRequest) -> Result<Url, AuthError>;

    /// Exchanges a code and returns claims only after protocol verification succeeds.
    async fn exchange_code(
        &self,
        request: ProviderCodeExchange,
    ) -> Result<VerifiedFederatedClaims, AuthError>;
}

#[derive(Debug)]
pub(crate) struct OidcClaims {
    provider_id: String,
    issuer: String,
    subject: String,
    email: Option<String>,
    email_evidence: EmailEvidenceGrade,
}

pub(crate) fn map_oidc_claims(claims: OidcClaims) -> Result<VerifiedFederatedClaims, AuthError> {
    if claims.provider_id.is_empty() || claims.issuer.is_empty() || claims.subject.is_empty() {
        return Err(AuthError::invalid_input());
    }
    Ok(VerifiedFederatedClaims {
        provider_id: claims.provider_id,
        issuer: claims.issuer,
        subject: claims.subject,
        email_evidence: if claims.email.is_some() {
            claims.email_evidence
        } else {
            EmailEvidenceGrade::Hint
        },
        email: claims.email,
    })
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubIdentity {
    id: u64,
    login: String,
    #[serde(skip)]
    emails: Vec<GitHubEmail>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GitHubEmail {
    email: String,
    primary: bool,
    verified: bool,
}

pub(crate) fn map_github_identity(
    identity: GitHubIdentity,
) -> Result<VerifiedFederatedClaims, AuthError> {
    if identity.id == 0
        || identity.login.is_empty()
        || identity.login.len() > 255
        || identity.login.chars().any(char::is_control)
    {
        return Err(AuthError::new(
            ErrorCode::TokenInvalid,
            "provider identity response is invalid",
            false,
        ));
    }
    let email = identity
        .emails
        .into_iter()
        .find(|candidate| candidate.primary && candidate.verified)
        .map(|candidate| candidate.email);
    Ok(VerifiedFederatedClaims {
        provider_id: "github".to_owned(),
        issuer: "https://github.com".to_owned(),
        subject: identity.id.to_string(),
        // GitHub only lists an address as verified after the user proved control of it.
        email_evidence: if email.is_some() {
            EmailEvidenceGrade::Authoritative
        } else {
            EmailEvidenceGrade::Hint
        },
        email,
    })
}

pub(crate) fn invalid_provider_response() -> AuthError {
    AuthError::new(
        ErrorCode::TokenInvalid,
        "provider authentication response is invalid",
        false,
    )
}

pub(crate) fn dependency_unavailable() -> AuthError {
    AuthError::new(
        ErrorCode::DependencyUnavailable,
        "identity provider is temporarily unavailable",
        true,
    )
}

pub(crate) fn validate_redirect_uri(value: &str) -> Result<Url, AuthError> {
    if value
        .chars()
        .any(|character| character == '\\' || character.is_whitespace() || character.is_control())
    {
        return Err(AuthError::invalid_input());
    }
    let url = Url::parse(value).map_err(|_| AuthError::invalid_input())?;
    let loopback = match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(_)) | None => false,
    };
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
    {
        return Err(AuthError::invalid_input());
    }
    Ok(url)
}

pub(crate) fn validate_pkce_verifier(value: &SecretString) -> Result<(), AuthError> {
    let value = value.expose_secret();
    if !(43..=128).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(AuthError::invalid_input());
    }
    Ok(())
}

pub(crate) fn validate_opaque_flow_value(value: &SecretString) -> Result<(), AuthError> {
    let value = value.expose_secret();
    if !(32..=512).contains(&value.len()) || value.chars().any(char::is_control) {
        return Err(AuthError::invalid_input());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_profiles_use_durable_subjects_instead_of_human_identifiers() -> Result<(), AuthError>
    {
        let google = map_oidc_claims(OidcClaims {
            provider_id: "google".to_owned(),
            issuer: "https://accounts.google.com".to_owned(),
            subject: "109876543210987654321".to_owned(),
            email: Some("old@example.com".to_owned()),
            email_evidence: EmailEvidenceGrade::ProviderVerified,
        })?;
        assert_eq!(google.subject, "109876543210987654321");
        assert_eq!(google.email_evidence, EmailEvidenceGrade::ProviderVerified);

        let github = map_github_identity(GitHubIdentity {
            id: 42,
            login: "renameable-login".to_owned(),
            emails: vec![GitHubEmail {
                email: "owner@example.com".to_owned(),
                primary: true,
                verified: true,
            }],
        })?;
        assert_eq!(github.subject, "42");
        assert_ne!(github.subject, "renameable-login");
        assert_eq!(github.email_evidence, EmailEvidenceGrade::Authoritative);
        Ok(())
    }

    #[test]
    fn github_ignores_unverified_and_non_primary_emails() -> Result<(), AuthError> {
        let claims = map_github_identity(GitHubIdentity {
            id: 7,
            login: "octo".to_owned(),
            emails: vec![
                GitHubEmail {
                    email: "unverified@example.com".to_owned(),
                    primary: true,
                    verified: false,
                },
                GitHubEmail {
                    email: "secondary@example.com".to_owned(),
                    primary: false,
                    verified: true,
                },
            ],
        })?;
        assert_eq!(claims.email, None);
        assert_eq!(claims.email_evidence, EmailEvidenceGrade::Hint);
        assert_ne!(claims.subject, "octo");
        Ok(())
    }

    #[test]
    fn github_user_payload_email_is_not_identity_or_verified_email() -> Result<(), AuthError> {
        let identity: GitHubIdentity =
            serde_json::from_str(r#"{"id":42,"login":"octo","email":"public@example.com"}"#)
                .map_err(|_| AuthError::invalid_input())?;
        assert!(identity.emails.is_empty());
        let claims = map_github_identity(identity)?;
        assert_eq!(claims.subject, "42");
        assert_eq!(claims.email, None);
        assert_eq!(claims.email_evidence, EmailEvidenceGrade::Hint);
        assert_ne!(claims.subject, "public@example.com");
        Ok(())
    }

    #[test]
    fn unusable_provider_identities_are_rejected() {
        for (id, login) in [(0, "octo"), (7, ""), (7, "bad\nlogin")]
            .into_iter()
            .map(|(id, login)| (id, login.to_owned()))
            .chain([(7, "l".repeat(256))])
        {
            let rejected = map_github_identity(GitHubIdentity {
                id,
                login,
                emails: Vec::new(),
            });
            assert_eq!(
                rejected.err().map(|e| e.code()),
                Some(ErrorCode::TokenInvalid)
            );
        }
        for (provider_id, issuer, subject) in [
            ("", "https://issuer.example", "subject"),
            ("custom", "", "subject"),
            ("custom", "https://issuer.example", ""),
        ] {
            let rejected = map_oidc_claims(OidcClaims {
                provider_id: provider_id.to_owned(),
                issuer: issuer.to_owned(),
                subject: subject.to_owned(),
                email: None,
                email_evidence: EmailEvidenceGrade::Authoritative,
            });
            assert_eq!(
                rejected.err().map(|e| e.code()),
                Some(ErrorCode::InvalidInput)
            );
        }
    }

    #[test]
    fn oidc_subject_stays_stable_when_the_email_changes() -> Result<(), AuthError> {
        let first = map_oidc_claims(OidcClaims {
            provider_id: "google".to_owned(),
            issuer: "https://accounts.google.com".to_owned(),
            subject: "stable-subject".to_owned(),
            email: Some("old@example.com".to_owned()),
            email_evidence: EmailEvidenceGrade::Authoritative,
        })?;
        let second = map_oidc_claims(OidcClaims {
            provider_id: "google".to_owned(),
            issuer: "https://accounts.google.com".to_owned(),
            subject: "stable-subject".to_owned(),
            email: Some("new@example.com".to_owned()),
            email_evidence: EmailEvidenceGrade::Authoritative,
        })?;
        assert_eq!(first.subject, second.subject);
        assert_ne!(first.email, second.email);
        Ok(())
    }

    #[test]
    fn malformed_pkce_verifiers_fail_without_panicking() -> Result<(), AuthError> {
        let provider = GitHubProvider::new(GitHubProviderConfig::new(
            "client-id",
            SecretString::new("client-secret"),
            "https://app.example.com/auth/github/callback",
            "sdk-auth-tests",
        )?)?;
        let error = provider
            .authorization_url(ProviderAuthorizationRequest {
                state: SecretString::new("state-state-state-state-state-state-state-state"),
                nonce: SecretString::new("nonce"),
                pkce_verifier: SecretString::new("short"),
            })
            .err()
            .ok_or_else(AuthError::storage_unavailable)?;
        assert_eq!(error.code(), ErrorCode::InvalidInput);
        Ok(())
    }

    #[test]
    fn github_authorization_uses_state_and_pkce_s256_without_leaking_verifier()
    -> Result<(), AuthError> {
        let provider = GitHubProvider::new(GitHubProviderConfig::new(
            "client-id",
            SecretString::new("client-secret"),
            "https://app.example.com/auth/github/callback",
            "sdk-auth-tests",
        )?)?;
        let state = "state-state-state-state-state-state-state-state";
        let verifier = "verifier-verifier-verifier-verifier-verifier-1234";
        let url = provider.authorization_url(ProviderAuthorizationRequest {
            state: SecretString::new(state),
            nonce: SecretString::new("nonce-nonce-nonce-nonce-nonce-nonce-12"),
            pkce_verifier: SecretString::new(verifier),
        })?;
        let parameters = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(
            parameters.get("state").map(|value| value.as_ref()),
            Some(state)
        );
        assert_eq!(
            parameters
                .get("code_challenge_method")
                .map(|value| value.as_ref()),
            Some("S256")
        );
        assert!(parameters.contains_key("code_challenge"));
        assert!(!url.as_str().contains(verifier));
        assert!(!url.as_str().contains("client-secret"));
        assert_eq!(
            parameters.get("scope").map(|value| value.as_ref()),
            Some("read:user user:email")
        );
        assert!(!parameters.contains_key("nonce"));
        assert!(!url.as_str().contains("repo"));
        assert_eq!(
            parameters.get("redirect_uri").map(|value| value.as_ref()),
            Some("https://app.example.com/auth/github/callback")
        );
        Ok(())
    }

    #[test]
    fn provider_redirect_rejects_public_http_userinfo_and_fragment() -> Result<(), AuthError> {
        for value in [
            "http://app.example.com/callback",
            "https://user:secret@app.example.com/callback",
            "https://app.example.com/callback#fragment",
        ] {
            assert!(
                GitHubProviderConfig::new(
                    "client-id",
                    SecretString::new("client-secret"),
                    value,
                    "sdk-auth-tests",
                )
                .is_err()
            );
        }
        GitHubProviderConfig::new(
            "client-id",
            SecretString::new("client-secret"),
            "http://127.0.0.1:8080/callback",
            "sdk-auth-tests",
        )?;
        for value in [
            "http://localhost/callback",
            "http://127.0.0.1.evil.example/callback",
            "http://[::ffff:127.0.0.1]/callback",
            "javascript:alert(1)",
            "https://app.example.com/callback\\@evil.example",
            "https://app.example.com\\@evil.example",
            "https://app.example.com/callback?next=http://evil.example#fragment",
            "",
            "https://",
        ] {
            let parsed = validate_redirect_uri(value);
            assert!(parsed.is_err(), "{value} was accepted");
        }
        let loopback = validate_redirect_uri("http://[::1]/callback")?;
        assert_eq!(loopback.scheme(), "http");
        assert!(matches!(
            loopback.host(),
            Some(url::Host::Ipv6(address)) if address.is_loopback()
        ));
        Ok(())
    }

    #[test]
    fn github_authorization_rejects_short_state_and_plain_pkce() -> Result<(), AuthError> {
        let provider = GitHubProvider::new(GitHubProviderConfig::new(
            "client-id",
            SecretString::new("client-secret"),
            "https://app.example.com/auth/github/callback",
            "sdk-auth-tests",
        )?)?;
        let verifier = "verifier-verifier-verifier-verifier-verifier-1234";
        let state = "state-state-state-state-state-state-state-state";
        assert!(
            provider
                .authorization_url(ProviderAuthorizationRequest {
                    state: SecretString::new("short-state"),
                    nonce: SecretString::new("ignored-by-github-oauth"),
                    pkce_verifier: SecretString::new(verifier),
                })
                .is_err()
        );
        assert!(
            provider
                .authorization_url(ProviderAuthorizationRequest {
                    state: SecretString::new(state),
                    nonce: SecretString::new("ignored-by-github-oauth"),
                    pkce_verifier: SecretString::new("plain verifier with spaces............"),
                })
                .is_err()
        );
        Ok(())
    }
}
