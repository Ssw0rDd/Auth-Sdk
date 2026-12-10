//! Public provider-catalog contract tests.

use sdk_auth_core::VerifiedFederatedClaims;
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_oauth::{
    BuiltInProvider, CapabilitySupport, OidcProviderConfig, ProviderAdapter,
    ProviderAuthorizationRequest, ProviderCodeExchange, ProviderProtocol, ProviderRegistry,
    ProviderResponseMode, built_in_adapter_available, built_in_provider,
};
use sdk_auth_types::SecretString;
use std::sync::Arc;
use url::Url;

#[test]
fn built_in_catalog_preserves_provider_protocol_differences() {
    let google = built_in_provider(BuiltInProvider::Google);
    assert_eq!(google.id().as_str(), "google");
    assert_eq!(google.protocol(), ProviderProtocol::Oidc);
    assert_eq!(google.capabilities().pkce_s256, CapabilitySupport::Required);
    assert!(
        google
            .capabilities()
            .response_modes
            .contains(&ProviderResponseMode::Query)
    );

    let github = built_in_provider(BuiltInProvider::GitHub);
    assert_eq!(github.protocol(), ProviderProtocol::OAuth2);
    assert_eq!(github.capabilities().pkce_s256, CapabilitySupport::Required);

    let apple = built_in_provider(BuiltInProvider::Apple);
    assert_eq!(apple.protocol(), ProviderProtocol::Oidc);
    assert_eq!(
        apple.capabilities().response_modes,
        vec![ProviderResponseMode::FormPost]
    );
}

#[test]
fn catalog_lists_known_profiles_without_treating_them_as_installed_adapters() {
    let ids = BuiltInProvider::ALL
        .iter()
        .map(|provider| built_in_provider(*provider).id().as_str().to_owned())
        .collect::<Vec<_>>();

    assert_eq!(
        ids,
        vec![
            "google",
            "microsoft",
            "github",
            "apple",
            "facebook",
            "discord",
            "linkedin",
            "gitlab",
        ]
    );

    let installed = BuiltInProvider::ALL
        .into_iter()
        .filter(|provider| built_in_adapter_available(*provider))
        .map(|provider| built_in_provider(provider).id().as_str().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        installed,
        vec!["google", "microsoft", "github", "apple", "linkedin"]
    );
}

struct FakeProvider {
    id: &'static str,
}

#[async_trait::async_trait]
impl ProviderAdapter for FakeProvider {
    fn provider_id(&self) -> &str {
        self.id
    }

    fn authorization_url(&self, _request: ProviderAuthorizationRequest) -> Result<Url, AuthError> {
        Err(AuthError::storage_unavailable())
    }

    async fn exchange_code(
        &self,
        _request: ProviderCodeExchange,
    ) -> Result<VerifiedFederatedClaims, AuthError> {
        Err(AuthError::storage_unavailable())
    }
}

#[test]
fn registry_resolves_one_validated_registration_and_rejects_duplicates() -> Result<(), AuthError> {
    let mut registry = ProviderRegistry::new();
    registry.register(
        built_in_provider(BuiltInProvider::Google),
        Arc::new(FakeProvider { id: "google" }),
    )?;

    assert_eq!(
        registry.descriptor("google").map(|value| value.protocol()),
        Some(ProviderProtocol::Oidc)
    );
    assert_eq!(
        registry.adapter("google").map(ProviderAdapter::provider_id),
        Some("google")
    );

    let duplicate = registry
        .register(
            built_in_provider(BuiltInProvider::Google),
            Arc::new(FakeProvider { id: "google" }),
        )
        .err()
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(duplicate.code(), ErrorCode::InvalidInput);
    Ok(())
}

#[test]
fn registry_rejects_descriptor_adapter_mix_up() -> Result<(), AuthError> {
    let mut registry = ProviderRegistry::new();
    let error = registry
        .register(
            built_in_provider(BuiltInProvider::Google),
            Arc::new(FakeProvider { id: "github" }),
        )
        .err()
        .ok_or_else(AuthError::storage_unavailable)?;

    assert_eq!(error.code(), ErrorCode::InvalidInput);
    assert!(registry.is_empty());
    Ok(())
}

#[test]
fn oidc_profiles_expose_apple_and_linkedin_protocol_requirements() -> Result<(), AuthError> {
    let apple = OidcProviderConfig::apple(
        "services-id",
        SecretString::new("signed-client-secret"),
        "https://app.example.com/auth/oauth/apple/callback",
    )?;
    assert_eq!(apple.descriptor().id().as_str(), "apple");
    assert_eq!(
        apple.descriptor().capabilities().response_modes,
        vec![ProviderResponseMode::FormPost]
    );

    let linkedin = OidcProviderConfig::linkedin(
        "client-id",
        SecretString::new("client-secret"),
        "https://app.example.com/auth/oauth/linkedin/callback",
    )?;
    assert_eq!(linkedin.descriptor().id().as_str(), "linkedin");
    assert_eq!(linkedin.descriptor().protocol(), ProviderProtocol::Oidc);
    assert_eq!(
        linkedin.descriptor().default_scopes(),
        ["openid", "profile", "email"]
    );
    Ok(())
}
