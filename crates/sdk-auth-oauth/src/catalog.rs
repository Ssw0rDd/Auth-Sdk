use sdk_auth_error::AuthError;

/// Stable, validated configuration key used to select one provider.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ProviderId(String);

impl ProviderId {
    /// Creates a provider identifier accepted by the BFF route contract.
    pub fn new(value: impl Into<String>) -> Result<Self, AuthError> {
        let value = value.into();
        if !valid_provider_id(&value) {
            return Err(AuthError::invalid_input());
        }
        Ok(Self(value))
    }

    /// Returns the provider key as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn built_in(value: &'static str) -> Self {
        Self(value.to_owned())
    }
}

/// Protocol family used to authenticate with a provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderProtocol {
    /// OpenID Connect authorization-code flow with verified ID tokens.
    Oidc,
    /// OAuth 2.0 authorization-code flow followed by a protected identity API.
    OAuth2,
    /// Google Identity Services browser presentation, verified by the server.
    GoogleGis,
}

/// Support level for one provider capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilitySupport {
    /// The SDK requires the capability for this provider profile.
    Required,
    /// The provider documents the capability and the SDK may use it.
    Supported,
    /// Availability depends on provider or application configuration.
    Conditional,
    /// The provider profile does not offer the capability.
    Unsupported,
}

/// Authorization response delivery mode accepted by a provider profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderResponseMode {
    /// Parameters are returned in the callback query string.
    Query,
    /// Parameters are returned as an HTTP form POST.
    FormPost,
}

/// Provider differences that orchestration code must not guess from its name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderCapabilities {
    /// Support for RFC 7636 S256 proof-key binding.
    pub pkce_s256: CapabilitySupport,
    /// Support for refresh-token issuance and rotation.
    pub refresh_tokens: CapabilitySupport,
    /// Support for provider-side token revocation.
    pub token_revocation: CapabilitySupport,
    /// Support for OpenID Connect relying-party initiated logout.
    pub rp_initiated_logout: CapabilitySupport,
    /// Support for provider security-event notifications.
    pub security_events: CapabilitySupport,
    /// Callback delivery modes accepted by this profile.
    pub response_modes: Vec<ProviderResponseMode>,
}

/// Immutable public metadata for one configured provider profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderDescriptor {
    id: ProviderId,
    protocol: ProviderProtocol,
    capabilities: ProviderCapabilities,
    default_scopes: Vec<String>,
}

impl ProviderDescriptor {
    /// Creates a descriptor for a host-approved custom provider.
    pub fn new(
        id: ProviderId,
        protocol: ProviderProtocol,
        capabilities: ProviderCapabilities,
        default_scopes: Vec<String>,
    ) -> Result<Self, AuthError> {
        if default_scopes.len() > 32
            || default_scopes.iter().any(|scope| {
                scope.is_empty() || scope.len() > 128 || scope.chars().any(char::is_control)
            })
        {
            return Err(AuthError::invalid_input());
        }
        if capabilities.response_modes.is_empty() {
            return Err(AuthError::invalid_input());
        }
        Ok(Self {
            id,
            protocol,
            capabilities,
            default_scopes,
        })
    }

    /// Returns the stable provider key.
    #[must_use]
    pub fn id(&self) -> &ProviderId {
        &self.id
    }

    /// Returns the provider protocol family.
    #[must_use]
    pub const fn protocol(&self) -> ProviderProtocol {
        self.protocol
    }

    /// Returns the explicit provider capability profile.
    #[must_use]
    pub const fn capabilities(&self) -> &ProviderCapabilities {
        &self.capabilities
    }

    /// Returns the minimal scopes used by default for sign-in.
    #[must_use]
    pub fn default_scopes(&self) -> &[String] {
        &self.default_scopes
    }
}

/// Capability profiles. An entry here describes protocol differences. It does not
/// mean this crate can execute that provider's sign-in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuiltInProvider {
    /// Google OpenID Connect.
    Google,
    /// Microsoft identity platform.
    Microsoft,
    /// GitHub OAuth 2.0.
    GitHub,
    /// Sign in with Apple.
    Apple,
    /// Facebook Login.
    Facebook,
    /// Discord OAuth 2.0.
    Discord,
    /// LinkedIn OpenID Connect.
    LinkedIn,
    /// GitLab OAuth 2.0.
    GitLab,
}

impl BuiltInProvider {
    /// Catalog profiles in stable display order. This is not the set of installed adapters.
    pub const ALL: [Self; 8] = [
        Self::Google,
        Self::Microsoft,
        Self::GitHub,
        Self::Apple,
        Self::Facebook,
        Self::Discord,
        Self::LinkedIn,
        Self::GitLab,
    ];
}

/// Returns whether this crate has an executable sign-in adapter for the profile.
///
/// Facebook, Discord and GitLab remain catalog metadata until an adapter exists.
#[must_use]
pub const fn built_in_adapter_available(provider: BuiltInProvider) -> bool {
    matches!(
        provider,
        BuiltInProvider::Google
            | BuiltInProvider::Microsoft
            | BuiltInProvider::GitHub
            | BuiltInProvider::Apple
            | BuiltInProvider::LinkedIn
    )
}

/// Returns the documented capability profile for a built-in provider.
#[must_use]
pub fn built_in_provider(provider: BuiltInProvider) -> ProviderDescriptor {
    let (id, protocol, capabilities, scopes) = match provider {
        BuiltInProvider::Google => (
            "google",
            ProviderProtocol::Oidc,
            capabilities(
                CapabilitySupport::Required,
                CapabilitySupport::Conditional,
                CapabilitySupport::Supported,
                CapabilitySupport::Unsupported,
                CapabilitySupport::Supported,
                vec![ProviderResponseMode::Query],
            ),
            &["openid", "email", "profile"][..],
        ),
        BuiltInProvider::Microsoft => (
            "microsoft",
            ProviderProtocol::Oidc,
            capabilities(
                CapabilitySupport::Required,
                CapabilitySupport::Supported,
                CapabilitySupport::Conditional,
                CapabilitySupport::Supported,
                CapabilitySupport::Supported,
                vec![ProviderResponseMode::Query, ProviderResponseMode::FormPost],
            ),
            &["openid", "email", "profile"][..],
        ),
        BuiltInProvider::GitHub => (
            "github",
            ProviderProtocol::OAuth2,
            capabilities(
                CapabilitySupport::Required,
                CapabilitySupport::Conditional,
                CapabilitySupport::Supported,
                CapabilitySupport::Unsupported,
                CapabilitySupport::Unsupported,
                vec![ProviderResponseMode::Query],
            ),
            &["read:user", "user:email"][..],
        ),
        BuiltInProvider::Apple => (
            "apple",
            ProviderProtocol::Oidc,
            capabilities(
                CapabilitySupport::Conditional,
                CapabilitySupport::Supported,
                CapabilitySupport::Supported,
                CapabilitySupport::Unsupported,
                CapabilitySupport::Supported,
                vec![ProviderResponseMode::FormPost],
            ),
            &["openid", "email", "name"][..],
        ),
        BuiltInProvider::Facebook => (
            "facebook",
            ProviderProtocol::OAuth2,
            capabilities(
                CapabilitySupport::Conditional,
                CapabilitySupport::Conditional,
                CapabilitySupport::Supported,
                CapabilitySupport::Unsupported,
                CapabilitySupport::Supported,
                vec![ProviderResponseMode::Query],
            ),
            &["email", "public_profile"][..],
        ),
        BuiltInProvider::Discord => (
            "discord",
            ProviderProtocol::OAuth2,
            capabilities(
                CapabilitySupport::Conditional,
                CapabilitySupport::Supported,
                CapabilitySupport::Supported,
                CapabilitySupport::Unsupported,
                CapabilitySupport::Unsupported,
                vec![ProviderResponseMode::Query],
            ),
            &["identify", "email"][..],
        ),
        BuiltInProvider::LinkedIn => (
            "linkedin",
            ProviderProtocol::Oidc,
            capabilities(
                CapabilitySupport::Conditional,
                CapabilitySupport::Conditional,
                CapabilitySupport::Conditional,
                CapabilitySupport::Conditional,
                CapabilitySupport::Unsupported,
                vec![ProviderResponseMode::Query],
            ),
            &["openid", "profile", "email"][..],
        ),
        BuiltInProvider::GitLab => (
            "gitlab",
            ProviderProtocol::OAuth2,
            capabilities(
                CapabilitySupport::Required,
                CapabilitySupport::Supported,
                CapabilitySupport::Supported,
                CapabilitySupport::Unsupported,
                CapabilitySupport::Unsupported,
                vec![ProviderResponseMode::Query],
            ),
            &["read_user"][..],
        ),
    };

    ProviderDescriptor {
        id: ProviderId::built_in(id),
        protocol,
        capabilities,
        default_scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
    }
}

fn capabilities(
    pkce_s256: CapabilitySupport,
    refresh_tokens: CapabilitySupport,
    token_revocation: CapabilitySupport,
    rp_initiated_logout: CapabilitySupport,
    security_events: CapabilitySupport,
    response_modes: Vec<ProviderResponseMode>,
) -> ProviderCapabilities {
    ProviderCapabilities {
        pkce_s256,
        refresh_tokens,
        token_revocation,
        rp_initiated_logout,
        security_events,
        response_modes,
    }
}

fn valid_provider_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
        })
}
