//! Server settings, read from the environment and validated before anything
//! listens. Every variable is in `docs/config/env.schema.json`; secrets also
//! accept the `_FILE` form. The store, vault and rate-limit variables are
//! read by `AuthKit::from_env` (see `sdk_auth::env`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use sdk_auth::env::{
    EnvSource, REDIS_INSECURE_LOCALHOST_ENV, REDIS_URL_ENV, digits, flag_var, plain_var, secret_var,
};
use sdk_auth::keys::{
    Purpose, RootKeyring, key_required, keyring_from_env, log_overrides, purpose_key_or_derived,
    purpose_vault_key,
};
use sdk_auth::types::{RealmId, SecretBytes, SecretString};
use sdk_auth::webhook::{WebhookEndpoint, WebhookSecret};
use sdk_auth::{AuthError, ErrorCode};
use sdk_auth_axum::browser::{DEFAULT_HSTS_MAX_AGE_SECONDS, MAX_HSTS_MAX_AGE_SECONDS};
use sdk_auth_axum::{BffKeys, BrowserConfig, ClearSiteData, DeliveryKind};

/// Public listener address.
pub const LISTEN_ADDR_ENV: &str = "SDK_AUTH_LISTEN_ADDR";
/// Administration listener address, loopback only, or `off`.
pub const ADMIN_ADDR_ENV: &str = "SDK_AUTH_ADMIN_ADDR";
/// Exact public origin of the app the browser routes serve.
pub const PUBLIC_ORIGIN_ENV: &str = "SDK_AUTH_PUBLIC_ORIGIN";
/// `1` accepts an `http://` origin on a loopback host (development).
pub const PUBLIC_ORIGIN_INSECURE_ENV: &str = "SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST";
/// Mount point of the browser routes.
pub const BASE_PATH_ENV: &str = "SDK_AUTH_BASE_PATH";
/// Name authenticator apps show for this site's TOTP codes.
pub const TOTP_ISSUER_ENV: &str = "SDK_AUTH_TOTP_ISSUER";
/// Realm every browser route works in.
pub const REALM_ID_ENV: &str = "SDK_AUTH_REALM_ID";
/// Active key sealing browser-route records.
pub const BFF_KEY_ENV: &str = "SDK_AUTH_BFF_KEY_B64";
/// Identifier of the active record key.
pub const BFF_KEY_ID_ENV: &str = "SDK_AUTH_BFF_KEY_ID";
/// Previous record key, during a rotation.
pub const RETIRED_BFF_KEY_ENV: &str = "SDK_AUTH_RETIRED_BFF_KEY_B64";
/// Identifier of the previous record key.
pub const RETIRED_BFF_KEY_ID_ENV: &str = "SDK_AUTH_RETIRED_BFF_KEY_ID";
/// Key turning cookie values into storage keys.
pub const BFF_INDEX_KEY_ENV: &str = "SDK_AUTH_BFF_INDEX_KEY_B64";
/// Key of the client-network fingerprint.
pub const NETWORK_HASH_KEY_ENV: &str = "SDK_AUTH_NETWORK_HASH_KEY_B64";
/// Reverse proxies in front of the server that append to `X-Forwarded-For`.
pub const TRUSTED_PROXY_HOPS_ENV: &str = "SDK_AUTH_TRUSTED_PROXY_HOPS";
/// Receiver of verification and reset links.
pub const DELIVERY_URL_ENV: &str = "SDK_AUTH_DELIVERY_WEBHOOK_URL";
/// Signing secret of that receiver.
pub const DELIVERY_SECRET_ENV: &str = "SDK_AUTH_DELIVERY_WEBHOOK_SECRET";
/// `1` accepts an `http://127.0.0.1` or `http://[::1]` receiver (development).
pub const DELIVERY_INSECURE_ENV: &str = "SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST";
/// Messages the receiver handles beyond verification and password reset.
pub const DELIVERY_EXTRA_KINDS_ENV: &str = "SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS";
/// Domain the passkeys belong to; naming it turns them on.
pub const PASSKEY_RP_ID_ENV: &str = "SDK_AUTH_PASSKEY_RP_ID";
/// OAuth client of "Sign in with Google"; naming it turns it on.
pub const GOOGLE_CLIENT_ID_ENV: &str = "SDK_AUTH_GOOGLE_CLIENT_ID";
/// Its secret.
pub const GOOGLE_CLIENT_SECRET_ENV: &str = "SDK_AUTH_GOOGLE_CLIENT_SECRET";
/// OAuth app of "Sign in with GitHub"; naming it turns it on.
pub const GITHUB_CLIENT_ID_ENV: &str = "SDK_AUTH_GITHUB_CLIENT_ID";
/// Its secret.
pub const GITHUB_CLIENT_SECRET_ENV: &str = "SDK_AUTH_GITHUB_CLIENT_SECRET";
/// Log level.
pub const LOG_ENV: &str = "SDK_AUTH_LOG";
/// `1` writes one JSON object per log line.
pub const LOG_JSON_ENV: &str = "SDK_AUTH_LOG_JSON";
/// `Strict-Transport-Security` max-age in seconds; `0` turns it off.
pub const HSTS_MAX_AGE_ENV: &str = "SDK_AUTH_HSTS_MAX_AGE_SECONDS";
/// `1` adds `includeSubDomains` to `Strict-Transport-Security`.
pub const HSTS_SUBDOMAINS_ENV: &str = "SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS";

/// Identifier of the record key when `SDK_AUTH_BFF_KEY_ID` is unset.
pub const DEFAULT_BFF_KEY_ID: &str = "bff-v1";
/// Public listener when `SDK_AUTH_LISTEN_ADDR` is unset: loopback, so a
/// misconfigured host is never exposed by accident.
pub const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
/// Administration listener when `SDK_AUTH_ADMIN_ADDR` is unset.
pub const DEFAULT_ADMIN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8081);
/// Most reverse proxies the server trusts to report the client address.
pub const MAX_PROXY_HOPS: u8 = 8;

fn misconfigured(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

/// The client-network fingerprint: an HMAC key and where the address comes
/// from.
pub struct NetworkConfig {
    /// HMAC-SHA256 key, at least 32 bytes.
    pub key: SecretBytes,
    /// `0` uses the TCP peer; `n` uses the n-th `X-Forwarded-For` entry from
    /// the right.
    pub proxy_hops: u8,
}

/// Receiver of verification and reset links.
#[derive(Debug, Clone)]
pub struct DeliveryTarget {
    /// URL and signing secret.
    pub endpoint: WebhookEndpoint,
    /// The receiver is a plain-`http` loopback address (development only).
    pub loopback: bool,
    /// Kinds sent beyond verification and password reset.
    pub extra_kinds: Vec<DeliveryKind>,
}

/// Where Redis-backed browser state lives.
pub struct RedisTarget {
    /// `rediss://` URL (credentials allowed).
    pub url: SecretString,
    /// Plaintext `redis://` accepted on loopback.
    pub allow_insecure_localhost: bool,
}

/// How log lines are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogSettings {
    /// Most verbose level written; `None` writes nothing.
    pub level: Option<tracing::Level>,
    /// One JSON object per line instead of text.
    pub json: bool,
}

impl LogSettings {
    /// Reads `SDK_AUTH_LOG` (`error`, `warn`, `info`, `debug`, `off`;
    /// default `info`) and `SDK_AUTH_LOG_JSON`.
    pub fn from_env(env: &dyn EnvSource) -> Result<Self, AuthError> {
        let level = match plain_var(env, LOG_ENV).as_deref() {
            None | Some("info") => Some(tracing::Level::INFO),
            Some("error") => Some(tracing::Level::ERROR),
            Some("warn") => Some(tracing::Level::WARN),
            Some("debug") => Some(tracing::Level::DEBUG),
            Some("off") => None,
            Some(_) => {
                return Err(misconfigured(
                    "SDK_AUTH_LOG must be error, warn, info, debug or off",
                ));
            }
        };
        Ok(Self {
            level,
            json: flag_var(env, LOG_JSON_ENV)?,
        })
    }
}

/// This site's client at an external sign-in provider.
pub struct OAuthClient {
    /// Client id.
    pub id: String,
    /// Client secret.
    pub secret: SecretString,
}

/// Everything `serve` needs besides the `AuthKit`.
pub struct ServerConfig {
    /// Public listener.
    pub listen: SocketAddr,
    /// Administration listener (loopback), if enabled.
    pub admin: Option<SocketAddr>,
    /// Exact public origin (`https://app.example`).
    pub public_origin: String,
    /// Accept an `http://` loopback origin (development).
    pub allow_insecure_origin: bool,
    /// `Strict-Transport-Security` max-age in seconds (`0`: off). Never sent
    /// for an `http` or loopback origin.
    pub hsts_max_age_seconds: u32,
    /// `includeSubDomains` on `Strict-Transport-Security`.
    pub hsts_include_subdomains: bool,
    /// What `Clear-Site-Data` asks the browser to remove when it signs out
    /// (empty: no header).
    pub clear_site_data: Vec<ClearSiteData>,
    /// Mount point of the browser routes (`/auth` when `None`).
    pub base_path: Option<String>,
    /// TOTP issuer (the public origin's host when `None`).
    pub totp_issuer: Option<String>,
    /// Domain the passkeys belong to, when they are on.
    pub passkey_rp_id: Option<String>,
    /// "Sign in with Google", when it is on.
    pub google: Option<OAuthClient>,
    /// "Sign in with GitHub", when it is on.
    pub github: Option<OAuthClient>,
    /// Realm of every account the routes create or sign in.
    pub realm_id: RealmId,
    /// Root keyring, read once and shared with the `AuthKit`; `None` when
    /// the per-purpose variables hold every key.
    pub keyring: Option<Arc<RootKeyring>>,
    /// Record and index keys.
    pub keys: BffKeys,
    /// Client-network fingerprint. Required unless the origin is the
    /// development one (`allow_insecure_origin`).
    pub network: Option<NetworkConfig>,
    /// Receiver of verification and reset links, if configured.
    pub delivery: Option<DeliveryTarget>,
    /// Shared browser state, when Redis is configured.
    pub redis: Option<RedisTarget>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerConfig")
            .field("listen", &self.listen)
            .field("admin", &self.admin)
            .field("public_origin", &self.public_origin)
            .field("allow_insecure_origin", &self.allow_insecure_origin)
            .field("hsts_max_age_seconds", &self.hsts_max_age_seconds)
            .field("hsts_include_subdomains", &self.hsts_include_subdomains)
            .field("clear_site_data", &self.clear_site_data)
            .field("base_path", &self.base_path)
            .field("totp_issuer", &self.totp_issuer)
            .field("google", &self.google.is_some())
            .field("github", &self.github.is_some())
            .field("realm_id", &self.realm_id)
            .field("keyring", &self.keyring)
            .field("network", &self.network.is_some())
            .field("delivery", &self.delivery.is_some())
            .field("redis", &self.redis.is_some())
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// The public listener address alone (what `health` probes).
    pub fn listen_address(env: &dyn EnvSource) -> Result<SocketAddr, AuthError> {
        match plain_var(env, LISTEN_ADDR_ENV) {
            None => Ok(DEFAULT_LISTEN),
            Some(value) => value.parse().map_err(|_| {
                misconfigured("SDK_AUTH_LISTEN_ADDR must be an address and port, like 0.0.0.0:8080")
            }),
        }
    }

    /// Reads and validates the server variables. Fails before anything
    /// listens, naming the variable at fault (never its value).
    pub fn from_env(env: &dyn EnvSource) -> Result<Self, AuthError> {
        let listen = Self::listen_address(env)?;
        let admin = match plain_var(env, ADMIN_ADDR_ENV).as_deref() {
            None => Some(DEFAULT_ADMIN),
            Some("off") => None,
            Some(value) => {
                let address: SocketAddr = value.parse().map_err(|_| {
                    misconfigured("SDK_AUTH_ADMIN_ADDR must be a loopback address and port, or off")
                })?;
                if !address.ip().is_loopback() {
                    return Err(misconfigured(
                        "SDK_AUTH_ADMIN_ADDR must be a loopback address: the admin API never faces the network directly",
                    ));
                }
                Some(address)
            }
        };
        if admin.is_some_and(|admin| admin.port() == listen.port() && admin.port() != 0) {
            return Err(misconfigured(
                "SDK_AUTH_ADMIN_ADDR and SDK_AUTH_LISTEN_ADDR need different ports",
            ));
        }
        let public_origin = plain_var(env, PUBLIC_ORIGIN_ENV)
            .ok_or_else(|| misconfigured("SDK_AUTH_PUBLIC_ORIGIN is required"))?;
        let realm_id = plain_var(env, REALM_ID_ENV)
            .ok_or_else(|| misconfigured("SDK_AUTH_REALM_ID is required"))
            .and_then(|value| {
                RealmId::parse(&value)
                    .ok()
                    .filter(|realm| !realm.as_uuid().is_nil())
                    .ok_or_else(|| {
                        misconfigured("SDK_AUTH_REALM_ID must be a UUID other than the nil one")
                    })
            })?;
        let allow_insecure_origin = flag_var(env, PUBLIC_ORIGIN_INSECURE_ENV)?;
        let keyring = keyring_from_env(env)?;
        let network = network(env, keyring.as_deref())?;
        // Without the fingerprint the password lock covers the whole account
        // and sign-up has no per-network limit: fine on a laptop, not online.
        // The flag alone proves nothing: an https origin is a real site.
        if network.is_none()
            && !(allow_insecure_origin && development_origin(&public_origin, realm_id))
        {
            return Err(key_required(
                NETWORK_HASH_KEY_ENV,
                keyring.as_deref(),
                ": without it lockouts cannot tell networks apart",
            ));
        }
        let keys = bff_keys(env, keyring.as_deref())?;
        log_overrides(
            env,
            keyring.as_deref(),
            &[
                (BFF_INDEX_KEY_ENV, Purpose::BffIndex),
                (NETWORK_HASH_KEY_ENV, Purpose::NetworkHash),
            ],
        );
        let passkey_rp_id = passkey_rp_id(env, &public_origin)?;
        Ok(Self {
            listen,
            admin,
            public_origin,
            allow_insecure_origin,
            hsts_max_age_seconds: hsts_max_age(env)?,
            hsts_include_subdomains: flag_var(env, HSTS_SUBDOMAINS_ENV)?,
            clear_site_data: sdk_auth::env::clear_site_data(env)?,
            base_path: plain_var(env, BASE_PATH_ENV),
            totp_issuer: totp_issuer(env)?,
            passkey_rp_id,
            google: oauth_client(
                env,
                GOOGLE_CLIENT_ID_ENV,
                GOOGLE_CLIENT_SECRET_ENV,
                "SDK_AUTH_GOOGLE_CLIENT_ID and SDK_AUTH_GOOGLE_CLIENT_SECRET go together",
            )?,
            github: oauth_client(
                env,
                GITHUB_CLIENT_ID_ENV,
                GITHUB_CLIENT_SECRET_ENV,
                "SDK_AUTH_GITHUB_CLIENT_ID and SDK_AUTH_GITHUB_CLIENT_SECRET go together",
            )?,
            realm_id,
            keyring,
            keys,
            network,
            delivery: delivery(env)?,
            redis: redis(env)?,
        })
    }
}

/// Whether `origin` is a development one: plain `http` on a loopback host,
/// the exact hosts [`BrowserConfig::insecure_loopback`] accepts over http.
fn development_origin(origin: &str, realm_id: RealmId) -> bool {
    BrowserConfig::new(origin, realm_id).is_err()
        && BrowserConfig::insecure_loopback(origin, realm_id).is_ok()
}

fn hsts_max_age(env: &dyn EnvSource) -> Result<u32, AuthError> {
    match plain_var(env, HSTS_MAX_AGE_ENV) {
        None => Ok(DEFAULT_HSTS_MAX_AGE_SECONDS),
        Some(value) => digits::<u32>(&value)
            .filter(|seconds| *seconds <= MAX_HSTS_MAX_AGE_SECONDS)
            .ok_or_else(|| {
                misconfigured(
                    "SDK_AUTH_HSTS_MAX_AGE_SECONDS must be 0 to 63072000 (two years); 0 turns HSTS off",
                )
            }),
    }
}

fn totp_issuer(env: &dyn EnvSource) -> Result<Option<String>, AuthError> {
    let Some(issuer) = plain_var(env, TOTP_ISSUER_ENV) else {
        return Ok(None);
    };
    if !(1..=80).contains(&issuer.chars().count()) || issuer.chars().any(char::is_control) {
        return Err(misconfigured(
            "SDK_AUTH_TOTP_ISSUER must be 1 to 80 characters, without control characters",
        ));
    }
    Ok(Some(issuer))
}

fn bff_keys(env: &dyn EnvSource, keyring: Option<&RootKeyring>) -> Result<BffKeys, AuthError> {
    let mut configured = purpose_vault_key(
        env,
        BFF_KEY_ENV,
        BFF_KEY_ID_ENV,
        Some(DEFAULT_BFF_KEY_ID),
        keyring,
    )?;
    let previous = purpose_vault_key(
        env,
        RETIRED_BFF_KEY_ENV,
        RETIRED_BFF_KEY_ID_ENV,
        None,
        keyring,
    )?;
    if let (Some(active), Some(previous)) = (&configured, &previous)
        && active.id() == previous.id()
    {
        return Err(misconfigured(
            "SDK_AUTH_RETIRED_BFF_KEY_ID must differ from SDK_AUTH_BFF_KEY_ID",
        ));
    }
    let (root_id, mut retired) = match keyring {
        Some(keyring) => keyring.vault_keys(Purpose::BffRecordXChaCha)?,
        None => (None, Vec::new()),
    };
    // An active root seals new records; the configured key then only opens
    // the ones it sealed.
    let from_root = root_id.and_then(|id| retired.iter().position(|key| key.id() == id));
    let active = match from_root {
        Some(at) => retired.swap_remove(at),
        None => configured
            .take()
            .ok_or_else(|| key_required(BFF_KEY_ENV, keyring, ""))?,
    };
    retired.extend(configured);
    retired.extend(previous);
    let index = purpose_key_or_derived(env, BFF_INDEX_KEY_ENV, keyring, Purpose::BffIndex)?
        .ok_or_else(|| key_required(BFF_INDEX_KEY_ENV, keyring, ""))?;
    BffKeys::new(active, retired, index)
}

fn network(
    env: &dyn EnvSource,
    keyring: Option<&RootKeyring>,
) -> Result<Option<NetworkConfig>, AuthError> {
    let proxy_hops = match plain_var(env, TRUSTED_PROXY_HOPS_ENV) {
        None => 0,
        Some(value) => digits::<u8>(&value)
            .filter(|hops| *hops <= MAX_PROXY_HOPS)
            .ok_or_else(|| misconfigured("SDK_AUTH_TRUSTED_PROXY_HOPS must be 0 to 8"))?,
    };
    let Some(key) =
        purpose_key_or_derived(env, NETWORK_HASH_KEY_ENV, keyring, Purpose::NetworkHash)?
    else {
        if proxy_hops > 0 {
            return Err(misconfigured(
                "SDK_AUTH_TRUSTED_PROXY_HOPS needs SDK_AUTH_NETWORK_HASH_KEY_B64",
            ));
        }
        return Ok(None);
    };
    Ok(Some(NetworkConfig { key, proxy_hops }))
}

fn oauth_client(
    env: &dyn EnvSource,
    id: &'static str,
    secret: &'static str,
    incomplete: &'static str,
) -> Result<Option<OAuthClient>, AuthError> {
    match (plain_var(env, id), secret_var(env, secret)?) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) if !cfg!(feature = "oauth") => Err(misconfigured(
            "sign-in with a provider is not compiled in (feature oauth)",
        )),
        (Some(id), Some(secret)) => Ok(Some(OAuthClient {
            id,
            secret: SecretString::new(secret.as_str()),
        })),
        _ => Err(misconfigured(incomplete)),
    }
}

fn passkey_rp_id(env: &dyn EnvSource, origin: &str) -> Result<Option<String>, AuthError> {
    let Some(rp_id) = plain_var(env, PASSKEY_RP_ID_ENV) else {
        return Ok(None);
    };
    if !cfg!(feature = "passkey") {
        return Err(misconfigured(
            "SDK_AUTH_PASSKEY_RP_ID needs a build with the feature passkey",
        ));
    }
    if !origin.starts_with("https://") {
        return Err(misconfigured(
            "SDK_AUTH_PASSKEY_RP_ID needs an https SDK_AUTH_PUBLIC_ORIGIN",
        ));
    }
    Ok(Some(rp_id))
}

fn delivery_extra_kinds(env: &dyn EnvSource) -> Result<Vec<DeliveryKind>, AuthError> {
    let mut kinds = Vec::new();
    let Some(value) = plain_var(env, DELIVERY_EXTRA_KINDS_ENV) else {
        return Ok(kinds);
    };
    for name in value.split(',').map(str::trim) {
        let kind = DeliveryKind::OPTIONAL
            .iter()
            .copied()
            .find(|kind| kind.as_str() == name)
            .ok_or_else(|| {
                misconfigured(
                    "SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS accepts email_change, email_change_revert, account_restore and email_otp, separated by commas",
                )
            })?;
        kinds.push(kind);
    }
    // Without the undo link the previous owner has no way back, so the
    // routes would stay off without saying why.
    if kinds.contains(&DeliveryKind::EmailChange)
        != kinds.contains(&DeliveryKind::EmailChangeRevert)
    {
        return Err(misconfigured(
            "SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS needs email_change and email_change_revert together",
        ));
    }
    Ok(kinds)
}

fn delivery(env: &dyn EnvSource) -> Result<Option<DeliveryTarget>, AuthError> {
    let url = secret_var(env, DELIVERY_URL_ENV)?;
    let secret = secret_var(env, DELIVERY_SECRET_ENV)?;
    let loopback = flag_var(env, DELIVERY_INSECURE_ENV)?;
    let extra_kinds = delivery_extra_kinds(env)?;
    match (url, secret) {
        (None, None) if extra_kinds.is_empty() => Ok(None),
        (None, None) => Err(misconfigured(
            "SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS needs SDK_AUTH_DELIVERY_WEBHOOK_URL",
        )),
        (Some(url), Some(secret)) => {
            let secret = WebhookSecret::parse(&secret).map_err(|_| {
                misconfigured(
                    "SDK_AUTH_DELIVERY_WEBHOOK_SECRET must be whsec_ and base64 of 24 to 64 bytes",
                )
            })?;
            // The development switch opens only plain-http loopback URLs;
            // any other URL keeps the full guard.
            let endpoint = if loopback {
                WebhookEndpoint::danger_http_for_tests(&url, secret).map_err(|_| {
                    misconfigured(
                        "SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST accepts only http://127.0.0.1 or http://[::1] URLs",
                    )
                })?
            } else {
                WebhookEndpoint::new(&url, secret).map_err(|_| {
                    misconfigured(
                        "SDK_AUTH_DELIVERY_WEBHOOK_URL must be an https URL without credentials",
                    )
                })?
            };
            Ok(Some(DeliveryTarget {
                endpoint,
                loopback,
                extra_kinds,
            }))
        }
        _ => Err(misconfigured(
            "SDK_AUTH_DELIVERY_WEBHOOK_URL and SDK_AUTH_DELIVERY_WEBHOOK_SECRET go together",
        )),
    }
}

fn redis(env: &dyn EnvSource) -> Result<Option<RedisTarget>, AuthError> {
    Ok(match secret_var(env, REDIS_URL_ENV)? {
        None => None,
        Some(url) => Some(RedisTarget {
            url: SecretString::new(url.as_str()),
            allow_insecure_localhost: flag_var(env, REDIS_INSECURE_LOCALHOST_ENV)?,
        }),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use sdk_auth::keys::ROOT_KEY_ENV;

    use super::*;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const OTHER_KEY: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
    const NETWORK_KEY: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
    const REALM: &str = "0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e";

    fn env(extra: &[(&str, &str)]) -> HashMap<String, String> {
        let mut map: HashMap<String, String> = [
            (PUBLIC_ORIGIN_ENV, "https://app.example"),
            (REALM_ID_ENV, REALM),
            (BFF_KEY_ENV, KEY),
            (BFF_INDEX_KEY_ENV, OTHER_KEY),
            (NETWORK_HASH_KEY_ENV, NETWORK_KEY),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
        for (name, value) in extra {
            map.insert((*name).to_owned(), (*value).to_owned());
        }
        map
    }

    fn message(result: Result<ServerConfig, AuthError>) -> String {
        result
            .err()
            .map_or_else(|| "ok".to_owned(), |error| error.message().to_owned())
    }

    #[test]
    fn minimal_configuration_has_safe_defaults() -> Result<(), AuthError> {
        let config = ServerConfig::from_env(&env(&[]))?;
        assert_eq!(config.listen, DEFAULT_LISTEN);
        assert_eq!(config.admin, Some(DEFAULT_ADMIN));
        assert!(!config.allow_insecure_origin);
        assert_eq!(config.hsts_max_age_seconds, 31_536_000);
        assert!(!config.hsts_include_subdomains);
        assert!(
            config
                .network
                .as_ref()
                .is_some_and(|network| network.proxy_hops == 0)
        );
        assert!(config.delivery.is_none());
        assert!(config.redis.is_none());
        assert!(config.totp_issuer.is_none());
        let debug = format!("{config:?}");
        assert!(!debug.contains(KEY) && !debug.contains(NETWORK_KEY));
        let named = ServerConfig::from_env(&env(&[(TOTP_ISSUER_ENV, "Example App")]))?;
        assert_eq!(named.totp_issuer.as_deref(), Some("Example App"));
        Ok(())
    }

    #[test]
    fn required_variables_are_named_when_missing() {
        // Spelled with the constant: this file names only server variables.
        let required = |name: &str, why: &str| {
            format!("{name} is required unless a root key is active ({ROOT_KEY_ENV}){why}")
        };
        for (missing, expected) in [
            (PUBLIC_ORIGIN_ENV, "SDK_AUTH_PUBLIC_ORIGIN is required"),
            (REALM_ID_ENV, "SDK_AUTH_REALM_ID is required"),
            (BFF_KEY_ENV, &*required(BFF_KEY_ENV, "")),
            (BFF_INDEX_KEY_ENV, &*required(BFF_INDEX_KEY_ENV, "")),
            (
                NETWORK_HASH_KEY_ENV,
                &*required(
                    NETWORK_HASH_KEY_ENV,
                    ": without it lockouts cannot tell networks apart",
                ),
            ),
        ] {
            let mut map = env(&[]);
            map.remove(missing);
            assert_eq!(message(ServerConfig::from_env(&map)), expected);
        }
    }

    #[test]
    fn the_admin_listener_stays_on_loopback() {
        assert_eq!(
            message(ServerConfig::from_env(&env(&[(
                ADMIN_ADDR_ENV,
                "0.0.0.0:8081"
            )]))),
            "SDK_AUTH_ADMIN_ADDR must be a loopback address: the admin API never faces the network directly"
        );
        assert!(
            ServerConfig::from_env(&env(&[(ADMIN_ADDR_ENV, "off")]))
                .is_ok_and(|config| config.admin.is_none())
        );
        assert!(ServerConfig::from_env(&env(&[(ADMIN_ADDR_ENV, "[::1]:9000")])).is_ok());
        assert!(
            ServerConfig::from_env(&env(&[
                (LISTEN_ADDR_ENV, "0.0.0.0:8081"),
                (ADMIN_ADDR_ENV, "127.0.0.1:8081"),
            ]))
            .is_err()
        );
    }

    #[test]
    fn clear_site_data_defaults_to_storage_and_takes_a_list_or_off() -> Result<(), AuthError> {
        use sdk_auth::env::CLEAR_SITE_DATA_ENV;
        use sdk_auth_axum::ClearSiteData::{Cache, Cookies, Storage};
        let kinds =
            |extra: &[(&str, &str)]| ServerConfig::from_env(&env(extra)).map(|c| c.clear_site_data);
        assert_eq!(kinds(&[])?, vec![Storage]);
        assert_eq!(kinds(&[(CLEAR_SITE_DATA_ENV, "off")])?, vec![]);
        assert_eq!(
            kinds(&[(CLEAR_SITE_DATA_ENV, "storage, cookies,cache")])?,
            vec![Storage, Cookies, Cache]
        );
        Ok(())
    }

    #[test]
    fn malformed_values_are_refused() {
        let long_issuer = "x".repeat(81);
        for (name, value) in [
            (TOTP_ISSUER_ENV, long_issuer.as_str()),
            (TOTP_ISSUER_ENV, "Example\u{7}App"),
            (LISTEN_ADDR_ENV, "8080"),
            (REALM_ID_ENV, "default"),
            (REALM_ID_ENV, "00000000-0000-0000-0000-000000000000"),
            (BFF_KEY_ENV, "c2hvcnQ="),
            (BFF_INDEX_KEY_ENV, "not base64!"),
            (TRUSTED_PROXY_HOPS_ENV, "9"),
            (TRUSTED_PROXY_HOPS_ENV, "-1"),
            (PUBLIC_ORIGIN_INSECURE_ENV, "yes"),
            (HSTS_MAX_AGE_ENV, "63072001"),
            (HSTS_MAX_AGE_ENV, "-1"),
            (HSTS_MAX_AGE_ENV, "1y"),
            (HSTS_SUBDOMAINS_ENV, "yes"),
            (sdk_auth::env::CLEAR_SITE_DATA_ENV, "*"),
            (sdk_auth::env::CLEAR_SITE_DATA_ENV, "\"storage\""),
            (
                sdk_auth::env::CLEAR_SITE_DATA_ENV,
                "storage,executionContexts",
            ),
        ] {
            assert!(
                ServerConfig::from_env(&env(&[(name, value)])).is_err(),
                "{name}={value}"
            );
        }
        // Proxy hops without a fingerprint key would be silently ignored.
        let mut development = env(&[
            (PUBLIC_ORIGIN_ENV, "http://127.0.0.1:8080"),
            (PUBLIC_ORIGIN_INSECURE_ENV, "1"),
            (TRUSTED_PROXY_HOPS_ENV, "1"),
        ]);
        development.remove(NETWORK_HASH_KEY_ENV);
        assert!(ServerConfig::from_env(&development).is_err());
    }

    #[test]
    fn only_a_development_origin_may_omit_the_network_key() -> Result<(), AuthError> {
        for origin in [
            "http://127.0.0.1:8080",
            "http://localhost:3000",
            "http://[::1]:8080",
        ] {
            let mut development = env(&[
                (PUBLIC_ORIGIN_ENV, origin),
                (PUBLIC_ORIGIN_INSECURE_ENV, "1"),
            ]);
            development.remove(NETWORK_HASH_KEY_ENV);
            assert!(
                ServerConfig::from_env(&development)?.network.is_none(),
                "{origin}"
            );
        }
        // The development flag never waives the key for an https origin,
        // a non-loopback host, or without the flag itself.
        for (origin, flag) in [
            ("https://app.example", "1"),
            ("https://localhost", "1"),
            ("http://app.localhost:3000", "1"),
            ("http://127.0.0.1:8080", "0"),
        ] {
            let mut online = env(&[
                (PUBLIC_ORIGIN_ENV, origin),
                (PUBLIC_ORIGIN_INSECURE_ENV, flag),
            ]);
            online.remove(NETWORK_HASH_KEY_ENV);
            let refused = message(ServerConfig::from_env(&online));
            assert!(
                refused.starts_with("SDK_AUTH_NETWORK_HASH_KEY_B64 is required"),
                "{origin}: {refused}"
            );
            assert!(!refused.contains(PUBLIC_ORIGIN_INSECURE_ENV), "{origin}");
        }
        let tuned =
            ServerConfig::from_env(&env(&[(HSTS_MAX_AGE_ENV, "0"), (HSTS_SUBDOMAINS_ENV, "1")]))?;
        assert_eq!(tuned.hsts_max_age_seconds, 0);
        assert!(tuned.hsts_include_subdomains);
        Ok(())
    }

    #[test]
    fn rotation_needs_a_distinct_retired_key_id() {
        assert!(ServerConfig::from_env(&env(&[(RETIRED_BFF_KEY_ENV, OTHER_KEY)])).is_err());
        assert!(
            ServerConfig::from_env(&env(&[
                (RETIRED_BFF_KEY_ENV, OTHER_KEY),
                (RETIRED_BFF_KEY_ID_ENV, DEFAULT_BFF_KEY_ID),
            ]))
            .is_err()
        );
        assert!(
            ServerConfig::from_env(&env(&[
                (RETIRED_BFF_KEY_ENV, OTHER_KEY),
                (RETIRED_BFF_KEY_ID_ENV, "bff-v0"),
            ]))
            .is_ok()
        );
    }

    #[test]
    fn delivery_needs_https_and_a_secret() {
        let secret = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        assert!(
            ServerConfig::from_env(&env(&[
                (DELIVERY_URL_ENV, "https://mailer.example/hooks/auth"),
                (DELIVERY_SECRET_ENV, secret),
            ]))
            .is_ok_and(|config| config.delivery.is_some())
        );
        for pairs in [
            vec![(DELIVERY_URL_ENV, "https://mailer.example/hooks/auth")],
            vec![(DELIVERY_SECRET_ENV, secret)],
            vec![
                (DELIVERY_URL_ENV, "http://mailer.example/hooks/auth"),
                (DELIVERY_SECRET_ENV, secret),
            ],
            vec![
                (DELIVERY_URL_ENV, "https://user:pass@mailer.example/"),
                (DELIVERY_SECRET_ENV, secret),
            ],
            vec![
                (DELIVERY_URL_ENV, "https://mailer.example/"),
                (DELIVERY_SECRET_ENV, "whsec_c2hvcnQ="),
            ],
            // The development switch never opens a non-loopback host.
            vec![
                (DELIVERY_URL_ENV, "http://mailer.example/"),
                (DELIVERY_SECRET_ENV, secret),
                (DELIVERY_INSECURE_ENV, "1"),
            ],
            vec![
                (DELIVERY_URL_ENV, "http://localhost:9000/"),
                (DELIVERY_SECRET_ENV, secret),
                (DELIVERY_INSECURE_ENV, "1"),
            ],
        ] {
            assert!(ServerConfig::from_env(&env(&pairs)).is_err(), "{pairs:?}");
        }
        assert!(
            ServerConfig::from_env(&env(&[
                (DELIVERY_URL_ENV, "http://127.0.0.1:9000/hooks"),
                (DELIVERY_SECRET_ENV, secret),
                (DELIVERY_INSECURE_ENV, "1"),
            ]))
            .is_ok_and(|config| config.delivery.is_some_and(|target| target.loopback))
        );
    }

    #[test]
    fn a_provider_needs_its_id_and_its_secret() {
        for (id, secret) in [
            (GOOGLE_CLIENT_ID_ENV, GOOGLE_CLIENT_SECRET_ENV),
            (GITHUB_CLIENT_ID_ENV, GITHUB_CLIENT_SECRET_ENV),
        ] {
            assert!(ServerConfig::from_env(&env(&[(id, "client")])).is_err());
            assert!(ServerConfig::from_env(&env(&[(secret, "hush")])).is_err());
            let both = ServerConfig::from_env(&env(&[(id, "client"), (secret, "hush")]));
            assert_eq!(both.is_ok(), cfg!(feature = "oauth"));
            if let Ok(config) = both {
                assert_eq!(config.google.is_some(), id == GOOGLE_CLIENT_ID_ENV);
                assert_eq!(config.github.is_some(), id == GITHUB_CLIENT_ID_ENV);
                assert!(!format!("{config:?}").contains("hush"));
            }
        }
    }

    #[test]
    fn a_passkey_domain_needs_https_and_the_feature() {
        let with = |origin: &'static str| {
            ServerConfig::from_env(&env(&[
                (PUBLIC_ORIGIN_ENV, origin),
                (PUBLIC_ORIGIN_INSECURE_ENV, "1"),
                (PASSKEY_RP_ID_ENV, "localhost"),
            ]))
        };
        assert!(with("http://localhost:3000").is_err());
        let https = with("https://localhost");
        assert_eq!(https.is_ok(), cfg!(feature = "passkey"));
        assert!(
            https.is_ok_and(|config| config.passkey_rp_id.is_some()) == cfg!(feature = "passkey")
        );
    }

    #[test]
    fn extra_delivery_kinds_are_named_exactly() -> Result<(), AuthError> {
        let secret = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let with = |kinds: &'static str| {
            ServerConfig::from_env(&env(&[
                (DELIVERY_URL_ENV, "https://mailer.example/"),
                (DELIVERY_SECRET_ENV, secret),
                (DELIVERY_EXTRA_KINDS_ENV, kinds),
            ]))
            .map(|config| config.delivery.map(|target| target.extra_kinds))
        };
        assert_eq!(
            with("account_restore, email_change,email_change_revert")?,
            Some(vec![
                DeliveryKind::AccountRestore,
                DeliveryKind::EmailChange,
                DeliveryKind::EmailChangeRevert,
            ])
        );
        for refused in [
            "email_change",
            "email_change_revert",
            "password_reset",
            "*",
            "a,",
        ] {
            assert!(with(refused).is_err(), "{refused}");
        }
        let alone = env(&[(DELIVERY_EXTRA_KINDS_ENV, "account_restore")]);
        assert!(ServerConfig::from_env(&alone).is_err());
        Ok(())
    }

    #[test]
    fn log_settings_are_strict() -> Result<(), AuthError> {
        let defaults = LogSettings::from_env(&HashMap::<String, String>::new())?;
        assert_eq!(defaults.level, Some(tracing::Level::INFO));
        assert!(!defaults.json);
        let off = LogSettings::from_env(&env(&[(LOG_ENV, "off"), (LOG_JSON_ENV, "1")]))?;
        assert_eq!(off.level, None);
        assert!(off.json);
        assert!(LogSettings::from_env(&env(&[(LOG_ENV, "trace")])).is_err());
        Ok(())
    }
}
