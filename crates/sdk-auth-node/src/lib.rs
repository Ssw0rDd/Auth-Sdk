//! Server-side Node.js binding for SDK-Auth.
//!
//! N-API glue is a translation boundary only; authentication rules remain in
//! `sdk-auth-core`.
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use napi::{
    Env, Error, Result, Status,
    bindgen_prelude::{PromiseRaw, Uint8Array},
};
use napi_derive::napi;
use sdk_auth_authorization::{
    ApiKey, CredentialKind, PermissionDefinition, PermissionKey, PrincipalId, Role, RoleKey,
    ServiceAccount,
};
use sdk_auth_core::{
    AdvanceAuthFlow, ApplicationPermissionSpec, AuthConfig, AuthFlow, AuthFlowIntent,
    AuthFlowStatus, AuthFlowStep, AuthFlowStepKind, AuthService, AuthenticatorManagementProof,
    AuthorizationCredential, AuthorizeRequest, BeginFederatedLoginRequest,
    BeginPasskeyLoginRequest, BeginPasskeyRegistrationRequest, BeginTotpEnrollmentRequest,
    BeginTotpReplacementRequest, CancelAuthFlow, CompleteEmailOtpRequest,
    CompleteFederatedLinkRequest, CompleteLoginRequest, ConfirmTotpEnrollmentRequest,
    EmailEvidenceGrade, EmailOtpMode, EmailOtpStore, FederatedLoginOutcome,
    FinishPasskeyLoginRequest, FinishPasskeyRegistrationRequest, IamAdminProof,
    ImportLegacyUserRequest, LegacyUserImportOutcome, LoginOutcome, LoginRequest, ManageMfaRequest,
    MfaManagementProof, PasskeyStore, PrimaryAuthMethod, RateLimitStore, ReconcileApplicationRole,
    RefreshRequest, RegisterRequest, RenamePasskeyRequest, RequestEmailOtpRequest,
    ResetPasswordRequest, RevokePasskeyRequest, RevokeTrustedDeviceRequest, SdkAuth, SdkStore,
    SecondFactorMethod, SecondFactorProof, StartAuthFlow, UnlinkFederatedIdentityRequest,
    VerifiedFederatedClaims,
};
use sdk_auth_crypto::{
    Argon2PasswordEngine, Blake3EmailOtpEngine, DeviceTokenKey, Generation, OsTokenGenerator,
    PasswordSealer, Purpose, RootKeyring, VaultKey, XChaCha20Vault,
};
use sdk_auth_error::AuthError;
use sdk_auth_postgres::{PostgresAuthStore, PostgresConfig, PostgresMigrator};
use sdk_auth_redis::{RedisRateLimitConfig, RedisRateLimitStore};
use sdk_auth_sqlite::{SqliteAuthStore, SqliteMigrator};
use sdk_auth_types::{
    ApiKeyId, AssuranceClassification, AssuranceLevel, AuthFlowId, AuthenticationEvidence,
    DeviceContext, MfaEnrollmentId, Passkey, PasskeyId, PermissionId, RealmId, RoleId, SecretBytes,
    SecretString, ServiceAccountId, Session, SessionId, TrustedDevice, TrustedDeviceId, UserId,
};
use sdk_auth_validation::PasswordPolicy;
#[cfg(feature = "webauthn")]
use sdk_auth_webauthn::{WebAuthnRealmConfig, WebAuthnRegistry};
#[cfg(feature = "webauthn")]
use url::Url;

/// One versioned XChaCha20-Poly1305 vault key supplied by the host.
#[napi(object)]
pub struct NodeVaultKey {
    /// Stable key identifier persisted with ciphertext.
    pub key_id: String,
    /// Exactly 32 bytes of key material.
    pub material: Uint8Array,
}

/// One generation of the root key, from which every other key is derived.
#[napi(object)]
pub struct NodeRootKey {
    /// 1 to 32767, unique.
    pub generation: u32,
    /// Exactly 32 random bytes.
    pub material: Uint8Array,
}

/// One root key of a parsed keyring document.
#[napi(object)]
pub struct NodeKeyringKey {
    /// 1 to 32767.
    pub generation: u32,
    /// `active`, `standby` or `retired`.
    pub state: String,
    /// The 32 bytes of the root key. Fill it with zeros after use.
    pub material: Uint8Array,
}

/// A parsed keyring document.
#[napi(object)]
pub struct NodeKeyring {
    /// Generation that seals; 0 when the per-purpose keys stay active.
    pub active: u32,
    /// Generation that derives the keys which find data by value; 0 when
    /// the per-purpose keys stay active.
    pub lookup: u32,
    /// In ascending order of generation.
    pub keys: Vec<NodeKeyringKey>,
}

/// What `resealPasswords` did with the password hashes of a realm.
#[napi(object)]
pub struct NodeResealedPasswords {
    /// Hashes sealed now with the active root key.
    pub moved: i64,
    /// Hashes that no root key in use opens for their account: those accounts
    /// need a password reset, or the missing key.
    pub unopened: i64,
    /// Hashes without a seal, left alone under `require`: `accept-legacy` seals
    /// them, or those accounts reset their password.
    pub unsealed: i64,
}

/// Reads a keyring document in format 1 (`SDK_AUTH_KEYRING`). A refusal
/// carries a fixed message that quotes nothing from the document.
#[napi]
pub fn parse_keyring(document: String) -> Result<NodeKeyring> {
    let document = SecretString::new(document);
    let keyring = RootKeyring::from_json(document.expose_secret()).map_err(node_error)?;
    let number = |generation: Option<Generation>| generation.map_or(0, |n| u32::from(n.get()));
    Ok(NodeKeyring {
        active: number(keyring.active()),
        lookup: number(keyring.lookup()),
        keys: keyring
            .generations()
            .map(|(generation, state)| NodeKeyringKey {
                generation: u32::from(generation.get()),
                state: state.as_str().to_owned(),
                material: Uint8Array::from(
                    keyring.expose_root(generation).unwrap_or_default().to_vec(),
                ),
            })
            .collect(),
    })
}

// Never carry a JavaScript-backed Uint8Array into an async PostgreSQL task.
// Its N-API reference keeps the JS object alive, but does not make its bytes
// independently owned by Rust.
fn own(material: &Uint8Array) -> SecretBytes {
    SecretBytes::new(material.to_vec())
}

/// The refusal for a missing key. On standby it never hints at activating the
/// root: that would leave behind what the lost key sealed.
fn required(keyring: Option<&RootKeyring>, option: &str) -> Error {
    misconfigured(&if keyring.is_some() {
        format!("{option} is required while the root key is on standby; restore the key in use")
    } else {
        format!("{option} is required unless a root key is active")
    })
}

/// The keys of a service, copied off JavaScript memory and checked before
/// anything connects.
struct NodeKeys {
    vault: XChaCha20Vault,
    keyring: Option<RootKeyring>,
}

/// The key options every constructor takes.
struct NodeKeyOptions {
    active_key_id: Option<String>,
    vault_keys: Option<Vec<NodeVaultKey>>,
    root_keys: Option<Vec<NodeRootKey>>,
    active_generation: Option<u32>,
    lookup_generation: Option<u32>,
}

impl NodeKeys {
    /// Opens, and with `passwordSeal` writes, sealed password hashes.
    fn password_sealer(
        &self,
        seal: Option<&str>,
        until: Option<&str>,
    ) -> Result<Option<Arc<PasswordSealer>>> {
        sdk_auth_core::PasswordSeal::parse(seal, until)
            .and_then(|seal| {
                sdk_auth_core::password_sealer(self.keyring.as_ref(), seal, chrono::Utc::now())
            })
            .map_err(node_error)
    }

    /// An active root seals and every vault key only opens. Without one,
    /// `activeKeyId` names the vault key that seals and the roots only open.
    fn new(options: NodeKeyOptions) -> Result<Self> {
        let keyring = root_keyring(
            options.root_keys,
            options.active_generation,
            options.lookup_generation,
        )?;
        let (root_id, mut keys) = match &keyring {
            Some(keyring) => keyring.vault_keys(Purpose::Vault).map_err(node_error)?,
            None => (None, Vec::new()),
        };
        let active_id = match (root_id, options.active_key_id) {
            (Some(_), Some(_)) => {
                return Err(misconfigured(
                    "activeKeyId must be absent while a root key is active",
                ));
            }
            (Some(id), None) => id,
            // Named among the given keys: `root:N` would seal with a root on
            // standby, which the other instances cannot open yet.
            (None, Some(id))
                if options
                    .vault_keys
                    .as_ref()
                    .is_some_and(|keys| keys.iter().any(|key| key.key_id == id)) =>
            {
                id
            }
            (None, _) => {
                return Err(required(
                    keyring.as_ref(),
                    "activeKeyId, naming one of vaultKeys,",
                ));
            }
        };
        for key in options.vault_keys.unwrap_or_default() {
            let material = own(&key.material);
            distinct(keyring.as_ref(), &material, "vaultKeys")?;
            keys.push(VaultKey::new(key.key_id, material).map_err(node_error)?);
        }
        Ok(Self {
            vault: XChaCha20Vault::new(active_id, keys).map_err(node_error)?,
            keyring,
        })
    }

    /// The key given for one purpose, or the one derived from the active root.
    fn purpose(
        &self,
        given: Option<&Uint8Array>,
        purpose: Purpose,
        option: &str,
    ) -> Result<SecretBytes> {
        if let Some(given) = given {
            let given = own(given);
            distinct(self.keyring.as_ref(), &given, option)?;
            return Ok(given);
        }
        self.keyring
            .as_ref()
            .map(|keyring| keyring.active_subkey(purpose))
            .transpose()
            .map_err(node_error)?
            .flatten()
            .ok_or_else(|| required(self.keyring.as_ref(), option))
    }
}

impl NodeKeys {
    fn email_pepper(&self, given: Option<&Uint8Array>) -> Result<SecretBytes> {
        self.purpose(given, Purpose::EmailOtp, "emailOtp.pepper")
    }

    fn redis_privacy_key(&self, given: Option<&Uint8Array>) -> Result<SecretBytes> {
        self.purpose(given, Purpose::RedisPrivacy, "redisRateLimit.privacyKey")
    }

    /// Signs the device tokens; only an active root has one.
    fn device_token_key(&self) -> Result<Option<DeviceTokenKey>> {
        let Some(keyring) = &self.keyring else {
            return Ok(None);
        };
        keyring
            .active_subkey(Purpose::DeviceCookie)
            .and_then(|key| key.map(|key| DeviceTokenKey::new(&key)).transpose())
            .map_err(node_error)
    }
}

/// Whether the database knows these root keys; see `check_root_keys`. Called
/// last: options refused before it must not leave their key recorded.
async fn check_keys(
    keyring: Option<&RootKeyring>,
    store: &impl sdk_auth_core::RootKeyStore,
) -> Result<()> {
    sdk_auth_core::check_root_keys(store, keyring, chrono::Utc::now())
        .await
        .map_err(node_error)
}

fn distinct(keyring: Option<&RootKeyring>, key: &SecretBytes, option: &str) -> Result<()> {
    if keyring.is_some_and(|keyring| keyring.matches(key.expose_secret())) {
        return Err(misconfigured(&format!(
            "{option} must differ from every root key"
        )));
    }
    Ok(())
}

fn root_keyring(
    keys: Option<Vec<NodeRootKey>>,
    active: Option<u32>,
    lookup: Option<u32>,
) -> Result<Option<RootKeyring>> {
    let generation = |value: u32| u16::try_from(value).ok().and_then(Generation::new);
    let Some(keys) = keys else {
        if active.is_some() || lookup.is_some() {
            return Err(misconfigured(
                "activeGeneration and lookupGeneration need rootKeys",
            ));
        }
        return Ok(None);
    };
    let active = match active {
        None => {
            return Err(misconfigured(
                "activeGeneration is required with rootKeys (0 while the vault keys stay active)",
            ));
        }
        Some(0) => None,
        Some(active) => {
            Some(generation(active).ok_or_else(|| {
                misconfigured("activeGeneration must be 0 or one of the rootKeys")
            })?)
        }
    };
    let lookup = lookup
        .map(|lookup| {
            generation(lookup)
                .ok_or_else(|| misconfigured("lookupGeneration must be one of the rootKeys"))
        })
        .transpose()?;
    let keys = keys
        .iter()
        .map(|key| {
            let generation = generation(key.generation)
                .ok_or_else(|| misconfigured("rootKeys: a generation is 1 to 32767"))?;
            Ok((generation, own(&key.material)))
        })
        .collect::<Result<Vec<_>>>()?;
    RootKeyring::from_roots(
        keys.iter()
            .map(|(generation, material)| (*generation, material.expose_secret())),
        active,
        lookup,
    )
    .map(Some)
    .map_err(|error| misconfigured(&format!("rootKeys: {}", error.message())))
}

struct OwnedNodeEmailOtpOptions {
    mode: String,
    pepper: SecretBytes,
}

fn own_email_otp(
    options: Option<NodeEmailOtpOptions>,
    keys: &NodeKeys,
) -> Result<Option<OwnedNodeEmailOtpOptions>> {
    options
        .map(|options| {
            Ok(OwnedNodeEmailOtpOptions {
                pepper: keys.email_pepper(options.pepper.as_ref())?,
                mode: options.mode,
            })
        })
        .transpose()
}

/// The session floor: an RFC 3339 instant with an offset, at most five
/// minutes ahead. A later floor would refuse every session until then.
fn parse_session_floor(value: Option<String>) -> Result<Option<DateTime<Utc>>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let floor = DateTime::parse_from_rfc3339(value.trim())
        .map(|instant| instant.with_timezone(&Utc))
        .map_err(|_| misconfigured("sessionIssuedAfter must be an RFC 3339 time with an offset"))?;
    if floor > Utc::now() + Duration::minutes(5) {
        return Err(misconfigured(
            "sessionIssuedAfter is more than 5 minutes in the future",
        ));
    }
    Ok(Some(floor))
}

/// The bounded queue Argon2 runs on. napi runs async methods on a
/// multi-thread Tokio runtime: hashing must not hold a worker other requests
/// are queued on, the pool caps hash memory under a burst of logins, and a
/// login that waits too long for a slot fails with retryable `POOL_EXHAUSTED`.
fn hash_executor(
    max_concurrent_hashes: Option<u32>,
    hash_queue_timeout_ms: Option<u32>,
) -> Result<sdk_auth_crypto::TokioBlockingExecutor> {
    let mut executor = match max_concurrent_hashes {
        None => sdk_auth_crypto::TokioBlockingExecutor::recommended(),
        Some(limit) => usize::try_from(limit)
            .ok()
            .filter(|limit| sdk_auth_crypto::CONCURRENT_HASHES.contains(limit))
            .and_then(std::num::NonZeroUsize::new)
            .map(sdk_auth_crypto::TokioBlockingExecutor::new)
            .ok_or_else(|| misconfigured("maxConcurrentHashes must be 1 to 256"))?,
    };
    if let Some(millis) = hash_queue_timeout_ms.map(u64::from) {
        if !sdk_auth_crypto::HASH_QUEUE_TIMEOUT_MS.contains(&millis) {
            return Err(misconfigured("hashQueueTimeoutMs must be 100 to 30000"));
        }
        executor = executor.with_queue_timeout(std::time::Duration::from_millis(millis));
    }
    Ok(executor)
}

/// Argon2id cost for new password hashes. It must sit on the OWASP equivalence
/// table (at least 46 MiB with 1 pass, 19 MiB with 2, 12 MiB with 3, 9 MiB with 4,
/// 7 MiB with 5), at most 1 GiB, 10 passes and 8 lanes. Anything else is refused at
/// construction with `MISCONFIGURED:`; there is no clamp and no fallback.
#[napi(object)]
pub struct NodeArgon2Options {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over the memory.
    pub iterations: u32,
    /// Lanes, 1 to 8. It does not count toward the floor.
    pub parallelism: u32,
}

/// The engine for `options`, or the default cost (19456 KiB, 2 passes, 1 lane).
fn argon2_engine(options: Option<NodeArgon2Options>) -> Result<Argon2PasswordEngine> {
    match options {
        None => Argon2PasswordEngine::recommended(),
        Some(cost) => Argon2PasswordEngine::new(sdk_auth_crypto::Argon2Settings {
            memory_kib: cost.memory_kib,
            iterations: cost.iterations,
            parallelism: cost.parallelism,
        }),
    }
    .map_err(node_error)
}

/// Constructor options for the server-side authentication service.
#[napi(object)]
pub struct NodeAuthOptions {
    /// Path to a database already migrated with [`migrate_sqlite`].
    pub sqlite_path: String,
    /// Key used for newly sealed MFA secrets. Required without an active root
    /// key, refused with one.
    pub active_key_id: Option<String>,
    /// Active and retained decryption keys. Required without an active root
    /// key; with one they only open what they sealed.
    pub vault_keys: Option<Vec<NodeVaultKey>>,
    /// 1 to 32 generations of the root key. The vault key, and the pepper and
    /// privacy key left out below, are derived from it.
    pub root_keys: Option<Vec<NodeRootKey>>,
    /// Required with `rootKeys`: the generation that seals, or 0 while the
    /// vault keys stay active and the roots only open.
    pub active_generation: Option<u32>,
    /// The generation that derives the pepper and the privacy key while a root
    /// is being rotated. Default: `activeGeneration`.
    pub lookup_generation: Option<u32>,
    /// Optional exact-origin WebAuthn relying parties, one per SDK realm.
    pub webauthn_realms: Option<Vec<NodeWebAuthnRealmOptions>>,
    /// Optional passwordless email-code policy and private pepper.
    pub email_otp: Option<NodeEmailOtpOptions>,
    /// RFC 3339 instant kept outside the database. Sessions created earlier are rejected.
    pub session_issued_after: Option<String>,
    /// Password hashes computed at once, 1 to 256. Default: one per CPU, at least two.
    pub max_concurrent_hashes: Option<u32>,
    /// Milliseconds a login waits for a hashing slot, 100 to 30000 (default 2000).
    /// Past it the call fails with the retryable `POOL_EXHAUSTED`.
    pub hash_queue_timeout_ms: Option<u32>,
    /// Least milliseconds a failed password sign-in takes, 0 to 5000 (default
    /// 250), so its duration does not tell whether the account exists.
    pub login_failure_floor_ms: Option<u32>,
    /// Wrong passwords in a row, from anywhere, before the account's password
    /// stops being checked until a reset (`PASSWORD_RESET_REQUIRED`): 10 to
    /// 100, or 0 for no limit (the default). Needs an active root key. Turn it
    /// on only if you deliver reset links and hand each `deviceToken` back at
    /// sign-in, or strangers can stop the owner.
    pub login_max_consecutive_failures: Option<u32>,
    /// Seals each password hash to its account, so a hash copied from another
    /// account signs nobody in: `accept-legacy`, which also takes a hash
    /// without a seal until `passwordSealUntil`, then `require`. Needs an
    /// active root key. Absent, sealed hashes open and none is sealed.
    pub password_seal: Option<String>,
    /// End of `accept-legacy`, an RFC 3339 time at most 90 days ahead. From
    /// then on the service does not start in that mode.
    pub password_seal_until: Option<String>,
    /// Fewest characters a new password may have, 8 to 64 (default 12).
    pub password_min_length: Option<u32>,
    /// Words a new password must not be, such as product, company or brand
    /// names: at most 100, each of 3 to 64 characters.
    pub password_context_words: Option<Vec<String>>,
    /// Name users see for the service, which a new password must not be
    /// either. Pass the TOTP issuer when there is no other.
    pub app_name: Option<String>,
    /// Session lifetimes preset: `aal1` (default), `aal2`, `aal3` or `custom`.
    /// `aal2` and `aal3` end a session sooner and ignore remember-me, as NIST
    /// SP 800-63B-4 asks. Out-of-range times fail at construction.
    pub session_preset: Option<String>,
    /// Access token lifetime in seconds (default 600).
    pub access_ttl_seconds: Option<u32>,
    /// Session lifetime without remember-me, in seconds (default 604800).
    pub session_ttl_seconds: Option<u32>,
    /// Session lifetime with remember-me, in seconds (default 2592000);
    /// `aal2` and `aal3` accept none.
    pub remember_me_ttl_seconds: Option<u32>,
    /// Seconds without use after which a session ends (default 259200, 72 h);
    /// `0` turns it off, which only `custom` accepts.
    pub idle_timeout_seconds: Option<u32>,
    /// Seconds between two writes of a session's last use (default 60).
    pub touch_interval_seconds: Option<u32>,
    /// Argon2id cost for new hashes; see [`NodeArgon2Options`]. Default: 19456 KiB,
    /// 2 passes, 1 lane. Stored hashes keep verifying and are rehashed at login.
    pub argon2: Option<NodeArgon2Options>,
    /// What a correct sign-in does when the account's password is found
    /// breached. The native service has no breach source, so only `off` is
    /// accepted: `require_change` and `flag` fail with `MISCONFIGURED`, since
    /// the sign-in check runs in the Rust server.
    pub compromised_password: Option<String>,
    /// Days a sign-in's clean breach mark is trusted before the password is
    /// looked up again, 1 to 90 (default 30). Only checked here.
    pub breach_recheck_days: Option<u32>,
}

/// Asynchronous PostgreSQL composition options for a server-side Node host.
#[napi(object)]
pub struct NodePostgresAuthOptions {
    /// PostgreSQL URL. Production endpoints require verified TLS.
    pub database_url: String,
    /// Permits plaintext PostgreSQL only when the URL targets loopback.
    pub allow_insecure_localhost: Option<bool>,
    /// Key used for newly sealed MFA secrets. Required without an active root
    /// key, refused with one.
    pub active_key_id: Option<String>,
    /// Active and retained decryption keys. Required without an active root
    /// key; with one they only open what they sealed.
    pub vault_keys: Option<Vec<NodeVaultKey>>,
    /// 1 to 32 generations of the root key. The vault key, and the pepper and
    /// privacy key left out below, are derived from it.
    pub root_keys: Option<Vec<NodeRootKey>>,
    /// Required with `rootKeys`: the generation that seals, or 0 while the
    /// vault keys stay active and the roots only open.
    pub active_generation: Option<u32>,
    /// The generation that derives the pepper and the privacy key while a root
    /// is being rotated. Default: `activeGeneration`.
    pub lookup_generation: Option<u32>,
    /// Optional exact-origin WebAuthn relying parties, one per SDK realm.
    pub webauthn_realms: Option<Vec<NodeWebAuthnRealmOptions>>,
    /// Optional dedicated Redis rate limiter. PostgreSQL is used when absent.
    pub redis_rate_limit: Option<NodeRedisRateLimitOptions>,
    /// Optional passwordless email-code policy and private pepper.
    pub email_otp: Option<NodeEmailOtpOptions>,
    /// RFC 3339 instant kept outside the database. Sessions created earlier are rejected.
    pub session_issued_after: Option<String>,
    /// Password hashes computed at once, 1 to 256. Default: one per CPU, at least two.
    pub max_concurrent_hashes: Option<u32>,
    /// Milliseconds a login waits for a hashing slot, 100 to 30000 (default 2000).
    /// Past it the call fails with the retryable `POOL_EXHAUSTED`.
    pub hash_queue_timeout_ms: Option<u32>,
    /// Least milliseconds a failed password sign-in takes, 0 to 5000 (default
    /// 250), so its duration does not tell whether the account exists.
    pub login_failure_floor_ms: Option<u32>,
    /// Wrong passwords in a row, from anywhere, before the account's password
    /// stops being checked until a reset (`PASSWORD_RESET_REQUIRED`): 10 to
    /// 100, or 0 for no limit (the default). Needs an active root key. Turn it
    /// on only if you deliver reset links and hand each `deviceToken` back at
    /// sign-in, or strangers can stop the owner.
    pub login_max_consecutive_failures: Option<u32>,
    /// Seals each password hash to its account, so a hash copied from another
    /// account signs nobody in: `accept-legacy`, which also takes a hash
    /// without a seal until `passwordSealUntil`, then `require`. Needs an
    /// active root key. Absent, sealed hashes open and none is sealed.
    pub password_seal: Option<String>,
    /// End of `accept-legacy`, an RFC 3339 time at most 90 days ahead. From
    /// then on the service does not start in that mode.
    pub password_seal_until: Option<String>,
    /// Fewest characters a new password may have, 8 to 64 (default 12).
    pub password_min_length: Option<u32>,
    /// Words a new password must not be, such as product, company or brand
    /// names: at most 100, each of 3 to 64 characters.
    pub password_context_words: Option<Vec<String>>,
    /// Name users see for the service, which a new password must not be
    /// either. Pass the TOTP issuer when there is no other.
    pub app_name: Option<String>,
    /// Session lifetimes preset: `aal1` (default), `aal2`, `aal3` or `custom`.
    /// `aal2` and `aal3` end a session sooner and ignore remember-me, as NIST
    /// SP 800-63B-4 asks. Out-of-range times fail at construction.
    pub session_preset: Option<String>,
    /// Access token lifetime in seconds (default 600).
    pub access_ttl_seconds: Option<u32>,
    /// Session lifetime without remember-me, in seconds (default 604800).
    pub session_ttl_seconds: Option<u32>,
    /// Session lifetime with remember-me, in seconds (default 2592000);
    /// `aal2` and `aal3` accept none.
    pub remember_me_ttl_seconds: Option<u32>,
    /// Seconds without use after which a session ends (default 259200, 72 h);
    /// `0` turns it off, which only `custom` accepts.
    pub idle_timeout_seconds: Option<u32>,
    /// Seconds between two writes of a session's last use (default 60).
    pub touch_interval_seconds: Option<u32>,
    /// Argon2id cost for new hashes; see [`NodeArgon2Options`]. Default: 19456 KiB,
    /// 2 passes, 1 lane. Stored hashes keep verifying and are rehashed at login.
    pub argon2: Option<NodeArgon2Options>,
    /// What a correct sign-in does when the account's password is found
    /// breached. The native service has no breach source, so only `off` is
    /// accepted: `require_change` and `flag` fail with `MISCONFIGURED`, since
    /// the sign-in check runs in the Rust server.
    pub compromised_password: Option<String>,
    /// Days a sign-in's clean breach mark is trusted before the password is
    /// looked up again, 1 to 90 (default 30). Only checked here.
    pub breach_recheck_days: Option<u32>,
}

/// Rows removed by one `purgeExpired` call.
#[napi(object)]
pub struct NodePurgeReport {
    /// Sessions that expired or were revoked, with their tokens.
    pub sessions: u32,
    /// Expired tokens of sessions that remain.
    pub tokens: u32,
    /// Expired verification, reset, OTP, MFA and passkey challenges.
    pub challenges: u32,
    /// Idle login attempt counters.
    pub attempts: u32,
}

/// One outbox event leased to this consumer by `claimEvents`.
#[napi(object)]
pub struct NodeClaimedEvent {
    /// Event id; receivers deduplicate on it.
    pub id: String,
    /// Lease to pass to `acknowledgeEvent` and `releaseClaim`.
    pub claim_id: String,
    /// Realm of the event.
    pub realm_id: String,
    /// User of the event.
    pub user_id: String,
    /// Snake-case kind, such as `login_succeeded`.
    pub kind: String,
    /// Secret-free JSON payload.
    pub payload: String,
    /// RFC 3339 creation time.
    pub created_at: String,
    /// RFC 3339 instant after which another consumer may claim the event.
    pub lease_expires_at: String,
}

fn saturating_u32(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Non-secret PostgreSQL pool occupancy exposed for readiness and load gates.
#[napi(object)]
pub struct NodePostgresPoolStatus {
    /// Current total number of open connections.
    pub size: u32,
    /// Current number of idle connections.
    pub idle: u32,
    /// Configured upper bound.
    pub max: u32,
    /// Whether graceful shutdown has closed the pool.
    pub closed: bool,
}

/// Passwordless email-code configuration for a trusted Node.js host.
#[napi(object)]
pub struct NodeEmailOtpOptions {
    /// `existing_users_only` or `sign_in_or_sign_up`.
    pub mode: String,
    /// Dedicated 32-byte secret used only to digest email codes. Derived when
    /// left out with an active root key.
    pub pepper: Option<Uint8Array>,
}

/// Dedicated distributed throttling options for the Node composition root.
#[napi(object)]
pub struct NodeRedisRateLimitOptions {
    /// Redis URL. Production endpoints require TLS through `rediss://`.
    pub redis_url: String,
    /// Exactly 32 secret bytes used to hide email/network bucket subjects.
    /// Derived when left out with an active root key.
    pub privacy_key: Option<Uint8Array>,
    /// Optional deployment namespace. Defaults to `sdk-auth`.
    pub namespace: Option<String>,
    /// Permits plaintext Redis only when the URL targets loopback.
    pub allow_insecure_localhost: Option<bool>,
}

/// Exact-origin WebAuthn relying-party configuration for one SDK realm.
#[napi(object)]
pub struct NodeWebAuthnRealmOptions {
    /// SDK realm mapped to this relying party.
    pub realm_id: String,
    /// Immutable relying-party identifier.
    pub rp_id: String,
    /// Human-readable relying-party name.
    pub rp_name: String,
    /// Exact HTTPS or Android signing-certificate origins accepted for ceremonies.
    pub origins: Vec<String>,
}

/// Fresh proof for passkey registration or revocation.
#[napi(object)]
pub struct NodeAuthenticatorManagementProof {
    /// `current_passkey_session`, `current_mfa_session`, `recent_sign_in`
    /// (account without a password, signed in within the management window)
    /// or `password`.
    pub kind: String,
    /// Current password when `kind` is `password`.
    pub password: Option<String>,
    /// Optional `totp` or `recovery_code` for an MFA-enabled account.
    pub second_factor_kind: Option<String>,
    /// Current second-factor value.
    pub second_factor: Option<String>,
}

/// Fresh human proof required for one IAM mutation.
#[napi(object)]
pub struct NodeIamAdminProof {
    /// Realm being administered.
    pub realm_id: String,
    /// Active opaque user access token.
    pub access_token: String,
    /// Current password.
    pub password: String,
    /// `totp` or `recovery_code`.
    pub proof_kind: String,
    /// Current second-factor proof.
    pub second_factor: String,
}

/// One application permission requested during role reconciliation.
#[napi(object)]
pub struct NodeApplicationPermissionSpec {
    /// Immutable canonical `resource:action` key.
    pub key: String,
    /// Human-readable catalog description used on first creation.
    pub description: String,
}

/// Result of an explicit SQLite migration.
#[napi(object)]
pub struct NodeMigrationReport {
    /// Schema version before migration.
    pub from: u32,
    /// Schema version after migration.
    pub to: u32,
    /// Ordered versions applied by the invocation.
    pub applied: Vec<u32>,
}

/// Device metadata supplied by a trusted Node.js host.
#[napi(object)]
pub struct NodeDeviceContext {
    /// User-visible device label.
    pub name: Option<String>,
    /// Privacy-preserving network fingerprint created by the host.
    pub network_hash: Option<String>,
    /// Bounded user-agent summary.
    pub user_agent: Option<String>,
}

/// Server-only password operation bound to a Flow revision and retry key.
#[napi(object)]
pub struct NodeIdempotentPasswordFlowRequest {
    /// Realm that owns the Flow and account.
    pub realm_id: String,
    /// Account email submitted to password verification.
    pub email: String,
    /// Plaintext password used only for this verification.
    pub password: String,
    /// Whether to request a longer-lived refresh session.
    pub remember_me: bool,
    /// Existing sign-in Flow identifier.
    pub flow_id: String,
    /// Revision observed before this password step.
    pub expected_revision: u32,
    /// Generate and retain on the trusted host; never take this from the browser.
    pub retry_key: String,
    /// Optional trusted-host device summary.
    pub device: Option<NodeDeviceContext>,
    /// The `deviceToken` an earlier sign-in gave this browser.
    pub device_token: Option<String>,
}

/// Server-only second-factor operation bound to a Flow revision and retry key.
#[napi(object)]
pub struct NodeIdempotentSecondFactorFlowRequest {
    /// Realm that owns the Flow and account.
    pub realm_id: String,
    /// Opaque challenge returned by the password step.
    pub challenge_token: String,
    /// `totp` or `recovery_code`.
    pub proof_kind: String,
    /// User-provided second-factor proof.
    pub proof: String,
    /// Existing sign-in Flow identifier.
    pub flow_id: String,
    /// Revision observed before this second-factor step.
    pub expected_revision: u32,
    /// Generate and retain on the trusted host; never take this from the browser.
    pub retry_key: String,
}

/// Intent that owns one resumable authentication flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[napi(string_enum = "snake_case")]
pub enum NodeAuthFlowIntent {
    /// Authenticate an existing account.
    SignIn,
    /// Create and verify a new account.
    SignUp,
    /// Recover access to an existing account.
    Recover,
    /// Attach an external identity to an authenticated account.
    LinkIdentity,
    /// Establish fresh proof for account management.
    Reauthenticate,
    /// Increase assurance before a protected operation.
    StepUp,
}

/// Lifecycle of a resumable authentication flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[napi(string_enum = "snake_case")]
pub enum NodeAuthFlowStatus {
    /// A current step remains to be completed.
    Pending,
    /// Every required step completed exactly once.
    Completed,
    /// The caller explicitly abandoned the flow.
    Cancelled,
}

/// Stable discriminant used for compare-and-advance operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[napi(string_enum = "snake_case")]
pub enum NodeAuthFlowStepKind {
    /// Collect an account identifier.
    Identify,
    /// Verify one primary strategy.
    VerifyPrimary,
    /// Verify control of an email address.
    VerifyEmail,
    /// Verify one configured second factor.
    VerifySecondFactor,
    /// Prove and attach an external identity.
    LinkIdentity,
    /// Collect application-required profile fields.
    CompleteProfile,
    /// Select an active organization context.
    SelectOrganization,
    /// Accept an immutable policy version.
    AcceptTerms,
}

/// One primary strategy offered by a secret-free Flow step.
#[derive(Debug, Clone, PartialEq, Eq)]
#[napi(discriminant = "kind", discriminant_case = "snake_case")]
pub enum NodePrimaryAuthMethod {
    /// Locally verified password.
    Password,
    /// Single-use code delivered to an email channel.
    EmailOtp,
    /// WebAuthn passkey ceremony.
    Passkey,
    /// External OAuth or OpenID Connect provider.
    Federated {
        /// Stable provider registry identifier.
        provider_id: String,
    },
}

/// One second-factor strategy offered by a Flow step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[napi(string_enum = "snake_case")]
pub enum NodeFlowSecondFactorMethod {
    /// Time-based one-time password.
    Totp,
    /// Single-use recovery code.
    RecoveryCode,
}

/// Ordered, secret-free authentication requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
#[napi(discriminant = "kind", discriminant_case = "snake_case")]
pub enum NodeAuthFlowStep {
    /// Collect the account identifier.
    Identify,
    /// Verify exactly one of the offered primary methods.
    VerifyPrimary {
        /// Allowed methods selected by host policy.
        methods: Vec<NodePrimaryAuthMethod>,
    },
    /// Verify control of the primary email channel.
    VerifyEmail,
    /// Verify exactly one configured second factor.
    VerifySecondFactor {
        /// Allowed second-factor methods.
        methods: Vec<NodeFlowSecondFactorMethod>,
    },
    /// Attach a specific provider identity after fresh proof.
    LinkIdentity {
        /// Stable provider registry identifier.
        provider_id: String,
    },
    /// Collect application-required profile information.
    CompleteProfile,
    /// Select the active organization for the new session.
    SelectOrganization,
    /// Accept an immutable policy version.
    AcceptTerms {
        /// Host-defined immutable policy version.
        policy_version: String,
    },
}

/// Public secret-free projection of one resumable authentication flow.
#[napi(object, object_from_js = false)]
pub struct NodeAuthFlow {
    /// Stable flow identifier.
    pub id: String,
    /// Owning realm identifier.
    pub realm_id: String,
    /// User-visible flow intent.
    pub intent: NodeAuthFlowIntent,
    /// Pending or terminal lifecycle.
    pub status: NodeAuthFlowStatus,
    /// Optimistic concurrency revision.
    pub revision: u32,
    /// Number of ordered requirements already completed.
    pub completed_steps: u32,
    /// Current requirement; absent for terminal flows.
    pub current_step: Option<NodeAuthFlowStep>,
    /// Current and subsequent requirements; empty for terminal flows.
    pub remaining_steps: Vec<NodeAuthFlowStep>,
    /// Creation time in RFC 3339 format.
    pub created_at: String,
    /// Last successful transition time in RFC 3339 format.
    pub updated_at: String,
    /// Absolute expiration time in RFC 3339 format.
    pub expires_at: String,
}

/// Successful registration returned to the trusted Node.js host.
#[napi(object)]
pub struct NodeRegistration {
    /// Created user identifier.
    pub user_id: String,
    /// Validated email.
    pub email: String,
    /// Verification secret that must never be logged.
    pub verification_token: String,
    /// Verification expiration in RFC 3339 format.
    pub verification_expires_at: String,
}

/// UUID-preserving legacy identity accepted only by an offline trusted host.
#[napi(object)]
pub struct NodeLegacyUserImportRequest {
    /// Realm receiving the identity.
    pub realm_id: String,
    /// Stable legacy UUID.
    pub user_id: String,
    /// Operator-reviewed primary email mapping.
    pub email: String,
    /// Original RFC 3339 account creation timestamp.
    pub created_at: String,
}

/// Idempotent result of staging one legacy identity.
#[napi(object)]
pub struct NodeLegacyUserImportResult {
    /// `imported` or `already_present`.
    pub status: String,
    /// Stable preserved user identifier.
    pub user_id: String,
    /// Validated primary email.
    pub email: String,
}

/// Successful authentication or refresh result.
#[napi(object)]
pub struct NodeAuthentication {
    /// Authenticated user identifier.
    pub user_id: String,
    /// Validated primary email for the authenticated user.
    pub email: String,
    /// Conservative `aal1`, `aal2`, or `aal3` session assurance.
    pub assurance_level: String,
    /// Policy-neutral classification that does not mislabel email OTP as NIST AAL.
    pub assurance_classification: String,
    /// Ordered authentication evidence established by the ceremony.
    pub authentication_methods: Vec<String>,
    /// Time at which the session authentication ceremony completed.
    pub authenticated_at: String,
    /// End of the default five-minute fresh-proof window, when applicable.
    pub step_up_expires_at: Option<String>,
    /// Active session identifier.
    pub session_id: String,
    /// Short-lived access bearer token.
    pub access_token: String,
    /// Single-use refresh bearer token.
    pub refresh_token: String,
    /// Access expiration in RFC 3339 format.
    pub access_expires_at: String,
    /// Session expiration in RFC 3339 format.
    pub session_expires_at: String,
    /// New or rotated trusted-device identifier.
    pub trusted_device_id: Option<String>,
    /// New or rotated trusted-device bearer token.
    pub trusted_device_token: Option<String>,
    /// Absolute trusted-device expiration.
    pub trusted_device_expires_at: Option<String>,
    /// Marks this browser as one the account uses, for the next `login`. Keep
    /// it in an HttpOnly cookie for about a year. Only on a sign-in, with an
    /// active root key. It opens nothing by itself.
    pub device_token: Option<String>,
    /// `false` when the session preset (`aal2`, `aal3`) ignores remember-me:
    /// the host must then set a session cookie, with no `Max-Age`. Absent
    /// counts as `true`.
    pub persistent: Option<bool>,
}

/// Allowlisted public session metadata resolved from an access token.
#[napi(object)]
pub struct NodeAccessValidation {
    /// Authenticated user identifier.
    pub user_id: String,
    /// Validated primary email.
    pub email: String,
    /// Primary email verification asserted by the SDK, never by the browser.
    pub email_verified: bool,
    /// Conservative `aal1`, `aal2`, or `aal3` session assurance.
    pub assurance_level: String,
    /// Policy-neutral classification that does not mislabel email OTP as NIST AAL.
    pub assurance_classification: String,
    /// Ordered authentication evidence established by the ceremony.
    pub authentication_methods: Vec<String>,
    /// Time at which the session authentication ceremony completed.
    pub authenticated_at: String,
    /// End of the default five-minute fresh-proof window, when applicable.
    pub step_up_expires_at: Option<String>,
    /// Absolute server-side session expiration.
    pub session_expires_at: String,
    /// Whether the password must change: the check after a sign-in found it
    /// breached. Always `false` while the native service has no breach source.
    pub password_change_required: bool,
}

/// Secret-free account security capabilities.
#[napi(object)]
pub struct NodeAccountSecurity {
    /// Whether the primary email has been verified.
    pub email_verified: bool,
    /// Whether a local password exists.
    pub has_password: bool,
    /// Whether an active TOTP factor exists.
    pub mfa_enabled: bool,
}

/// Owned active session metadata. No bearer or network fingerprint is exposed.
#[napi(object)]
pub struct NodeSessionView {
    /// Non-secret session identifier, usable only by its authenticated owner.
    pub id: String,
    /// Whether this is the requesting session.
    pub current: bool,
    /// Host-supplied device label, when available.
    pub device_name: Option<String>,
    /// Session creation time.
    pub created_at: String,
    /// Most recent activity time.
    pub last_seen_at: String,
    /// Absolute session expiry.
    pub expires_at: String,
}

/// Bounded page of active sessions.
#[napi(object)]
pub struct NodeSessionPage {
    /// At most 32 owned sessions.
    pub sessions: Vec<NodeSessionView>,
    /// Last session ID when another page exists.
    pub next_cursor: Option<String>,
}

/// Revocation result; `current` is derived server-side.
#[napi(object)]
pub struct NodeSessionRevocation {
    /// Whether an owned session was revoked.
    pub revoked: bool,
    /// Whether the caller's own session was revoked.
    pub current: bool,
}

/// WebAuthn challenge with server-side state referenced by an opaque handle.
#[napi(object)]
pub struct NodePasskeyChallenge {
    /// Opaque single-use ceremony handle.
    pub ceremony_token: String,
    /// JSON options converted to browser binary fields before `create` or `get`.
    pub public_options_json: String,
    /// Ceremony expiration in RFC 3339 format.
    pub expires_at: String,
}

/// Public passkey metadata without credential verification material.
#[napi(object)]
pub struct NodePasskey {
    /// Stable SDK passkey identifier.
    pub id: String,
    /// User-visible passkey label.
    pub label: String,
    /// Whether the authenticator is backup eligible.
    pub backup_eligible: bool,
    /// Current backup state.
    pub backed_up: bool,
    /// Creation time in RFC 3339 format.
    pub created_at: String,
    /// Most recent successful use.
    pub last_used_at: Option<String>,
    /// Revocation time.
    pub revoked_at: Option<String>,
}

/// Discriminated result of the password phase.
#[napi(object)]
pub struct NodeLoginOutcome {
    /// `authenticated` or `second_factor_required`.
    pub kind: String,
    /// Present only when authentication completed.
    pub authentication: Option<NodeAuthentication>,
    /// Opaque pending-login token.
    pub challenge_token: Option<String>,
    /// Supported proof method names.
    pub methods: Vec<String>,
    /// Pending-login expiration.
    pub challenge_expires_at: Option<String>,
}

/// Discriminated result after a trusted provider adapter verified OAuth/OIDC.
#[napi(object)]
pub struct NodeFederatedLoginOutcome {
    /// `authenticated`, `link_required`, or `registration_required`.
    pub kind: String,
    /// Present only when a browser session can be established immediately.
    pub authentication: Option<NodeAuthentication>,
    /// Existing user that must prove account control before linking.
    pub link_user_id: Option<String>,
    /// Single-use account-link bearer retained by the trusted BFF.
    pub link_token: Option<String>,
    /// Account-link expiration in RFC 3339 format.
    pub link_expires_at: Option<String>,
}

/// Public metadata returned after an explicit federated-identity link.
#[napi(object)]
pub struct NodeFederatedIdentityLink {
    /// SDK identity-link identifier.
    pub identity_id: String,
    /// Stable SDK user identifier.
    pub user_id: String,
    /// Provider configuration key.
    pub provider_id: String,
    /// Exact verified issuer.
    pub issuer: String,
    /// Revocation time in RFC 3339 format, when this call revoked the identity.
    pub revoked_at: Option<String>,
}

/// One active external identity owned by the authenticated account.
#[napi(object)]
pub struct NodeFederatedIdentity {
    /// SDK identity-link identifier.
    pub identity_id: String,
    /// Provider configuration key.
    pub provider_id: String,
    /// Exact external authority.
    pub issuer: String,
    /// Durable external subject needed to unlink.
    pub subject: String,
    /// Provider-verified email observed when the link was created.
    pub verified_email: String,
    /// Link creation time in RFC 3339 format.
    pub created_at: String,
    /// Most recent provider authentication in RFC 3339 format, when recorded.
    pub last_used_at: Option<String>,
}

fn federated_email_evidence(
    email_verified: bool,
    email_evidence: Option<String>,
) -> std::result::Result<EmailEvidenceGrade, AuthError> {
    match email_evidence.as_deref() {
        Some("authoritative") => Ok(EmailEvidenceGrade::Authoritative),
        Some("provider_verified") => Ok(EmailEvidenceGrade::ProviderVerified),
        Some("hint") => Ok(EmailEvidenceGrade::Hint),
        None if !email_verified => Ok(EmailEvidenceGrade::Hint),
        Some(_) | None => Err(AuthError::invalid_input()),
    }
}

/// Trusted claims and browser context for one federated-login resolution.
#[napi(object)]
pub struct NodeVerifiedFederatedLoginRequest {
    /// Realm in which the provider is configured.
    pub realm_id: String,
    /// Stable provider configuration key.
    pub provider_id: String,
    /// Exact issuer verified by the provider adapter.
    pub issuer: String,
    /// Durable provider subject.
    pub subject: String,
    /// Optional provider email attribute.
    pub email: Option<String>,
    /// Compatibility flag. It cannot make an address authoritative.
    ///
    /// `true` without `email_evidence` is rejected. `false` without a grade
    /// stays a hint and cannot register or link.
    pub email_verified: bool,
    /// Adapter grade: `hint`, `provider_verified`, or `authoritative`.
    ///
    /// When present, this grade wins. The boolean cannot raise it.
    pub email_evidence: Option<String>,
    /// Whether the resulting SDK session uses extended lifetime.
    pub remember_me: bool,
    /// Bounded device metadata for the resulting SDK session.
    pub device: Option<NodeDeviceContext>,
}

/// One-time challenge returned to a trusted delivery layer.
#[napi(object)]
pub struct NodeChallenge {
    /// Stored account address. Deliver only here.
    pub recipient_email: String,
    /// One-time bearer secret.
    pub token: String,
    /// Expiration in RFC 3339 format.
    pub expires_at: String,
}

/// Email code returned only to the trusted delivery layer.
#[napi(object)]
pub struct NodeEmailOtpDelivery {
    /// Address that must receive the code. Never replace it with the request text.
    pub recipient_email: String,
    /// Exactly eight decimal digits. Never send this value to the browser response.
    pub code: String,
    /// Challenge expiration in RFC 3339 format.
    pub expires_at: String,
}

/// Verification or reset material bound to the account address.
#[napi(object)]
pub struct NodeAccountEmailDelivery {
    /// Stored account address. Do not replace this with the request text.
    pub recipient_email: String,
    /// One-time bearer secret.
    pub token: String,
    /// Expiration in RFC 3339 format.
    pub expires_at: String,
}

/// Disabled and deletion state of an account.
#[napi(object)]
pub struct NodeAccountStatus {
    /// When the account was disabled, in RFC 3339 format.
    pub disabled_at: Option<String>,
    /// When a self-service deletion becomes final, in RFC 3339 format.
    pub deletion_scheduled_at: Option<String>,
}

/// A scheduled self-service deletion.
#[napi(object)]
pub struct NodeScheduledAccountDeletion {
    /// When the account is deleted for good, in RFC 3339 format.
    pub delete_at: String,
    /// Send this to the account address: it restores the account until `delete_at`.
    pub restore: NodeAccountEmailDelivery,
}

/// A confirmed email change. Every session of the account was revoked.
#[napi(object)]
pub struct NodeEmailChangeConfirmation {
    /// Account identifier.
    pub user_id: String,
    /// The new, verified address.
    pub email: String,
    /// Send this to the previous address: it undoes the change.
    pub revert: NodeAccountEmailDelivery,
}

/// Email code bound to the account address, or the accepted signup address.
#[napi(object)]
pub struct NodeEmailOtpAccountDelivery {
    /// Address that must receive the code.
    pub recipient_email: String,
    /// Exactly eight decimal digits.
    pub code: String,
    /// Expiration in RFC 3339 format.
    pub expires_at: String,
}

/// Secret TOTP enrollment material returned once.
#[napi(object)]
pub struct NodeTotpEnrollment {
    /// Pending enrollment identifier.
    pub enrollment_id: String,
    /// Base32 seed for manual entry.
    pub base32_secret: String,
    /// Secret-bearing `otpauth` URI.
    pub provisioning_uri: String,
    /// Enrollment expiration.
    pub expires_at: String,
}

/// Result of activating or replacing TOTP.
#[napi(object)]
pub struct NodeTotpActivation {
    /// Single-display recovery codes.
    pub recovery_codes: Vec<String>,
    /// Optional trusted-device identifier.
    pub trusted_device_id: Option<String>,
    /// Optional trusted-device bearer token.
    pub trusted_device_token: Option<String>,
    /// Optional absolute trusted-device expiration.
    pub trusted_device_expires_at: Option<String>,
}

/// Public trusted-device metadata.
#[napi(object)]
pub struct NodeTrustedDevice {
    /// Stable grant identifier.
    pub id: String,
    /// User-visible device label.
    pub name: Option<String>,
    /// Grant creation time.
    pub created_at: String,
    /// Last successful token rotation.
    pub last_used_at: String,
    /// Absolute expiration.
    pub expires_at: String,
    /// Revocation time, if revoked.
    pub revoked_at: Option<String>,
}

/// Registered permission metadata.
#[napi(object)]
pub struct NodePermission {
    /// Stable permission identifier.
    pub id: String,
    /// Canonical `resource:action` key.
    pub key: String,
    /// Human-readable description.
    pub description: String,
    /// Whether grants can currently authorize access.
    pub enabled: bool,
}

/// Non-hierarchical role metadata.
#[napi(object)]
pub struct NodeRole {
    /// Stable role identifier.
    pub id: String,
    /// Canonical role key.
    pub key: String,
    /// Human-readable name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Whether SDK invariants protect the role.
    pub reserved: bool,
    /// Whether assignments through this role are active.
    pub enabled: bool,
}

/// Existing or newly created application role and permission definitions.
#[napi(object)]
pub struct NodeReconciledApplicationRole {
    /// Stable application role.
    pub role: NodeRole,
    /// Stable permission definitions in request order.
    pub permissions: Vec<NodePermission>,
}

/// Public service-account metadata.
#[napi(object)]
pub struct NodeServiceAccount {
    /// Stable service-account identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Whether its credentials can authorize access.
    pub enabled: bool,
}

/// Public API-key metadata without bearer material.
#[napi(object)]
pub struct NodeApiKey {
    /// Public key identifier.
    pub id: String,
    /// Principal kind: `user` or `service_account`.
    pub principal_kind: String,
    /// Principal identifier.
    pub principal_id: String,
    /// Human-readable key name.
    pub name: String,
    /// Exact permission ceiling.
    pub scopes: Vec<String>,
    /// Absolute expiration.
    pub expires_at: String,
    /// Rotation overlap cutoff for a predecessor.
    pub grace_expires_at: Option<String>,
    /// Revocation time.
    pub revoked_at: Option<String>,
}

/// One-time API-key issuance response.
#[napi(object)]
pub struct NodeApiKeyGrant {
    /// Public metadata.
    pub key: NodeApiKey,
    /// Bearer credential returned exactly once.
    pub credential: String,
}

/// Successful authorization result.
#[napi(object)]
pub struct NodeAuthorizationGrant {
    /// Authorized principal kind.
    pub principal_kind: String,
    /// Authorized principal identifier.
    pub principal_id: String,
    /// Exact permission checked by the Core.
    pub permission: String,
    /// Credential kind: `user_access_token` or `api_key`.
    pub credential_kind: String,
    /// API-key identifier when applicable.
    pub api_key_id: Option<String>,
}

/// Applies all pending SQLite migrations. Call before constructing the service.
#[napi]
pub fn migrate_sqlite(sqlite_path: String) -> Result<NodeMigrationReport> {
    let report = SqliteMigrator::migrate(sqlite_path).map_err(node_error)?;
    Ok(NodeMigrationReport {
        from: report.from,
        to: report.to,
        applied: report.applied,
    })
}

/// Applies explicit PostgreSQL migrations without starting an auth service.
#[napi]
pub async fn migrate_postgres(
    database_url: String,
    allow_insecure_localhost: Option<bool>,
) -> Result<NodeMigrationReport> {
    let mut config = PostgresConfig::new(SecretString::new(database_url));
    config.allow_insecure_localhost = allow_insecure_localhost.unwrap_or(false);
    let report = PostgresMigrator::migrate(&config)
        .await
        .map_err(node_error)?;
    Ok(NodeMigrationReport {
        from: report.from,
        to: report.to,
        applied: report.applied,
    })
}

/// Node.js facade backed by SQLite or PostgreSQL.
#[napi]
pub struct NodeAuthService {
    inner: Arc<SdkAuth>,
    counters: Arc<sdk_auth_core::AtomicSecurityCounters>,
    postgres_store: Option<Arc<PostgresAuthStore>>,
}

/// One attack-signal counter series.
#[napi(object)]
pub struct NodeSecurityCounter {
    /// The metric name, ending in `_total`.
    pub name: String,
    /// The labels of the series, with closed values; empty for none.
    pub labels: HashMap<String, String>,
    /// Occurrences since the service was built.
    pub value: f64,
}

impl NodeAuthService {
    fn auth(&self) -> &AuthService {
        self.inner.compatibility_auth_service()
    }

    fn passkeys(&self) -> Result<&sdk_auth_core::PasskeyService> {
        self.inner.passkeys().ok_or_else(|| {
            Error::new(
                Status::GenericFailure,
                "MISCONFIGURED:WebAuthn is not configured for this service",
            )
        })
    }
}

#[napi]
impl NodeAuthService {
    /// Opens a migrated SQLite database using a host-provided versioned vault.
    #[napi(constructor)]
    pub fn new(options: NodeAuthOptions) -> Result<Self> {
        check_login_breach(
            options.compromised_password.as_deref(),
            options.breach_recheck_days,
        )?;
        let keys = NodeKeys::new(NodeKeyOptions {
            active_key_id: options.active_key_id,
            vault_keys: options.vault_keys,
            root_keys: options.root_keys,
            active_generation: options.active_generation,
            lookup_generation: options.lookup_generation,
        })?;
        let store = Arc::new(SqliteAuthStore::open(options.sqlite_path).map_err(node_error)?);
        let service = build_node_service(
            Arc::clone(&store),
            None,
            NodeServiceInputs {
                email_otp: own_email_otp(options.email_otp, &keys)?,
                device_token_key: keys.device_token_key()?,
                password_sealer: keys.password_sealer(
                    options.password_seal.as_deref(),
                    options.password_seal_until.as_deref(),
                )?,
                vault: keys.vault,
                webauthn_realms: options.webauthn_realms,
                rate_limit_store: None,
                session_issued_after: parse_session_floor(options.session_issued_after)?,
                hashing: hash_executor(
                    options.max_concurrent_hashes,
                    options.hash_queue_timeout_ms,
                )?,
                password_policy: password_policy(
                    options.password_min_length,
                    options.password_context_words,
                    options.app_name,
                )?,
                password_engine: argon2_engine(options.argon2)?,
                auth_config: session_config(
                    options.session_preset,
                    [
                        options.access_ttl_seconds,
                        options.session_ttl_seconds,
                        options.remember_me_ttl_seconds,
                        options.idle_timeout_seconds,
                        options.touch_interval_seconds,
                    ],
                    options.login_failure_floor_ms,
                    options.login_max_consecutive_failures,
                )?,
            },
        )?;
        napi::bindgen_prelude::block_on(check_keys(keys.keyring.as_ref(), store.as_ref()))?;
        Ok(service)
    }

    /// Connects asynchronously to an explicitly migrated PostgreSQL database.
    #[napi]
    pub fn connect_postgres<'env>(
        env: &'env Env,
        options: NodePostgresAuthOptions,
    ) -> Result<PromiseRaw<'env, NodeAuthService>> {
        // Snapshot every JS-backed secret on the calling thread, before the
        // future can be polled on a Tokio worker or cross a database await.
        let keys = NodeKeys::new(NodeKeyOptions {
            active_key_id: options.active_key_id,
            vault_keys: options.vault_keys,
            root_keys: options.root_keys,
            active_generation: options.active_generation,
            lookup_generation: options.lookup_generation,
        })?;
        let email_otp = own_email_otp(options.email_otp, &keys)?;
        let device_token_key = keys.device_token_key()?;
        let password_sealer = keys.password_sealer(
            options.password_seal.as_deref(),
            options.password_seal_until.as_deref(),
        )?;
        let session_issued_after = parse_session_floor(options.session_issued_after)?;
        let hashing = hash_executor(options.max_concurrent_hashes, options.hash_queue_timeout_ms)?;
        let password_policy = password_policy(
            options.password_min_length,
            options.password_context_words,
            options.app_name,
        )?;
        let password_engine = argon2_engine(options.argon2)?;
        let auth_config = session_config(
            options.session_preset,
            [
                options.access_ttl_seconds,
                options.session_ttl_seconds,
                options.remember_me_ttl_seconds,
                options.idle_timeout_seconds,
                options.touch_interval_seconds,
            ],
            options.login_failure_floor_ms,
            options.login_max_consecutive_failures,
        )?;
        check_login_breach(
            options.compromised_password.as_deref(),
            options.breach_recheck_days,
        )?;
        let mut postgres_config = PostgresConfig::new(SecretString::new(options.database_url));
        postgres_config.allow_insecure_localhost =
            options.allow_insecure_localhost.unwrap_or(false);
        let redis_config = options
            .redis_rate_limit
            .map(|redis| {
                let mut config = RedisRateLimitConfig::new(
                    SecretString::new(redis.redis_url),
                    keys.redis_privacy_key(redis.privacy_key.as_ref())?,
                );
                if let Some(namespace) = redis.namespace {
                    config.namespace = namespace;
                }
                config.allow_insecure_localhost = redis.allow_insecure_localhost.unwrap_or(false);
                Ok::<_, Error>(config)
            })
            .transpose()?;
        env.spawn_future(async move {
            let postgres_store = Arc::new(
                PostgresAuthStore::connect(postgres_config)
                    .await
                    .map_err(node_error)?,
            );
            let vault = keys.vault;
            let rate_limit_store = if let Some(config) = redis_config {
                Some(Arc::new(
                    RedisRateLimitStore::connect(config)
                        .await
                        .map_err(node_error)?,
                ) as Arc<dyn RateLimitStore>)
            } else {
                None
            };
            let service = build_node_service(
                Arc::clone(&postgres_store),
                Some(Arc::clone(&postgres_store)),
                NodeServiceInputs {
                    device_token_key,
                    password_sealer,
                    vault,
                    webauthn_realms: options.webauthn_realms,
                    rate_limit_store,
                    email_otp,
                    session_issued_after,
                    hashing,
                    password_policy,
                    password_engine,
                    auth_config,
                },
            )?;
            check_keys(keys.keyring.as_ref(), postgres_store.as_ref()).await?;
            Ok(service)
        })
    }

    /// Returns non-secret PostgreSQL pool occupancy, or null for SQLite services.
    #[napi]
    pub fn postgres_pool_status(&self) -> Option<NodePostgresPoolStatus> {
        self.postgres_store.as_ref().map(|store| {
            let status = store.pool_status();
            NodePostgresPoolStatus {
                size: status.size,
                idle: status.idle,
                max: status.max,
                closed: status.closed,
            }
        })
    }

    /// Gracefully closes the PostgreSQL pool. Safe to call more than once.
    #[napi]
    pub async fn close(&self) -> Result<()> {
        if let Some(store) = &self.postgres_store {
            store.close().await;
        }
        Ok(())
    }

    /// Starts and persists one ordered, mechanism-neutral authentication flow.
    ///
    /// Steps contain presentation metadata only. Passwords, codes, provider
    /// tokens and WebAuthn ceremony state must stay in their dedicated paths.
    #[napi]
    pub async fn start_auth_flow(
        &self,
        realm_id: String,
        intent: NodeAuthFlowIntent,
        steps: Vec<NodeAuthFlowStep>,
    ) -> Result<NodeAuthFlow> {
        let steps = steps
            .into_iter()
            .map(core_flow_step)
            .collect::<Result<Vec<_>>>()?;
        self.inner
            .flows()
            .start(StartAuthFlow {
                realm_id: parse_realm(&realm_id)?,
                intent: core_flow_intent(intent),
                steps,
            })
            .await
            .map_err(node_error)
            .and_then(node_auth_flow)
    }

    /// Resumes a flow only from its owning realm.
    #[napi]
    pub async fn get_auth_flow(
        &self,
        realm_id: String,
        flow_id: String,
    ) -> Result<Option<NodeAuthFlow>> {
        self.inner
            .flows()
            .find(
                parse_realm(&realm_id)?,
                AuthFlowId::parse(&flow_id).map_err(node_error)?,
            )
            .await
            .map_err(node_error)?
            .map(node_auth_flow)
            .transpose()
    }

    /// Advances the current Flow step after its dedicated mechanism verified proof.
    #[napi]
    pub async fn advance_auth_flow(
        &self,
        realm_id: String,
        flow_id: String,
        expected_revision: u32,
        expected_step: NodeAuthFlowStepKind,
    ) -> Result<NodeAuthFlow> {
        self.inner
            .flows()
            .advance(AdvanceAuthFlow {
                realm_id: parse_realm(&realm_id)?,
                flow_id: AuthFlowId::parse(&flow_id).map_err(node_error)?,
                expected_revision: u64::from(expected_revision),
                expected_step: core_flow_step_kind(expected_step),
            })
            .await
            .map_err(node_error)
            .and_then(node_auth_flow)
    }

    /// Cancels one pending flow with compare-and-swap semantics.
    #[napi]
    pub async fn cancel_auth_flow(
        &self,
        realm_id: String,
        flow_id: String,
        expected_revision: u32,
    ) -> Result<NodeAuthFlow> {
        self.inner
            .flows()
            .cancel(CancelAuthFlow {
                realm_id: parse_realm(&realm_id)?,
                flow_id: AuthFlowId::parse(&flow_id).map_err(node_error)?,
                expected_revision: u64::from(expected_revision),
            })
            .await
            .map_err(node_error)
            .and_then(node_auth_flow)
    }

    /// Registers an account and returns a delivery-only verification token.
    ///
    /// `device.networkHash` feeds the per-network sign-up limit.
    #[napi]
    pub async fn register(
        &self,
        realm_id: String,
        email: String,
        password: String,
        device: Option<NodeDeviceContext>,
    ) -> Result<NodeRegistration> {
        let result = self
            .auth()
            .register(RegisterRequest {
                realm_id: parse_realm(&realm_id)?,
                email,
                password: SecretString::new(password),
                device: device.map_or_else(DeviceContext::default, node_device),
            })
            .await
            .map_err(node_error)?;
        Ok(NodeRegistration {
            user_id: result.user.id.to_string(),
            email: result.user.email.as_str().to_owned(),
            verification_token: result.verification.token.expose_secret().to_owned(),
            verification_expires_at: result.verification.expires_at.to_rfc3339(),
        })
    }

    /// Stages an exact legacy UUID/email mapping without importing its password hash.
    #[napi]
    pub async fn import_legacy_user(
        &self,
        request: NodeLegacyUserImportRequest,
    ) -> Result<NodeLegacyUserImportResult> {
        let created_at = DateTime::parse_from_rfc3339(&request.created_at)
            .map_err(|_| invalid_input())?
            .with_timezone(&Utc);
        self.auth()
            .import_legacy_user(ImportLegacyUserRequest {
                realm_id: parse_realm(&request.realm_id)?,
                user_id: UserId::parse(&request.user_id).map_err(node_error)?,
                email: request.email,
                created_at,
            })
            .await
            .map(|outcome| match outcome {
                LegacyUserImportOutcome::Imported(registration) => NodeLegacyUserImportResult {
                    status: "imported".to_owned(),
                    user_id: registration.user.id.to_string(),
                    email: registration.user.email.as_str().to_owned(),
                },
                LegacyUserImportOutcome::AlreadyPresent(user) => NodeLegacyUserImportResult {
                    status: "already_present".to_owned(),
                    user_id: user.id.to_string(),
                    email: user.email.as_str().to_owned(),
                },
            })
            .map_err(node_error)
    }

    /// Creates a replacement verification challenge without revealing whether
    /// the account exists or is already verified.
    #[napi]
    pub async fn request_email_verification(
        &self,
        realm_id: String,
        email: String,
    ) -> Result<Option<NodeChallenge>> {
        self.auth()
            .request_email_verification(parse_realm(&realm_id)?, email)
            .await
            .map(|challenge| {
                challenge.map(|value| NodeChallenge {
                    recipient_email: value.recipient_email,
                    token: value.token.expose_secret().to_owned(),
                    expires_at: value.expires_at.to_rfc3339(),
                })
            })
            .map_err(node_error)
    }

    /// Returns a verification challenge bound to the stored account address.
    ///
    /// `None` means nothing should be sent. Callers must not fall back to the request text.
    #[napi]
    pub async fn request_email_verification_delivery(
        &self,
        realm_id: String,
        email: String,
    ) -> Result<Option<NodeAccountEmailDelivery>> {
        self.auth()
            .request_email_verification(parse_realm(&realm_id)?, email)
            .await
            .map(|challenge| challenge.map(account_email_delivery))
            .map_err(node_error)
    }

    /// Consumes an email verification token.
    #[napi]
    pub async fn verify_email(&self, realm_id: String, token: String) -> Result<()> {
        self.auth()
            .verify_email(parse_realm(&realm_id)?, &SecretString::new(token))
            .await
            .map_err(node_error)
    }

    /// Creates a passwordless code for a trusted email delivery layer.
    #[napi]
    pub async fn request_email_otp(
        &self,
        realm_id: String,
        email: String,
        network_hash: Option<String>,
        device_hash: Option<String>,
    ) -> Result<Option<NodeEmailOtpDelivery>> {
        self.inner
            .authentication()
            .request_email_otp(RequestEmailOtpRequest {
                realm_id: parse_realm(&realm_id)?,
                email,
                network_hash,
                device_hash,
            })
            .await
            .map(|outcome| {
                outcome.delivery.map(|delivery| NodeEmailOtpDelivery {
                    recipient_email: delivery.recipient_email,
                    code: delivery.code.expose_secret().to_owned(),
                    expires_at: delivery.expires_at.to_rfc3339(),
                })
            })
            .map_err(node_error)
    }

    /// Returns an email code bound to the stored or newly accepted address.
    ///
    /// `None` means nothing should be sent.
    #[napi]
    pub async fn request_email_otp_delivery(
        &self,
        realm_id: String,
        email: String,
        network_hash: Option<String>,
        device_hash: Option<String>,
    ) -> Result<Option<NodeEmailOtpAccountDelivery>> {
        self.inner
            .authentication()
            .request_email_otp(RequestEmailOtpRequest {
                realm_id: parse_realm(&realm_id)?,
                email,
                network_hash,
                device_hash,
            })
            .await
            .map(|outcome| {
                outcome
                    .delivery
                    .map(|delivery| NodeEmailOtpAccountDelivery {
                        recipient_email: delivery.recipient_email,
                        code: delivery.code.expose_secret().to_owned(),
                        expires_at: delivery.expires_at.to_rfc3339(),
                    })
            })
            .map_err(node_error)
    }

    /// Consumes a passwordless email code and returns opaque SDK session credentials.
    #[napi]
    pub async fn complete_email_otp(
        &self,
        realm_id: String,
        email: String,
        code: String,
        remember_me: bool,
        device: Option<NodeDeviceContext>,
    ) -> Result<NodeAuthentication> {
        let result = self
            .inner
            .authentication()
            .complete_email_otp(CompleteEmailOtpRequest {
                realm_id: parse_realm(&realm_id)?,
                email,
                code: SecretString::new(code),
                remember_me,
                device: device.map_or_else(DeviceContext::default, node_device),
            })
            .await
            .map_err(node_error)?;
        Ok(signed_in(self.auth(), result).await)
    }

    /// Verifies password and either authenticates or requests a second factor.
    ///
    /// `deviceToken` is the one an earlier sign-in gave this browser.
    #[napi(
        ts_return_type = "Promise<{ kind: 'authenticated'; authentication: NodeAuthentication; challengeToken?: never; methods: []; challengeExpiresAt?: never } | { kind: 'second_factor_required'; authentication?: never; challengeToken: string; methods: Array<'totp' | 'recovery_code'>; challengeExpiresAt: string }>"
    )]
    #[allow(clippy::too_many_arguments)] // Preserve the existing positional N-API contract.
    pub async fn login(
        &self,
        realm_id: String,
        email: String,
        password: String,
        remember_me: bool,
        device: Option<NodeDeviceContext>,
        trusted_device_token: Option<String>,
        device_token: Option<String>,
    ) -> Result<NodeLoginOutcome> {
        let result = self
            .auth()
            .login(LoginRequest {
                realm_id: parse_realm(&realm_id)?,
                email,
                password: SecretString::new(password),
                remember_me,
                device: device.map_or_else(DeviceContext::default, node_device),
                trusted_device_token: trusted_device_token.map(SecretString::new),
                device_token: device_token.map(SecretString::new),
            })
            .await
            .map_err(node_error)?;
        login_result(self.auth(), result).await
    }

    /// Verifies a password and commits the grant or MFA challenge with one Flow revision.
    #[napi(
        ts_return_type = "Promise<{ kind: 'authenticated'; authentication: NodeAuthentication; challengeToken?: never; methods: []; challengeExpiresAt?: never } | { kind: 'second_factor_required'; authentication?: never; challengeToken: string; methods: Array<'totp' | 'recovery_code'>; challengeExpiresAt: string }>"
    )]
    #[allow(clippy::too_many_arguments)] // Preserve the existing positional N-API contract.
    pub async fn login_in_flow(
        &self,
        realm_id: String,
        email: String,
        password: String,
        remember_me: bool,
        flow_id: String,
        expected_revision: u32,
        device: Option<NodeDeviceContext>,
        device_token: Option<String>,
    ) -> Result<NodeLoginOutcome> {
        let result = self
            .auth()
            .login_in_flow(
                LoginRequest {
                    realm_id: parse_realm(&realm_id)?,
                    email,
                    password: SecretString::new(password),
                    remember_me,
                    device: device.map_or_else(DeviceContext::default, node_device),
                    trusted_device_token: None,
                    device_token: device_token.map(SecretString::new),
                },
                AuthFlowId::parse(&flow_id).map_err(node_error)?,
                u64::from(expected_revision),
            )
            .await
            .map_err(node_error)?;
        login_result(self.auth(), result).await
    }

    /// Commits a Flow-bound password attempt once and replays the same result for
    /// a trusted server's retry key. Never accept the retry key from the browser.
    #[napi(
        ts_return_type = "Promise<{ kind: 'authenticated'; authentication: NodeAuthentication; challengeToken?: never; methods: []; challengeExpiresAt?: never } | { kind: 'second_factor_required'; authentication?: never; challengeToken: string; methods: Array<'totp' | 'recovery_code'>; challengeExpiresAt: string }>"
    )]
    pub async fn login_in_flow_idempotent(
        &self,
        request: NodeIdempotentPasswordFlowRequest,
    ) -> Result<NodeLoginOutcome> {
        let retry_key = SecretString::new(request.retry_key);
        let result = self
            .auth()
            .login_in_flow_idempotent(
                LoginRequest {
                    realm_id: parse_realm(&request.realm_id)?,
                    email: request.email,
                    password: SecretString::new(request.password),
                    remember_me: request.remember_me,
                    device: request
                        .device
                        .map_or_else(DeviceContext::default, node_device),
                    trusted_device_token: None,
                    device_token: request.device_token.map(SecretString::new),
                },
                AuthFlowId::parse(&request.flow_id).map_err(node_error)?,
                u64::from(request.expected_revision),
                &retry_key,
            )
            .await
            .map_err(node_error)?;
        login_result(self.auth(), result).await
    }

    /// Resolves claims produced by a trusted OAuth/OIDC adapter.
    ///
    /// Do not pass decoded-but-unverified JWT fields or browser-supplied
    /// identity data to this method.
    #[napi(
        ts_return_type = "Promise<{ kind: 'authenticated'; authentication: NodeAuthentication; linkUserId?: never; linkToken?: never; linkExpiresAt?: never } | { kind: 'link_required'; authentication?: never; linkUserId: string; linkToken: string; linkExpiresAt: string } | { kind: 'registration_required'; authentication?: never; linkUserId?: never; linkToken?: never; linkExpiresAt?: never }>"
    )]
    pub async fn begin_verified_federated_login(
        &self,
        request: NodeVerifiedFederatedLoginRequest,
    ) -> Result<NodeFederatedLoginOutcome> {
        let result = self
            .inner
            .federation()
            .begin_verified_login(BeginFederatedLoginRequest {
                realm_id: parse_realm(&request.realm_id)?,
                device: request
                    .device
                    .map_or_else(DeviceContext::default, node_device),
                remember_me: request.remember_me,
                claims: VerifiedFederatedClaims {
                    provider_id: request.provider_id,
                    issuer: request.issuer,
                    subject: request.subject,
                    email: request.email,
                    email_evidence: federated_email_evidence(
                        request.email_verified,
                        request.email_evidence,
                    )
                    .map_err(node_error)?,
                },
            })
            .await
            .map_err(node_error)?;
        federated_login_result(self.auth(), result)
            .await
            .map_err(node_error)
    }

    /// Completes an email-candidate link only after fresh proof of the local account.
    #[napi]
    pub async fn complete_federated_link(
        &self,
        realm_id: String,
        access_token: String,
        link_token: String,
        management: NodeAuthenticatorManagementProof,
    ) -> Result<NodeFederatedIdentityLink> {
        self.inner
            .federation()
            .complete_link(CompleteFederatedLinkRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                link_token: SecretString::new(link_token),
                proof: parse_authenticator_management(management)?,
            })
            .await
            .map(|identity| NodeFederatedIdentityLink {
                identity_id: identity.id.to_string(),
                user_id: identity.user_id.to_string(),
                provider_id: identity.provider_id,
                issuer: identity.issuer,
                revoked_at: None,
            })
            .map_err(node_error)
    }

    /// Lists the active external identities of the session's account.
    #[napi]
    pub async fn list_federated_identities(
        &self,
        realm_id: String,
        access_token: String,
    ) -> Result<Vec<NodeFederatedIdentity>> {
        self.inner
            .federation()
            .list_identities(parse_realm(&realm_id)?, &SecretString::new(access_token))
            .await
            .map(|identities| {
                identities
                    .into_iter()
                    .map(|identity| NodeFederatedIdentity {
                        identity_id: identity.id.to_string(),
                        provider_id: identity.provider_id,
                        issuer: identity.issuer,
                        subject: identity.subject,
                        verified_email: identity.verified_email.as_str().to_owned(),
                        created_at: identity.created_at.to_rfc3339(),
                        last_used_at: identity.last_used_at.map(|time| time.to_rfc3339()),
                    })
                    .collect()
            })
            .map_err(node_error)
    }

    /// Revokes one external identity after the same fresh proof required to link it.
    ///
    /// Refuses when the identity is the account's last access method.
    #[napi]
    pub async fn unlink_federated_identity(
        &self,
        realm_id: String,
        access_token: String,
        issuer: String,
        subject: String,
        management: NodeAuthenticatorManagementProof,
    ) -> Result<NodeFederatedIdentityLink> {
        self.inner
            .federation()
            .unlink_identity(UnlinkFederatedIdentityRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                issuer,
                subject,
                proof: parse_authenticator_management(management)?,
            })
            .await
            .map(|identity| NodeFederatedIdentityLink {
                identity_id: identity.id.to_string(),
                user_id: identity.user_id.to_string(),
                provider_id: identity.provider_id,
                issuer: identity.issuer,
                revoked_at: identity.revoked_at.map(|time| time.to_rfc3339()),
            })
            .map_err(node_error)
    }

    /// Completes a pending login with TOTP or a recovery code.
    #[napi]
    pub async fn complete_login(
        &self,
        realm_id: String,
        challenge_token: String,
        proof_kind: String,
        proof: String,
        trust_device: bool,
    ) -> Result<NodeAuthentication> {
        let result = self
            .auth()
            .complete_login(CompleteLoginRequest {
                realm_id: parse_realm(&realm_id)?,
                challenge_token: SecretString::new(challenge_token),
                proof: parse_proof(&proof_kind, proof)?,
                trust_device,
            })
            .await
            .map_err(node_error)?;
        Ok(signed_in(self.auth(), result).await)
    }

    /// Consumes a Flow-bound second factor and commits its final session atomically.
    #[napi]
    #[allow(clippy::too_many_arguments)] // Preserve the existing positional N-API contract.
    pub async fn complete_login_in_flow(
        &self,
        realm_id: String,
        challenge_token: String,
        proof_kind: String,
        proof: String,
        trust_device: bool,
        flow_id: String,
        expected_revision: u32,
    ) -> Result<NodeAuthentication> {
        let result = self
            .auth()
            .complete_login_in_flow(
                CompleteLoginRequest {
                    realm_id: parse_realm(&realm_id)?,
                    challenge_token: SecretString::new(challenge_token),
                    proof: parse_proof(&proof_kind, proof)?,
                    trust_device,
                },
                AuthFlowId::parse(&flow_id).map_err(node_error)?,
                u64::from(expected_revision),
            )
            .await
            .map_err(node_error)?;
        Ok(signed_in(self.auth(), result).await)
    }

    /// Commits a Flow-bound second factor once and replays its result for a
    /// trusted server's retry key. Trusted-device enrollment is not supported.
    #[napi]
    pub async fn complete_login_in_flow_idempotent(
        &self,
        request: NodeIdempotentSecondFactorFlowRequest,
    ) -> Result<NodeAuthentication> {
        let retry_key = SecretString::new(request.retry_key);
        let result = self
            .auth()
            .complete_login_in_flow_idempotent(
                CompleteLoginRequest {
                    realm_id: parse_realm(&request.realm_id)?,
                    challenge_token: SecretString::new(request.challenge_token),
                    proof: parse_proof(&request.proof_kind, request.proof)?,
                    trust_device: false,
                },
                AuthFlowId::parse(&request.flow_id).map_err(node_error)?,
                u64::from(request.expected_revision),
                &retry_key,
            )
            .await
            .map_err(node_error)?;
        Ok(signed_in(self.auth(), result).await)
    }

    /// Starts passkey registration after fresh authenticator-management proof.
    #[napi]
    pub async fn begin_passkey_registration(
        &self,
        realm_id: String,
        access_token: String,
        label: String,
        management: NodeAuthenticatorManagementProof,
    ) -> Result<NodePasskeyChallenge> {
        let result = self
            .passkeys()?
            .begin_registration(BeginPasskeyRegistrationRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                label,
                proof: parse_authenticator_management(management)?,
            })
            .await
            .map_err(node_error)?;
        Ok(NodePasskeyChallenge {
            ceremony_token: result.ceremony_token.expose_secret().to_owned(),
            public_options_json: result.creation_options_json,
            expires_at: result.expires_at.to_rfc3339(),
        })
    }

    /// Completes passkey registration with browser response JSON.
    #[napi]
    pub async fn finish_passkey_registration(
        &self,
        realm_id: String,
        access_token: String,
        ceremony_token: String,
        response_json: String,
    ) -> Result<NodePasskey> {
        self.passkeys()?
            .finish_registration(FinishPasskeyRegistrationRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                ceremony_token: SecretString::new(ceremony_token),
                response_json,
            })
            .await
            .map(passkey_result)
            .map_err(node_error)
    }

    /// Starts username-first, UV-required passkey authentication.
    #[napi]
    pub async fn begin_passkey_login(
        &self,
        realm_id: String,
        email: String,
        remember_me: bool,
        device: Option<NodeDeviceContext>,
    ) -> Result<NodePasskeyChallenge> {
        let result = self
            .passkeys()?
            .begin_login(BeginPasskeyLoginRequest {
                realm_id: parse_realm(&realm_id)?,
                email,
                remember_me,
                device: device.map_or_else(DeviceContext::default, node_device),
            })
            .await
            .map_err(node_error)?;
        Ok(NodePasskeyChallenge {
            ceremony_token: result.ceremony_token.expose_secret().to_owned(),
            public_options_json: result.request_options_json,
            expires_at: result.expires_at.to_rfc3339(),
        })
    }

    /// Completes passkey authentication and returns opaque SDK tokens.
    #[napi]
    pub async fn finish_passkey_login(
        &self,
        realm_id: String,
        ceremony_token: String,
        response_json: String,
    ) -> Result<NodeAuthentication> {
        let result = self
            .passkeys()?
            .finish_login(FinishPasskeyLoginRequest {
                realm_id: parse_realm(&realm_id)?,
                ceremony_token: SecretString::new(ceremony_token),
                response_json,
            })
            .await
            .map_err(node_error)?;
        Ok(signed_in(self.auth(), result).await)
    }

    /// Lists passkeys owned by the authenticated account.
    #[napi]
    pub async fn list_passkeys(
        &self,
        realm_id: String,
        access_token: String,
    ) -> Result<Vec<NodePasskey>> {
        let access_token = SecretString::new(access_token);
        self.passkeys()?
            .list(parse_realm(&realm_id)?, &access_token)
            .await
            .map(|values| values.into_iter().map(passkey_result).collect())
            .map_err(node_error)
    }

    /// Changes the user-visible label of an active passkey.
    #[napi]
    pub async fn rename_passkey(
        &self,
        realm_id: String,
        access_token: String,
        passkey_id: String,
        label: String,
    ) -> Result<bool> {
        self.passkeys()?
            .rename(RenamePasskeyRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                passkey_id: PasskeyId::parse(&passkey_id).map_err(node_error)?,
                label,
            })
            .await
            .map_err(node_error)
    }

    /// Revokes one passkey after fresh authenticator-management proof.
    #[napi]
    pub async fn revoke_passkey(
        &self,
        realm_id: String,
        access_token: String,
        passkey_id: String,
        management: NodeAuthenticatorManagementProof,
    ) -> Result<bool> {
        self.passkeys()?
            .revoke(RevokePasskeyRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                passkey_id: PasskeyId::parse(&passkey_id).map_err(node_error)?,
                proof: parse_authenticator_management(management)?,
            })
            .await
            .map_err(node_error)
    }

    /// Starts TOTP enrollment after password reauthentication.
    #[napi]
    pub async fn begin_totp_enrollment(
        &self,
        realm_id: String,
        access_token: String,
        password: String,
        issuer: String,
    ) -> Result<NodeTotpEnrollment> {
        self.auth()
            .begin_totp_enrollment(BeginTotpEnrollmentRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                password: SecretString::new(password),
                issuer,
            })
            .await
            .map(enrollment_result)
            .map_err(node_error)
    }

    /// Starts replacement after password and current-factor verification.
    #[napi]
    pub async fn begin_totp_replacement(
        &self,
        realm_id: String,
        access_token: String,
        password: String,
        proof_kind: String,
        second_factor: String,
        issuer: String,
    ) -> Result<NodeTotpEnrollment> {
        self.auth()
            .begin_totp_replacement(BeginTotpReplacementRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                proof: MfaManagementProof {
                    password: SecretString::new(password),
                    second_factor: parse_proof(&proof_kind, second_factor)?,
                },
                issuer,
            })
            .await
            .map(enrollment_result)
            .map_err(node_error)
    }

    /// Confirms and activates a pending TOTP factor.
    #[napi]
    pub async fn confirm_totp_enrollment(
        &self,
        realm_id: String,
        access_token: String,
        enrollment_id: String,
        code: String,
        trust_current_device: bool,
    ) -> Result<NodeTotpActivation> {
        self.auth()
            .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                enrollment_id: MfaEnrollmentId::parse(&enrollment_id).map_err(node_error)?,
                code: SecretString::new(code),
                trust_current_device,
            })
            .await
            .map(activation_result)
            .map_err(node_error)
    }

    /// Replaces all unused recovery codes after strong reauthentication.
    #[napi]
    pub async fn regenerate_recovery_codes(
        &self,
        realm_id: String,
        access_token: String,
        password: String,
        proof_kind: String,
        second_factor: String,
    ) -> Result<Vec<String>> {
        self.auth()
            .regenerate_recovery_codes(manage_request(
                realm_id,
                access_token,
                password,
                proof_kind,
                second_factor,
            )?)
            .await
            .map(|codes| {
                codes
                    .into_iter()
                    .map(|code| code.expose_secret().to_owned())
                    .collect()
            })
            .map_err(node_error)
    }

    /// Disables MFA and revokes all sessions and trusted-device grants.
    #[napi]
    pub async fn disable_mfa(
        &self,
        realm_id: String,
        access_token: String,
        password: String,
        proof_kind: String,
        second_factor: String,
    ) -> Result<()> {
        self.auth()
            .disable_mfa(manage_request(
                realm_id,
                access_token,
                password,
                proof_kind,
                second_factor,
            )?)
            .await
            .map_err(node_error)
    }

    /// Lists trusted-device grants for the authenticated account.
    #[napi]
    pub async fn list_trusted_devices(
        &self,
        realm_id: String,
        access_token: String,
    ) -> Result<Vec<NodeTrustedDevice>> {
        self.auth()
            .list_trusted_devices(parse_realm(&realm_id)?, &SecretString::new(access_token))
            .await
            .map(|devices| devices.into_iter().map(trusted_device_result).collect())
            .map_err(node_error)
    }

    /// Revokes one trusted-device grant owned by the authenticated account.
    #[napi]
    pub async fn revoke_trusted_device(
        &self,
        realm_id: String,
        access_token: String,
        trusted_device_id: String,
    ) -> Result<bool> {
        self.auth()
            .revoke_trusted_device(RevokeTrustedDeviceRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                trusted_device_id: TrustedDeviceId::parse(&trusted_device_id)
                    .map_err(node_error)?,
            })
            .await
            .map_err(node_error)
    }

    /// Seals every password hash of the realm with the active root key: call it
    /// before `require`, and before removing a root key. Moves none without
    /// `passwordSeal`.
    #[napi]
    pub async fn reseal_passwords(&self, realm_id: String) -> Result<NodeResealedPasswords> {
        let done = self
            .auth()
            .reseal_passwords(parse_realm(&realm_id)?)
            .await
            .map_err(node_error)?;
        let number = |count: u64| i64::try_from(count).unwrap_or(i64::MAX);
        Ok(NodeResealedPasswords {
            moved: number(done.moved),
            unopened: number(done.unopened),
            unsealed: number(done.unsealed),
        })
    }

    /// Re-encrypts a bounded batch of TOTP factors with the active vault key.
    #[napi]
    pub async fn rewrap_mfa_secrets(&self, realm_id: String, limit: u32) -> Result<u32> {
        self.auth()
            .rewrap_mfa_secrets(parse_realm(&realm_id)?, limit)
            .await
            .map_err(node_error)
    }

    /// Deletes one batch of rows no request can use any more: sessions
    /// that ended more than `retentionSeconds` ago with their tokens, expired
    /// tokens and challenges, and idle attempt counters. At most `limit` rows
    /// per table; call again while the total is above zero. Run it from
    /// trusted maintenance code.
    #[napi]
    pub async fn purge_expired(
        &self,
        retention_seconds: u32,
        limit: u32,
    ) -> Result<NodePurgeReport> {
        let report = self
            .auth()
            .purge_expired(Duration::seconds(i64::from(retention_seconds)), limit)
            .await
            .map_err(node_error)?;
        Ok(NodePurgeReport {
            sessions: saturating_u32(report.sessions),
            tokens: saturating_u32(report.tokens),
            challenges: saturating_u32(report.challenges),
            attempts: saturating_u32(report.attempts),
        })
    }

    /// Leases up to `limit` (1 to 1000) undelivered outbox events to
    /// `consumerId` for `leaseSeconds` (5 to 900). Deliver each one, then
    /// call `acknowledgeEvent`; an event not acknowledged before its lease
    /// ends is claimed again. Delivery is at least once. Run it from trusted
    /// worker code.
    #[napi]
    pub async fn claim_events(
        &self,
        consumer_id: String,
        limit: u32,
        lease_seconds: u32,
    ) -> Result<Vec<NodeClaimedEvent>> {
        let claimed = self
            .inner
            .outbox()
            .claim_events(sdk_auth_core::ClaimEventsRequest {
                consumer_id,
                limit,
                lease_duration: Duration::seconds(i64::from(lease_seconds)),
            })
            .await
            .map_err(node_error)?;
        claimed
            .into_iter()
            .map(|item| {
                let kind = serde_json::to_value(item.event.kind)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .ok_or_else(|| node_error(AuthError::storage_unavailable()))?;
                Ok(NodeClaimedEvent {
                    id: item.event.id.to_string(),
                    claim_id: item.claim_id.to_string(),
                    realm_id: item.event.realm_id.to_string(),
                    user_id: item.event.user_id.to_string(),
                    kind,
                    payload: item.event.payload,
                    created_at: item.event.created_at.to_rfc3339(),
                    lease_expires_at: item.lease_expires_at.to_rfc3339(),
                })
            })
            .collect()
    }

    /// Marks one claimed event as delivered. `false` when the lease already
    /// ended or belongs to another claim; the event is then delivered again.
    #[napi]
    pub async fn acknowledge_event(&self, event_id: String, claim_id: String) -> Result<bool> {
        let event_id = sdk_auth_types::EventId::parse(&event_id).map_err(node_error)?;
        let claim_id = sdk_auth_types::OutboxClaimId::parse(&claim_id).map_err(node_error)?;
        self.inner
            .outbox()
            .acknowledge_claim(event_id, claim_id)
            .await
            .map_err(node_error)
    }

    /// Gives back every undelivered event of one claim at once, for example
    /// on shutdown. Returns how many were released.
    #[napi]
    pub async fn release_claim(&self, claim_id: String) -> Result<u32> {
        let claim_id = sdk_auth_types::OutboxClaimId::parse(&claim_id).map_err(node_error)?;
        self.inner
            .outbox()
            .release_claim(claim_id)
            .await
            .map(saturating_u32)
            .map_err(node_error)
    }

    /// The shortest retention `purgeExpired` accepts, in seconds.
    #[napi]
    pub fn minimum_purge_retention_seconds(&self) -> i64 {
        self.auth().minimum_purge_retention().num_seconds()
    }

    /// Rotates a refresh token.
    #[napi]
    pub async fn refresh(
        &self,
        realm_id: String,
        refresh_token: String,
    ) -> Result<NodeAuthentication> {
        self.auth()
            .refresh(RefreshRequest {
                realm_id: parse_realm(&realm_id)?,
                refresh_token: SecretString::new(refresh_token),
            })
            .await
            .map(authentication_result)
            .map_err(node_error)
    }

    /// Validates an access token and returns its user identifier.
    #[napi]
    pub async fn validate_access(&self, realm_id: String, access_token: String) -> Result<String> {
        self.auth()
            .validate_access(parse_realm(&realm_id)?, &SecretString::new(access_token))
            .await
            .map(|validated| validated.user.id.to_string())
            .map_err(node_error)
    }

    /// Validates an access token and returns allowlisted browser-session metadata.
    #[napi]
    pub async fn inspect_access(
        &self,
        realm_id: String,
        access_token: String,
    ) -> Result<NodeAccessValidation> {
        let realm = parse_realm(&realm_id)?;
        let validated = self
            .auth()
            .validate_access(realm, &SecretString::new(access_token))
            .await
            .map_err(node_error)?;
        let password_change_required = self
            .auth()
            .password_change_required(realm, &validated.user)
            .await;
        let assurance = node_session_assurance(&validated.session);
        Ok(NodeAccessValidation {
            user_id: validated.user.id.to_string(),
            email: validated.user.email.as_str().to_owned(),
            email_verified: validated.user.email_verified,
            assurance_level: assurance_name(validated.session.assurance().level).to_owned(),
            assurance_classification: assurance.classification,
            authentication_methods: assurance.methods,
            authenticated_at: assurance.authenticated_at,
            step_up_expires_at: assurance.step_up_expires_at,
            session_expires_at: validated.session.expires_at.to_rfc3339(),
            password_change_required,
        })
    }

    /// Returns verified account capabilities without credential material.
    #[napi]
    pub async fn account_security(
        &self,
        realm_id: String,
        access_token: String,
    ) -> Result<NodeAccountSecurity> {
        let state = self
            .auth()
            .account_security(parse_realm(&realm_id)?, &SecretString::new(access_token))
            .await
            .map_err(node_error)?;
        Ok(NodeAccountSecurity {
            email_verified: state.email_verified,
            has_password: state.has_password,
            mfa_enabled: state.mfa_enabled,
        })
    }

    /// Lists one page of active sessions owned by the current user.
    #[napi]
    pub async fn list_sessions(
        &self,
        realm_id: String,
        access_token: String,
        cursor: Option<String>,
    ) -> Result<NodeSessionPage> {
        let realm = parse_realm(&realm_id)?;
        let access = SecretString::new(access_token);
        let current = self
            .auth()
            .validate_access(realm, &access)
            .await
            .map_err(node_error)?
            .session
            .id;
        let mut sessions = self
            .auth()
            .list_sessions(realm, &access)
            .await
            .map_err(node_error)?;
        sessions.retain(|s| s.revoked_at.is_none() && s.expires_at > Utc::now());
        sessions.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.as_uuid().cmp(&a.id.as_uuid()))
        });
        let start = match cursor {
            Some(cursor) => {
                let id = SessionId::parse(&cursor).map_err(node_error)?;
                sessions
                    .iter()
                    .position(|s| s.id == id)
                    .ok_or_else(invalid_input)?
                    + 1
            }
            None => 0,
        };
        let more = sessions.len() > start + 32;
        let page: Vec<_> = sessions
            .into_iter()
            .skip(start)
            .take(32)
            .map(|s| NodeSessionView {
                id: s.id.to_string(),
                current: s.id == current,
                device_name: s.device.name,
                created_at: s.created_at.to_rfc3339(),
                last_seen_at: s.last_seen_at.to_rfc3339(),
                expires_at: s.expires_at.to_rfc3339(),
            })
            .collect();
        let next_cursor = if more {
            page.last().map(|s| s.id.clone())
        } else {
            None
        };
        Ok(NodeSessionPage {
            sessions: page,
            next_cursor,
        })
    }

    /// Revokes an owned session without revealing any other user's sessions.
    #[napi]
    pub async fn revoke_session(
        &self,
        realm_id: String,
        access_token: String,
        session_id: String,
    ) -> Result<NodeSessionRevocation> {
        let realm = parse_realm(&realm_id)?;
        let access = SecretString::new(access_token);
        let id = SessionId::parse(&session_id).map_err(node_error)?;
        let current = self
            .auth()
            .validate_access(realm, &access)
            .await
            .map_err(node_error)?
            .session
            .id
            == id;
        let revoked = self
            .auth()
            .revoke_session(realm, &access, id)
            .await
            .map_err(node_error)?;
        Ok(NodeSessionRevocation {
            revoked,
            current: revoked && current,
        })
    }

    /// Changes a local password with fresh proof and revokes authentication state.
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub async fn change_password(
        &self,
        realm_id: String,
        access_token: String,
        current_password: String,
        new_password: String,
        proof_kind: Option<String>,
        second_factor: Option<String>,
    ) -> Result<()> {
        let second_factor = match (proof_kind, second_factor) {
            (None, None) => None,
            (Some(kind), Some(value)) => Some(parse_proof(&kind, value)?),
            _ => return Err(invalid_input()),
        };
        self.auth()
            .change_password(sdk_auth_core::ChangePasswordRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                current_password: SecretString::new(current_password),
                new_password: SecretString::new(new_password),
                second_factor,
            })
            .await
            .map_err(node_error)
    }

    /// Revokes every session of the account, the current one included.
    /// Returns how many were active.
    #[napi]
    pub async fn revoke_all_sessions(&self, realm_id: String, access_token: String) -> Result<u32> {
        self.auth()
            .revoke_all_sessions(parse_realm(&realm_id)?, &SecretString::new(access_token))
            .await
            .map(saturating_u32)
            .map_err(node_error)
    }

    /// Revokes every other session of the account and keeps the current one.
    /// Returns how many were active.
    #[napi]
    pub async fn revoke_other_sessions(
        &self,
        realm_id: String,
        access_token: String,
    ) -> Result<u32> {
        self.auth()
            .revoke_other_sessions(parse_realm(&realm_id)?, &SecretString::new(access_token))
            .await
            .map(saturating_u32)
            .map_err(node_error)
    }

    /// Starts moving the account to a new address with fresh proof.
    ///
    /// Send the result to its `recipientEmail`. `null` means another account
    /// uses the address: send nothing and answer as if it was sent.
    #[napi]
    pub async fn request_email_change(
        &self,
        realm_id: String,
        access_token: String,
        new_email: String,
        management: NodeAuthenticatorManagementProof,
    ) -> Result<Option<NodeAccountEmailDelivery>> {
        self.auth()
            .request_email_change(sdk_auth_core::RequestEmailChangeRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                new_email,
                proof: parse_authenticator_management(management)?,
            })
            .await
            .map(|delivery| delivery.map(account_email_delivery))
            .map_err(node_error)
    }

    /// Completes an email change with the token sent to the new address.
    /// Send `revert` to the previous address.
    #[napi]
    pub async fn confirm_email_change(
        &self,
        realm_id: String,
        token: String,
    ) -> Result<NodeEmailChangeConfirmation> {
        self.auth()
            .confirm_email_change(parse_realm(&realm_id)?, &SecretString::new(token))
            .await
            .map(|confirmed| NodeEmailChangeConfirmation {
                user_id: confirmed.user.id.to_string(),
                email: confirmed.user.email.as_str().to_owned(),
                revert: account_email_delivery(confirmed.revert),
            })
            .map_err(node_error)
    }

    /// Undoes an email change with the link sent to the previous address and
    /// revokes every session. Returns the restored address.
    #[napi]
    pub async fn revert_email_change(&self, realm_id: String, token: String) -> Result<String> {
        self.auth()
            .revert_email_change(parse_realm(&realm_id)?, &SecretString::new(token))
            .await
            .map(|user| user.email.as_str().to_owned())
            .map_err(node_error)
    }

    /// Disables the account now and deletes it after the grace period.
    /// Send `restore` to the account address.
    #[napi]
    pub async fn request_account_deletion(
        &self,
        realm_id: String,
        access_token: String,
        management: NodeAuthenticatorManagementProof,
    ) -> Result<NodeScheduledAccountDeletion> {
        self.auth()
            .request_account_deletion(sdk_auth_core::AccountDeletionRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                proof: parse_authenticator_management(management)?,
            })
            .await
            .map(|scheduled| NodeScheduledAccountDeletion {
                delete_at: scheduled.delete_at.to_rfc3339(),
                restore: account_email_delivery(scheduled.restore),
            })
            .map_err(node_error)
    }

    /// Undoes a scheduled deletion with the emailed restore token.
    #[napi]
    pub async fn restore_account(&self, realm_id: String, token: String) -> Result<()> {
        self.auth()
            .restore_account(parse_realm(&realm_id)?, &SecretString::new(token))
            .await
            .map_err(node_error)
    }

    /// Deletes up to `limit` (1 to 1000) accounts whose grace period ended.
    /// Trusted maintenance code only.
    #[napi]
    pub async fn purge_deleted_accounts(&self, limit: u32) -> Result<u32> {
        self.auth()
            .purge_deleted_accounts(limit)
            .await
            .map_err(node_error)
    }

    /// Blocks an account and ends its sessions. Trusted administrative code only.
    #[napi]
    pub async fn disable_account(&self, realm_id: String, user_id: String) -> Result<bool> {
        self.auth()
            .disable_account(
                parse_realm(&realm_id)?,
                UserId::parse(&user_id).map_err(node_error)?,
            )
            .await
            .map_err(node_error)
    }

    /// Lifts a block or cancels a deletion. Trusted administrative code only.
    #[napi]
    pub async fn enable_account(&self, realm_id: String, user_id: String) -> Result<bool> {
        self.auth()
            .enable_account(
                parse_realm(&realm_id)?,
                UserId::parse(&user_id).map_err(node_error)?,
            )
            .await
            .map_err(node_error)
    }

    /// Reads whether an account is disabled or scheduled for deletion.
    /// Trusted administrative code only.
    #[napi]
    pub async fn account_status(
        &self,
        realm_id: String,
        user_id: String,
    ) -> Result<Option<NodeAccountStatus>> {
        self.auth()
            .account_status(
                parse_realm(&realm_id)?,
                UserId::parse(&user_id).map_err(node_error)?,
            )
            .await
            .map(|status| {
                status.map(|status| NodeAccountStatus {
                    disabled_at: status.disabled_at.map(|at| at.to_rfc3339()),
                    deletion_scheduled_at: status.deletion_scheduled_at.map(|at| at.to_rfc3339()),
                })
            })
            .map_err(node_error)
    }

    /// Everything the SDK stores about the signed-in account, as JSON, for
    /// its owner. Requires fresh proof; never contains secrets or digests.
    #[napi]
    pub async fn export_account_data(
        &self,
        realm_id: String,
        access_token: String,
        management: NodeAuthenticatorManagementProof,
    ) -> Result<String> {
        let export = self
            .inner
            .export_account_data(
                parse_realm(&realm_id)?,
                &SecretString::new(access_token),
                &parse_authenticator_management(management)?,
            )
            .await
            .map_err(node_error)?;
        serde_json::to_string(&export).map_err(|_| node_error(AuthError::storage_unavailable()))
    }

    /// Sets the first password of an account that has none, with fresh proof.
    #[napi]
    pub async fn set_password(
        &self,
        realm_id: String,
        access_token: String,
        new_password: String,
        management: NodeAuthenticatorManagementProof,
    ) -> Result<()> {
        self.auth()
            .set_password(sdk_auth_core::SetPasswordRequest {
                realm_id: parse_realm(&realm_id)?,
                access_token: SecretString::new(access_token),
                new_password: SecretString::new(new_password),
                proof: parse_authenticator_management(management)?,
            })
            .await
            .map_err(node_error)
    }

    /// Revokes the session associated with an access token.
    #[napi]
    pub async fn logout(&self, realm_id: String, access_token: String) -> Result<()> {
        self.auth()
            .logout(parse_realm(&realm_id)?, &SecretString::new(access_token))
            .await
            .map_err(node_error)
    }

    /// Creates a reset challenge for a trusted email delivery layer.
    #[napi]
    pub async fn request_password_reset(
        &self,
        realm_id: String,
        email: String,
    ) -> Result<Option<NodeChallenge>> {
        self.auth()
            .request_password_reset(parse_realm(&realm_id)?, email)
            .await
            .map(|challenge| {
                challenge.map(|value| NodeChallenge {
                    recipient_email: value.recipient_email,
                    token: value.token.expose_secret().to_owned(),
                    expires_at: value.expires_at.to_rfc3339(),
                })
            })
            .map_err(node_error)
    }

    /// Returns a reset challenge bound to the stored account address.
    ///
    /// `None` means nothing should be sent.
    #[napi]
    pub async fn request_password_reset_delivery(
        &self,
        realm_id: String,
        email: String,
    ) -> Result<Option<NodeAccountEmailDelivery>> {
        self.auth()
            .request_password_reset(parse_realm(&realm_id)?, email)
            .await
            .map(|challenge| challenge.map(account_email_delivery))
            .map_err(node_error)
    }

    /// Checks a new password against the policy without side effects: no
    /// store read, no attempt counted, no hash. Call it before a breach
    /// lookup so no hash prefix leaves for a password the policy refuses.
    ///
    /// `email` is the request's address at sign-up and the account's when
    /// setting or changing a password; pass `null` for a reset, whose
    /// account is only known from the token. A refusal throws
    /// `INVALID_INPUT:password_rejected:<reason>`. The mutations apply the
    /// whole policy again.
    #[napi]
    pub async fn check_password(
        &self,
        realm_id: String,
        email: Option<String>,
        password: String,
    ) -> Result<()> {
        self.auth()
            .check_password(
                parse_realm(&realm_id)?,
                email.as_deref(),
                &SecretString::new(password),
            )
            .map_err(node_error)
    }

    /// The attack-signal counters of this service: reused refresh tokens and
    /// trusted-device tokens, failed sign-ins, wrong second factors, refusals
    /// by a limit, and the breach check's. A read of atomic counters: no
    /// callback and no cost on the sign-in path. Label values are closed words;
    /// none carries an address, an email or a session.
    #[napi]
    pub fn security_counters(&self) -> Vec<NodeSecurityCounter> {
        self.counters
            .snapshot_with(self.auth().breach_metrics())
            .into_iter()
            .map(|counter| NodeSecurityCounter {
                name: counter.name.to_owned(),
                labels: counter
                    .labels
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
                #[allow(clippy::cast_precision_loss)]
                value: counter.value as f64,
            })
            .collect()
    }

    /// Whether a login can ask to be remembered: `false` for the `aal2` and
    /// `aal3` session presets, which take the request and ignore it. A host
    /// that sets a persistent cookie must leave it a session cookie then.
    #[napi]
    pub fn remember_me_available(&self) -> bool {
        self.auth().remember_me_available()
    }

    /// Replaces a password and revokes sessions and trusted-device grants.
    ///
    /// `device.networkHash` feeds the per-network reset limit.
    #[napi]
    pub async fn reset_password(
        &self,
        realm_id: String,
        reset_token: String,
        new_password: String,
        device: Option<NodeDeviceContext>,
    ) -> Result<()> {
        self.auth()
            .reset_password(ResetPasswordRequest {
                realm_id: parse_realm(&realm_id)?,
                reset_token: SecretString::new(reset_token),
                new_password: SecretString::new(new_password),
                device: device.map_or_else(DeviceContext::default, node_device),
            })
            .await
            .map_err(node_error)
    }

    /// Performs one-time IAM bootstrap with fresh password and MFA proof.
    #[napi]
    pub async fn bootstrap_iam(&self, admin: NodeIamAdminProof) -> Result<()> {
        self.inner
            .iam()
            .bootstrap_realm(admin_proof(admin)?)
            .await
            .map_err(node_error)
    }

    /// Idempotently provisions one application's role, grants and principal assignment.
    ///
    /// The complete operation consumes one fresh human step-up proof and may be
    /// retried with a new proof after an infrastructure interruption.
    // The positional shape is already part of the generated JavaScript API.
    // Keep it stable until the next breaking SDK version can introduce an options object.
    #[allow(clippy::too_many_arguments)]
    #[napi]
    pub async fn reconcile_application_role(
        &self,
        admin: NodeIamAdminProof,
        role_key: String,
        name: String,
        description: String,
        permissions: Vec<NodeApplicationPermissionSpec>,
        principal_kind: String,
        principal_id: String,
    ) -> Result<NodeReconciledApplicationRole> {
        let permissions = permissions
            .into_iter()
            .map(|permission| {
                Ok(ApplicationPermissionSpec {
                    key: PermissionKey::parse(permission.key).map_err(node_error)?,
                    description: permission.description,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.inner
            .iam()
            .reconcile_application_role(
                admin_proof(admin)?,
                ReconcileApplicationRole {
                    role_key: RoleKey::parse(role_key).map_err(node_error)?,
                    name,
                    description,
                    permissions,
                    principals: vec![parse_principal(&principal_kind, &principal_id)?],
                },
            )
            .await
            .map(|value| NodeReconciledApplicationRole {
                role: role_result(value.role),
                permissions: value
                    .permissions
                    .into_iter()
                    .map(permission_result)
                    .collect(),
            })
            .map_err(node_error)
    }

    /// Reconciles one application role and assigns it to a bounded user batch
    /// after consuming one fresh human step-up proof.
    #[napi]
    pub async fn reconcile_application_role_for_users(
        &self,
        admin: NodeIamAdminProof,
        role_key: String,
        name: String,
        description: String,
        permissions: Vec<NodeApplicationPermissionSpec>,
        user_ids: Vec<String>,
    ) -> Result<NodeReconciledApplicationRole> {
        let permissions = permissions
            .into_iter()
            .map(|permission| {
                Ok(ApplicationPermissionSpec {
                    key: PermissionKey::parse(permission.key).map_err(node_error)?,
                    description: permission.description,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let principals = user_ids
            .into_iter()
            .map(|user_id| {
                UserId::parse(&user_id)
                    .map(PrincipalId::User)
                    .map_err(node_error)
            })
            .collect::<Result<Vec<_>>>()?;
        self.inner
            .iam()
            .reconcile_application_role(
                admin_proof(admin)?,
                ReconcileApplicationRole {
                    role_key: RoleKey::parse(role_key).map_err(node_error)?,
                    name,
                    description,
                    permissions,
                    principals,
                },
            )
            .await
            .map(|value| NodeReconciledApplicationRole {
                role: role_result(value.role),
                permissions: value
                    .permissions
                    .into_iter()
                    .map(permission_result)
                    .collect(),
            })
            .map_err(node_error)
    }

    /// Registers a canonical permission in the realm catalog.
    #[napi]
    pub async fn register_permission(
        &self,
        admin: NodeIamAdminProof,
        key: String,
        description: String,
    ) -> Result<NodePermission> {
        self.inner
            .iam()
            .register_permission(
                admin_proof(admin)?,
                PermissionKey::parse(key).map_err(node_error)?,
                description,
            )
            .await
            .map(permission_result)
            .map_err(node_error)
    }

    /// Lists the registered permission catalog after administrative step-up.
    #[napi]
    pub async fn list_permissions(&self, admin: NodeIamAdminProof) -> Result<Vec<NodePermission>> {
        self.inner
            .iam()
            .list_permissions(admin_proof(admin)?)
            .await
            .map(|values| values.into_iter().map(permission_result).collect())
            .map_err(node_error)
    }

    /// Enables or disables a catalog permission.
    #[napi]
    pub async fn set_permission_enabled(
        &self,
        admin: NodeIamAdminProof,
        permission_id: String,
        enabled: bool,
    ) -> Result<bool> {
        self.inner
            .iam()
            .set_permission_enabled(
                admin_proof(admin)?,
                PermissionId::parse(&permission_id).map_err(node_error)?,
                enabled,
            )
            .await
            .map_err(node_error)
    }

    /// Creates a non-hierarchical role.
    #[napi]
    pub async fn create_role(
        &self,
        admin: NodeIamAdminProof,
        key: String,
        name: String,
        description: String,
    ) -> Result<NodeRole> {
        self.inner
            .iam()
            .create_role(
                admin_proof(admin)?,
                RoleKey::parse(key).map_err(node_error)?,
                name,
                description,
            )
            .await
            .map(role_result)
            .map_err(node_error)
    }

    /// Lists roles after administrative step-up.
    #[napi]
    pub async fn list_roles(&self, admin: NodeIamAdminProof) -> Result<Vec<NodeRole>> {
        self.inner
            .iam()
            .list_roles(admin_proof(admin)?)
            .await
            .map(|values| values.into_iter().map(role_result).collect())
            .map_err(node_error)
    }

    /// Enables or disables a non-reserved role.
    #[napi]
    pub async fn set_role_enabled(
        &self,
        admin: NodeIamAdminProof,
        role_id: String,
        enabled: bool,
    ) -> Result<bool> {
        self.inner
            .iam()
            .set_role_enabled(
                admin_proof(admin)?,
                RoleId::parse(&role_id).map_err(node_error)?,
                enabled,
            )
            .await
            .map_err(node_error)
    }

    /// Grants or revokes a permission on a role.
    #[napi]
    pub async fn set_role_permission(
        &self,
        admin: NodeIamAdminProof,
        role_id: String,
        permission_id: String,
        granted: bool,
    ) -> Result<bool> {
        self.inner
            .iam()
            .set_role_permission(
                admin_proof(admin)?,
                RoleId::parse(&role_id).map_err(node_error)?,
                PermissionId::parse(&permission_id).map_err(node_error)?,
                granted,
            )
            .await
            .map_err(node_error)
    }

    /// Grants or revokes a role on a user or service account.
    #[napi]
    pub async fn set_principal_role(
        &self,
        admin: NodeIamAdminProof,
        principal_kind: String,
        principal_id: String,
        role_id: String,
        granted: bool,
    ) -> Result<bool> {
        self.inner
            .iam()
            .set_principal_role(
                admin_proof(admin)?,
                parse_principal(&principal_kind, &principal_id)?,
                RoleId::parse(&role_id).map_err(node_error)?,
                granted,
            )
            .await
            .map_err(node_error)
    }

    /// Creates a non-human service principal.
    #[napi]
    pub async fn create_service_account(
        &self,
        admin: NodeIamAdminProof,
        name: String,
        description: String,
    ) -> Result<NodeServiceAccount> {
        self.inner
            .iam()
            .create_service_account(admin_proof(admin)?, name, description)
            .await
            .map(service_account_result)
            .map_err(node_error)
    }

    /// Lists service accounts after administrative step-up.
    #[napi]
    pub async fn list_service_accounts(
        &self,
        admin: NodeIamAdminProof,
    ) -> Result<Vec<NodeServiceAccount>> {
        self.inner
            .iam()
            .list_service_accounts(admin_proof(admin)?)
            .await
            .map(|values| values.into_iter().map(service_account_result).collect())
            .map_err(node_error)
    }

    /// Enables or disables a service account and all of its keys.
    #[napi]
    pub async fn set_service_account_enabled(
        &self,
        admin: NodeIamAdminProof,
        service_account_id: String,
        enabled: bool,
    ) -> Result<bool> {
        self.inner
            .iam()
            .set_service_account_enabled(
                admin_proof(admin)?,
                ServiceAccountId::parse(&service_account_id).map_err(node_error)?,
                enabled,
            )
            .await
            .map_err(node_error)
    }

    /// Creates a restricted API key and returns its bearer credential once.
    #[napi]
    pub async fn create_api_key(
        &self,
        admin: NodeIamAdminProof,
        principal_kind: String,
        principal_id: String,
        name: String,
        scopes: Vec<String>,
        ttl_days: Option<u32>,
    ) -> Result<NodeApiKeyGrant> {
        let scopes = scopes
            .into_iter()
            .map(PermissionKey::parse)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(node_error)?;
        self.inner
            .iam()
            .create_api_key(
                admin_proof(admin)?,
                parse_principal(&principal_kind, &principal_id)?,
                name,
                scopes,
                ttl_days.map(|days| Duration::days(i64::from(days))),
            )
            .await
            .map(api_key_grant_result)
            .map_err(node_error)
    }

    /// Lists API-key metadata without bearer material after administrative step-up.
    #[napi]
    pub async fn list_api_keys(
        &self,
        admin: NodeIamAdminProof,
        principal_kind: String,
        principal_id: String,
    ) -> Result<Vec<NodeApiKey>> {
        self.inner
            .iam()
            .list_api_keys(
                admin_proof(admin)?,
                parse_principal(&principal_kind, &principal_id)?,
            )
            .await
            .map(|values| values.into_iter().map(api_key_result).collect())
            .map_err(node_error)
    }

    /// Rotates an API key with bounded predecessor overlap.
    #[napi]
    pub async fn rotate_api_key(
        &self,
        admin: NodeIamAdminProof,
        api_key_id: String,
        grace_seconds: u32,
        ttl_days: Option<u32>,
    ) -> Result<NodeApiKeyGrant> {
        self.inner
            .iam()
            .rotate_api_key(
                admin_proof(admin)?,
                ApiKeyId::parse(&api_key_id).map_err(node_error)?,
                Duration::seconds(i64::from(grace_seconds)),
                ttl_days.map(|days| Duration::days(i64::from(days))),
            )
            .await
            .map(api_key_grant_result)
            .map_err(node_error)
    }

    /// Revokes an API key idempotently.
    #[napi]
    pub async fn revoke_api_key(
        &self,
        admin: NodeIamAdminProof,
        api_key_id: String,
    ) -> Result<bool> {
        self.inner
            .iam()
            .revoke_api_key(
                admin_proof(admin)?,
                ApiKeyId::parse(&api_key_id).map_err(node_error)?,
            )
            .await
            .map_err(node_error)
    }

    /// Authenticates a user token or API key and checks one exact permission.
    #[napi]
    pub async fn authorize(
        &self,
        realm_id: String,
        credential_kind: String,
        credential: String,
        permission: String,
    ) -> Result<NodeAuthorizationGrant> {
        let credential = match credential_kind.as_str() {
            "user_access_token" => {
                AuthorizationCredential::UserAccessToken(SecretString::new(credential))
            }
            "api_key" => AuthorizationCredential::ApiKey(SecretString::new(credential)),
            _ => return Err(invalid_input()),
        };
        self.inner
            .authorization()
            .authorize(AuthorizeRequest::new(
                parse_realm(&realm_id)?,
                credential,
                PermissionKey::parse(permission).map_err(node_error)?,
            ))
            .await
            .map(|grant| {
                let (principal_kind, principal_id) = principal_result(grant.principal());
                NodeAuthorizationGrant {
                    principal_kind,
                    principal_id,
                    permission: grant.permission().as_str().to_owned(),
                    credential_kind: match grant.credential_kind() {
                        CredentialKind::UserAccessToken => "user_access_token".to_owned(),
                        CredentialKind::ApiKey => "api_key".to_owned(),
                        _ => "unsupported".to_owned(),
                    },
                    api_key_id: grant.api_key_id().map(|id| id.to_string()),
                }
            })
            .map_err(node_error)
    }
}

/// Host-owned material already copied off JavaScript memory.
struct NodeServiceInputs {
    device_token_key: Option<DeviceTokenKey>,
    password_sealer: Option<Arc<PasswordSealer>>,
    vault: XChaCha20Vault,
    webauthn_realms: Option<Vec<NodeWebAuthnRealmOptions>>,
    rate_limit_store: Option<Arc<dyn RateLimitStore>>,
    email_otp: Option<OwnedNodeEmailOtpOptions>,
    session_issued_after: Option<DateTime<Utc>>,
    hashing: sdk_auth_crypto::TokioBlockingExecutor,
    password_policy: PasswordPolicy,
    password_engine: Argon2PasswordEngine,
    /// The session lifetimes, on top of the default configuration.
    auth_config: AuthConfig,
}

/// The default configuration with the session preset and times of the options,
/// checked against the preset's limits by the core (the message names the
/// option, never the value). `times` is access, session, remember-me, idle
/// (`0` is off) and touch, in seconds.
fn session_config(
    preset: Option<String>,
    times: [Option<u32>; 5],
    login_failure_floor_ms: Option<u32>,
    login_max_consecutive_failures: Option<u32>,
) -> Result<AuthConfig> {
    let preset = match preset.as_deref() {
        None => sdk_auth_core::SessionPreset::Aal1,
        Some(text) => sdk_auth_core::SessionPreset::parse(text)
            .ok_or_else(|| misconfigured("sessionPreset must be aal1, aal2, aal3 or custom"))?,
    };
    let seconds = |value: Option<u32>| value.map(|value| Duration::seconds(i64::from(value)));
    let overrides = sdk_auth_core::SessionOverrides {
        access_token_ttl: seconds(times[0]),
        session_ttl: seconds(times[1]),
        remember_me_ttl: seconds(times[2]),
        idle_timeout: times[3].map(|idle| (idle > 0).then(|| Duration::seconds(i64::from(idle)))),
        touch_interval: seconds(times[4]),
    };
    let mut config = AuthConfig::default()
        .with_session(preset, overrides)
        .map_err(node_error)?;
    if let Some(millis) = login_failure_floor_ms.map(i64::from) {
        if !sdk_auth_core::LOGIN_FAILURE_FLOOR_MS.contains(&millis) {
            return Err(misconfigured("loginFailureFloorMs must be 0 to 5000"));
        }
        config.login_failure_floor = Duration::milliseconds(millis);
    }
    if let Some(limit) = login_max_consecutive_failures.filter(|limit| *limit > 0) {
        if !sdk_auth_core::CONSECUTIVE_FAILURES.contains(&limit) {
            return Err(misconfigured(
                "loginMaxConsecutiveFailures must be 10 to 100, or 0 for no limit",
            ));
        }
        config.max_consecutive_failures = Some(limit);
    }
    Ok(config)
}

/// The default password policy with the host's minimum, context words and
/// service name.
fn password_policy(
    min_length: Option<u32>,
    context_words: Option<Vec<String>>,
    app_name: Option<String>,
) -> Result<PasswordPolicy> {
    let mut policy = AuthConfig::default().password_policy;
    if let Some(chars) = min_length {
        policy = usize::try_from(chars)
            .ok()
            .and_then(|chars| policy.with_min_chars(chars).ok())
            .ok_or_else(|| misconfigured("passwordMinLength must be 8 to 64"))?;
    }
    if let Some(words) = context_words {
        policy = policy.with_context_words(&words).map_err(|_| {
            misconfigured("passwordContextWords: at most 100, each of 3 to 64 characters")
        })?;
    }
    if let Some(name) = app_name {
        policy = policy.with_app_name(&name);
    }
    Ok(policy)
}

/// Checks `compromisedPassword` and `breachRecheckDays`. The native service
/// has no breach source, so it looks nothing up after a sign-in: a policy
/// that asks for that check is refused rather than ignored, and `off` or no
/// policy passes.
fn check_login_breach(policy: Option<&str>, recheck_days: Option<u32>) -> Result<()> {
    match policy {
        None | Some("off") => {}
        Some("require_change" | "flag") => {
            return Err(misconfigured(
                "the Node binding has no breach source; the sign-in check runs in the Rust server",
            ));
        }
        Some(_) => {
            return Err(misconfigured(
                "compromisedPassword must be require_change, flag or off",
            ));
        }
    }
    if recheck_days.is_some_and(|days| !(1..=90).contains(&days)) {
        return Err(misconfigured("breachRecheckDays must be 1 to 90"));
    }
    Ok(())
}

fn build_node_service<T>(
    store: Arc<T>,
    postgres_store: Option<Arc<PostgresAuthStore>>,
    inputs: NodeServiceInputs,
) -> Result<NodeAuthService>
where
    T: SdkStore + PasskeyStore + EmailOtpStore + 'static,
{
    let NodeServiceInputs {
        device_token_key,
        password_sealer,
        vault,
        webauthn_realms,
        rate_limit_store,
        email_otp,
        session_issued_after,
        hashing,
        password_policy,
        password_engine,
        auth_config,
    } = inputs;
    let mut auth_config = AuthConfig {
        session_issued_after,
        password_policy,
        ..auth_config
    };
    let email_otp_engine = email_otp
        .map(|options| {
            auth_config.email_otp_mode = match options.mode.as_str() {
                "existing_users_only" => EmailOtpMode::ExistingUsersOnly,
                "sign_in_or_sign_up" => EmailOtpMode::SignInOrSignUp,
                _ => return Err(invalid_input()),
            };
            Blake3EmailOtpEngine::new(options.pepper).map_err(node_error)
        })
        .transpose()?;
    let mut builder = SdkAuth::builder()
        .store(Arc::clone(&store))
        .email_otp_store(store.clone())
        .password_engine(Arc::new(password_engine))
        .blocking_executor(Arc::new(hashing))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(vault))
        .auth_config(auth_config);
    if let Some(sealer) = password_sealer {
        builder = builder.password_sealer(sealer);
    }
    if let Some(key) = device_token_key {
        builder = builder.device_token_key(Arc::new(key));
    }
    if let Some(engine) = email_otp_engine {
        builder = builder.email_otp_engine(Arc::new(engine));
    }
    if let Some(rate_limit_store) = rate_limit_store {
        builder = builder.rate_limit_store(rate_limit_store);
    }
    #[cfg(feature = "webauthn")]
    {
        if let Some(realms) = webauthn_realms {
            let mut configs = Vec::with_capacity(realms.len());
            for realm in realms {
                let origins = realm
                    .origins
                    .into_iter()
                    .map(|origin| Url::parse(&origin).map_err(|_| invalid_input()))
                    .collect::<Result<Vec<_>>>()?;
                configs.push(WebAuthnRealmConfig {
                    realm_id: parse_realm(&realm.realm_id)?,
                    rp_id: realm.rp_id,
                    rp_name: realm.rp_name,
                    origins,
                });
            }
            let engine = WebAuthnRegistry::new(configs).map_err(node_error)?;
            builder = builder
                .passkey_store(store)
                .webauthn_engine(Arc::new(engine));
        }
    }
    #[cfg(not(feature = "webauthn"))]
    if webauthn_realms.is_some() {
        return Err(Error::new(
            Status::GenericFailure,
            "MISCONFIGURED:this binary was built without the webauthn feature",
        ));
    }
    let counters = Arc::new(sdk_auth_core::AtomicSecurityCounters::new());
    let service = builder
        .security_signals(Arc::clone(&counters) as _)
        .build()
        .map_err(node_error)?;
    Ok(NodeAuthService {
        inner: Arc::new(service),
        counters,
        postgres_store,
    })
}

fn node_device(value: NodeDeviceContext) -> DeviceContext {
    DeviceContext {
        name: value.name,
        network_hash: value.network_hash,
        user_agent: value.user_agent,
    }
}

async fn login_result(service: &AuthService, result: LoginOutcome) -> Result<NodeLoginOutcome> {
    #[allow(unreachable_patterns)]
    match result {
        LoginOutcome::Authenticated(authentication) => Ok(NodeLoginOutcome {
            kind: "authenticated".to_owned(),
            authentication: Some(NodeAuthentication {
                persistent: (!service.remember_me_available()).then_some(false),
                ..signed_in(service, *authentication).await
            }),
            challenge_token: None,
            methods: Vec::new(),
            challenge_expires_at: None,
        }),
        LoginOutcome::SecondFactorRequired(challenge) => {
            let methods = challenge
                .methods
                .into_iter()
                .map(method_name)
                .collect::<Result<Vec<_>>>()?;
            Ok(NodeLoginOutcome {
                kind: "second_factor_required".to_owned(),
                authentication: None,
                challenge_token: Some(challenge.token.expose_secret().to_owned()),
                methods,
                challenge_expires_at: Some(challenge.expires_at.to_rfc3339()),
            })
        }
        _ => Err(Error::new(
            Status::GenericFailure,
            "INTERNAL:unsupported login outcome",
        )),
    }
}

async fn federated_login_result(
    service: &AuthService,
    result: FederatedLoginOutcome,
) -> std::result::Result<NodeFederatedLoginOutcome, AuthError> {
    #[allow(unreachable_patterns)]
    match result {
        FederatedLoginOutcome::Authenticated(authentication) => Ok(NodeFederatedLoginOutcome {
            kind: "authenticated".to_owned(),
            authentication: Some(signed_in(service, *authentication).await),
            link_user_id: None,
            link_token: None,
            link_expires_at: None,
        }),
        FederatedLoginOutcome::LinkRequired(link) => Ok(NodeFederatedLoginOutcome {
            kind: "link_required".to_owned(),
            authentication: None,
            link_user_id: Some(link.user_id.to_string()),
            link_token: Some(link.token.expose_secret().to_owned()),
            link_expires_at: Some(link.expires_at.to_rfc3339()),
        }),
        FederatedLoginOutcome::RegistrationRequired => Ok(NodeFederatedLoginOutcome {
            kind: "registration_required".to_owned(),
            authentication: None,
            link_user_id: None,
            link_token: None,
            link_expires_at: None,
        }),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn method_name(method: SecondFactorMethod) -> Result<String> {
    #[allow(unreachable_patterns)]
    match method {
        SecondFactorMethod::Totp => Ok("totp".to_owned()),
        SecondFactorMethod::RecoveryCode => Ok("recovery_code".to_owned()),
        _ => Err(Error::new(
            Status::GenericFailure,
            "INTERNAL:unsupported second-factor method",
        )),
    }
}

fn parse_proof(kind: &str, value: String) -> Result<SecondFactorProof> {
    match kind {
        "totp" => Ok(SecondFactorProof::Totp(SecretString::new(value))),
        "recovery_code" => Ok(SecondFactorProof::RecoveryCode(SecretString::new(value))),
        _ => Err(Error::new(
            Status::InvalidArg,
            "INVALID_INPUT:proofKind must be totp or recovery_code",
        )),
    }
}

fn parse_authenticator_management(
    value: NodeAuthenticatorManagementProof,
) -> Result<AuthenticatorManagementProof> {
    match value.kind.as_str() {
        "current_passkey_session" => {
            if value.password.is_some()
                || value.second_factor_kind.is_some()
                || value.second_factor.is_some()
            {
                return Err(invalid_input());
            }
            Ok(AuthenticatorManagementProof::CurrentPasskeySession)
        }
        "current_mfa_session" => {
            if value.password.is_some()
                || value.second_factor_kind.is_some()
                || value.second_factor.is_some()
            {
                return Err(invalid_input());
            }
            Ok(AuthenticatorManagementProof::CurrentMfaSession)
        }
        "recent_sign_in" => {
            if value.password.is_some() {
                return Err(invalid_input());
            }
            let second_factor = match (value.second_factor_kind, value.second_factor) {
                (None, None) => None,
                (Some(kind), Some(value)) => Some(parse_proof(&kind, value)?),
                _ => return Err(invalid_input()),
            };
            Ok(AuthenticatorManagementProof::RecentSignIn { second_factor })
        }
        "password" => {
            let password = value.password.ok_or_else(invalid_input)?;
            let second_factor = match (value.second_factor_kind, value.second_factor) {
                (None, None) => None,
                (Some(kind), Some(value)) => Some(parse_proof(&kind, value)?),
                _ => return Err(invalid_input()),
            };
            Ok(AuthenticatorManagementProof::Password {
                password: SecretString::new(password),
                second_factor,
            })
        }
        _ => Err(invalid_input()),
    }
}

fn manage_request(
    realm_id: String,
    access_token: String,
    password: String,
    proof_kind: String,
    second_factor: String,
) -> Result<ManageMfaRequest> {
    Ok(ManageMfaRequest {
        realm_id: parse_realm(&realm_id)?,
        access_token: SecretString::new(access_token),
        proof: MfaManagementProof {
            password: SecretString::new(password),
            second_factor: parse_proof(&proof_kind, second_factor)?,
        },
    })
}

fn admin_proof(value: NodeIamAdminProof) -> Result<IamAdminProof> {
    Ok(IamAdminProof::new(
        parse_realm(&value.realm_id)?,
        SecretString::new(value.access_token),
        MfaManagementProof {
            password: SecretString::new(value.password),
            second_factor: parse_proof(&value.proof_kind, value.second_factor)?,
        },
    ))
}

fn parse_principal(kind: &str, id: &str) -> Result<PrincipalId> {
    match kind {
        "user" => UserId::parse(id).map(PrincipalId::User).map_err(node_error),
        "service_account" => ServiceAccountId::parse(id)
            .map(PrincipalId::ServiceAccount)
            .map_err(node_error),
        _ => Err(invalid_input()),
    }
}

fn principal_result(principal: PrincipalId) -> (String, String) {
    match principal {
        PrincipalId::User(id) => ("user".to_owned(), id.to_string()),
        PrincipalId::ServiceAccount(id) => ("service_account".to_owned(), id.to_string()),
        _ => ("unsupported".to_owned(), String::new()),
    }
}

fn permission_result(value: PermissionDefinition) -> NodePermission {
    NodePermission {
        id: value.id().to_string(),
        key: value.key().as_str().to_owned(),
        description: value.description().to_owned(),
        enabled: value.enabled(),
    }
}

fn role_result(value: Role) -> NodeRole {
    NodeRole {
        id: value.id().to_string(),
        key: value.key().as_str().to_owned(),
        name: value.name().to_owned(),
        description: value.description().to_owned(),
        reserved: value.reserved(),
        enabled: value.enabled(),
    }
}

fn service_account_result(value: ServiceAccount) -> NodeServiceAccount {
    NodeServiceAccount {
        id: value.id().to_string(),
        name: value.name().to_owned(),
        description: value.description().to_owned(),
        enabled: value.enabled(),
    }
}

fn api_key_result(value: ApiKey) -> NodeApiKey {
    let (principal_kind, principal_id) = principal_result(value.principal());
    NodeApiKey {
        id: value.id().to_string(),
        principal_kind,
        principal_id,
        name: value.name().to_owned(),
        scopes: value
            .scopes()
            .iter()
            .map(|scope| scope.as_str().to_owned())
            .collect(),
        expires_at: value.expires_at().to_rfc3339(),
        grace_expires_at: value.grace_expires_at().map(|time| time.to_rfc3339()),
        revoked_at: value.revoked_at().map(|time| time.to_rfc3339()),
    }
}

fn api_key_grant_result(value: sdk_auth_core::ApiKeyGrant) -> NodeApiKeyGrant {
    NodeApiKeyGrant {
        key: api_key_result(value.key),
        credential: value.credential.expose_secret().to_owned(),
    }
}

fn invalid_input() -> Error {
    Error::new(Status::InvalidArg, "INVALID_INPUT:invalid input")
}

/// A constructor option outside its range. Names the option, never its value.
fn misconfigured(message: &str) -> Error {
    Error::new(Status::InvalidArg, format!("MISCONFIGURED:{message}"))
}

/// The result of a sign-in, with the device token of this browser.
async fn signed_in(
    service: &AuthService,
    result: sdk_auth_core::Authentication,
) -> NodeAuthentication {
    // Without one the browser only shares the limits of everyone else.
    let device_token = service
        .issue_device_token(result.session.realm_id, &result.user)
        .await
        .ok()
        .flatten()
        .map(|token| token.expose_secret().to_owned());
    NodeAuthentication {
        device_token,
        ..authentication_result(result)
    }
}

fn authentication_result(result: sdk_auth_core::Authentication) -> NodeAuthentication {
    let assurance_level = assurance_name(result.session.assurance().level).to_owned();
    let assurance = node_session_assurance(&result.session);
    let (trusted_device_id, trusted_device_token, trusted_device_expires_at) = result
        .trusted_device_grant
        .map_or((None, None, None), |grant| {
            (
                Some(grant.device.id.to_string()),
                Some(grant.token.expose_secret().to_owned()),
                Some(grant.device.expires_at.to_rfc3339()),
            )
        });
    NodeAuthentication {
        user_id: result.user.id.to_string(),
        email: result.user.email.as_str().to_owned(),
        assurance_level,
        assurance_classification: assurance.classification,
        authentication_methods: assurance.methods,
        authenticated_at: assurance.authenticated_at,
        step_up_expires_at: assurance.step_up_expires_at,
        session_id: result.session.id.to_string(),
        access_token: result.tokens.access_token.expose_secret().to_owned(),
        refresh_token: result.tokens.refresh_token.expose_secret().to_owned(),
        access_expires_at: result.tokens.access_expires_at.to_rfc3339(),
        session_expires_at: result.tokens.session_expires_at.to_rfc3339(),
        trusted_device_id,
        trusted_device_token,
        trusted_device_expires_at,
        device_token: None,
        persistent: None,
    }
}

struct NodeSessionAssuranceProjection {
    classification: String,
    methods: Vec<String>,
    authenticated_at: String,
    step_up_expires_at: Option<String>,
}

fn node_session_assurance(session: &Session) -> NodeSessionAssuranceProjection {
    let assurance = session.session_assurance(Duration::minutes(5));
    NodeSessionAssuranceProjection {
        classification: assurance_classification_name(assurance.classification).to_owned(),
        methods: assurance
            .methods
            .into_iter()
            .map(|method| authentication_evidence_name(method).to_owned())
            .collect(),
        authenticated_at: assurance.authenticated_at.to_rfc3339(),
        step_up_expires_at: assurance
            .step_up_expires_at
            .map(|expires_at| expires_at.to_rfc3339()),
    }
}

const fn assurance_classification_name(value: AssuranceClassification) -> &'static str {
    #[allow(unreachable_patterns)]
    match value {
        AssuranceClassification::UnclassifiedEmail => "unclassified_email",
        AssuranceClassification::SingleFactor => "single_factor",
        AssuranceClassification::MultiFactor => "multi_factor",
        AssuranceClassification::PhishingResistant => "phishing_resistant",
        // New upstream classifications must never be promoted to a stronger claim.
        _ => "unclassified_email",
    }
}

const fn authentication_evidence_name(value: AuthenticationEvidence) -> &'static str {
    #[allow(unreachable_patterns)]
    match value {
        AuthenticationEvidence::EmailOtp => "email_otp",
        AuthenticationEvidence::Password => "password",
        AuthenticationEvidence::Totp => "totp",
        AuthenticationEvidence::RecoveryCode => "recovery_code",
        AuthenticationEvidence::TrustedDevice => "trusted_device",
        AuthenticationEvidence::Passkey => "passkey",
        AuthenticationEvidence::Federated => "federated",
        // Preserve a known, low-assurance value until the public contract is extended.
        _ => "email_otp",
    }
}

const fn assurance_name(level: AssuranceLevel) -> &'static str {
    #[allow(unreachable_patterns)]
    match level {
        AssuranceLevel::Aal1 => "aal1",
        AssuranceLevel::Aal2 => "aal2",
        AssuranceLevel::Aal3 => "aal3",
        // New upstream levels fail conservatively instead of claiming strength.
        _ => "aal1",
    }
}

fn enrollment_result(result: sdk_auth_core::TotpEnrollment) -> NodeTotpEnrollment {
    NodeTotpEnrollment {
        enrollment_id: result.id.to_string(),
        base32_secret: result.base32_secret.expose_secret().to_owned(),
        provisioning_uri: result.provisioning_uri.expose_secret().to_owned(),
        expires_at: result.expires_at.to_rfc3339(),
    }
}

fn activation_result(result: sdk_auth_core::TotpActivation) -> NodeTotpActivation {
    let (trusted_device_id, trusted_device_token, trusted_device_expires_at) = result
        .trusted_device_grant
        .map_or((None, None, None), |grant| {
            (
                Some(grant.device.id.to_string()),
                Some(grant.token.expose_secret().to_owned()),
                Some(grant.device.expires_at.to_rfc3339()),
            )
        });
    NodeTotpActivation {
        recovery_codes: result
            .recovery_codes
            .into_iter()
            .map(|code| code.expose_secret().to_owned())
            .collect(),
        trusted_device_id,
        trusted_device_token,
        trusted_device_expires_at,
    }
}

fn trusted_device_result(device: TrustedDevice) -> NodeTrustedDevice {
    NodeTrustedDevice {
        id: device.id.to_string(),
        name: device.device.name,
        created_at: device.created_at.to_rfc3339(),
        last_used_at: device.last_used_at.to_rfc3339(),
        expires_at: device.expires_at.to_rfc3339(),
        revoked_at: device.revoked_at.map(|value| value.to_rfc3339()),
    }
}

fn passkey_result(passkey: Passkey) -> NodePasskey {
    NodePasskey {
        id: passkey.id.to_string(),
        label: passkey.label,
        backup_eligible: passkey.backup_eligible,
        backed_up: passkey.backed_up,
        created_at: passkey.created_at.to_rfc3339(),
        last_used_at: passkey.last_used_at.map(|value| value.to_rfc3339()),
        revoked_at: passkey.revoked_at.map(|value| value.to_rfc3339()),
    }
}

const fn core_flow_intent(value: NodeAuthFlowIntent) -> AuthFlowIntent {
    match value {
        NodeAuthFlowIntent::SignIn => AuthFlowIntent::SignIn,
        NodeAuthFlowIntent::SignUp => AuthFlowIntent::SignUp,
        NodeAuthFlowIntent::Recover => AuthFlowIntent::Recover,
        NodeAuthFlowIntent::LinkIdentity => AuthFlowIntent::LinkIdentity,
        NodeAuthFlowIntent::Reauthenticate => AuthFlowIntent::Reauthenticate,
        NodeAuthFlowIntent::StepUp => AuthFlowIntent::StepUp,
    }
}

fn node_flow_intent(value: AuthFlowIntent) -> Result<NodeAuthFlowIntent> {
    #[allow(unreachable_patterns)]
    match value {
        AuthFlowIntent::SignIn => Ok(NodeAuthFlowIntent::SignIn),
        AuthFlowIntent::SignUp => Ok(NodeAuthFlowIntent::SignUp),
        AuthFlowIntent::Recover => Ok(NodeAuthFlowIntent::Recover),
        AuthFlowIntent::LinkIdentity => Ok(NodeAuthFlowIntent::LinkIdentity),
        AuthFlowIntent::Reauthenticate => Ok(NodeAuthFlowIntent::Reauthenticate),
        AuthFlowIntent::StepUp => Ok(NodeAuthFlowIntent::StepUp),
        _ => Err(invalid_input()),
    }
}

const fn core_flow_step_kind(value: NodeAuthFlowStepKind) -> AuthFlowStepKind {
    match value {
        NodeAuthFlowStepKind::Identify => AuthFlowStepKind::Identify,
        NodeAuthFlowStepKind::VerifyPrimary => AuthFlowStepKind::VerifyPrimary,
        NodeAuthFlowStepKind::VerifyEmail => AuthFlowStepKind::VerifyEmail,
        NodeAuthFlowStepKind::VerifySecondFactor => AuthFlowStepKind::VerifySecondFactor,
        NodeAuthFlowStepKind::LinkIdentity => AuthFlowStepKind::LinkIdentity,
        NodeAuthFlowStepKind::CompleteProfile => AuthFlowStepKind::CompleteProfile,
        NodeAuthFlowStepKind::SelectOrganization => AuthFlowStepKind::SelectOrganization,
        NodeAuthFlowStepKind::AcceptTerms => AuthFlowStepKind::AcceptTerms,
    }
}

fn core_primary_method(value: NodePrimaryAuthMethod) -> PrimaryAuthMethod {
    match value {
        NodePrimaryAuthMethod::Password => PrimaryAuthMethod::Password,
        NodePrimaryAuthMethod::EmailOtp => PrimaryAuthMethod::EmailOtp,
        NodePrimaryAuthMethod::Passkey => PrimaryAuthMethod::Passkey,
        NodePrimaryAuthMethod::Federated { provider_id } => {
            PrimaryAuthMethod::Federated { provider_id }
        }
    }
}

fn node_primary_method(value: PrimaryAuthMethod) -> Result<NodePrimaryAuthMethod> {
    #[allow(unreachable_patterns)]
    match value {
        PrimaryAuthMethod::Password => Ok(NodePrimaryAuthMethod::Password),
        PrimaryAuthMethod::EmailOtp => Ok(NodePrimaryAuthMethod::EmailOtp),
        PrimaryAuthMethod::Passkey => Ok(NodePrimaryAuthMethod::Passkey),
        PrimaryAuthMethod::Federated { provider_id } => {
            Ok(NodePrimaryAuthMethod::Federated { provider_id })
        }
        _ => Err(invalid_input()),
    }
}

const fn core_flow_second_factor(value: NodeFlowSecondFactorMethod) -> SecondFactorMethod {
    match value {
        NodeFlowSecondFactorMethod::Totp => SecondFactorMethod::Totp,
        NodeFlowSecondFactorMethod::RecoveryCode => SecondFactorMethod::RecoveryCode,
    }
}

fn node_flow_second_factor(value: SecondFactorMethod) -> Result<NodeFlowSecondFactorMethod> {
    #[allow(unreachable_patterns)]
    match value {
        SecondFactorMethod::Totp => Ok(NodeFlowSecondFactorMethod::Totp),
        SecondFactorMethod::RecoveryCode => Ok(NodeFlowSecondFactorMethod::RecoveryCode),
        _ => Err(invalid_input()),
    }
}

fn core_flow_step(value: NodeAuthFlowStep) -> Result<AuthFlowStep> {
    Ok(match value {
        NodeAuthFlowStep::Identify => AuthFlowStep::Identify,
        NodeAuthFlowStep::VerifyPrimary { methods } => AuthFlowStep::VerifyPrimary {
            methods: methods.into_iter().map(core_primary_method).collect(),
        },
        NodeAuthFlowStep::VerifyEmail => AuthFlowStep::VerifyEmail,
        NodeAuthFlowStep::VerifySecondFactor { methods } => AuthFlowStep::VerifySecondFactor {
            methods: methods.into_iter().map(core_flow_second_factor).collect(),
        },
        NodeAuthFlowStep::LinkIdentity { provider_id } => {
            AuthFlowStep::LinkIdentity { provider_id }
        }
        NodeAuthFlowStep::CompleteProfile => AuthFlowStep::CompleteProfile,
        NodeAuthFlowStep::SelectOrganization => AuthFlowStep::SelectOrganization,
        NodeAuthFlowStep::AcceptTerms { policy_version } => {
            AuthFlowStep::AcceptTerms { policy_version }
        }
    })
}

fn node_flow_step(value: AuthFlowStep) -> Result<NodeAuthFlowStep> {
    #[allow(unreachable_patterns)]
    match value {
        AuthFlowStep::Identify => Ok(NodeAuthFlowStep::Identify),
        AuthFlowStep::VerifyPrimary { methods } => Ok(NodeAuthFlowStep::VerifyPrimary {
            methods: methods
                .into_iter()
                .map(node_primary_method)
                .collect::<Result<Vec<_>>>()?,
        }),
        AuthFlowStep::VerifyEmail => Ok(NodeAuthFlowStep::VerifyEmail),
        AuthFlowStep::VerifySecondFactor { methods } => Ok(NodeAuthFlowStep::VerifySecondFactor {
            methods: methods
                .into_iter()
                .map(node_flow_second_factor)
                .collect::<Result<Vec<_>>>()?,
        }),
        AuthFlowStep::LinkIdentity { provider_id } => {
            Ok(NodeAuthFlowStep::LinkIdentity { provider_id })
        }
        AuthFlowStep::CompleteProfile => Ok(NodeAuthFlowStep::CompleteProfile),
        AuthFlowStep::SelectOrganization => Ok(NodeAuthFlowStep::SelectOrganization),
        AuthFlowStep::AcceptTerms { policy_version } => {
            Ok(NodeAuthFlowStep::AcceptTerms { policy_version })
        }
        _ => Err(invalid_input()),
    }
}

fn node_flow_status(value: AuthFlowStatus) -> Result<NodeAuthFlowStatus> {
    #[allow(unreachable_patterns)]
    match value {
        AuthFlowStatus::Pending => Ok(NodeAuthFlowStatus::Pending),
        AuthFlowStatus::Completed => Ok(NodeAuthFlowStatus::Completed),
        AuthFlowStatus::Cancelled => Ok(NodeAuthFlowStatus::Cancelled),
        _ => Err(invalid_input()),
    }
}

fn node_auth_flow(value: AuthFlow) -> Result<NodeAuthFlow> {
    let current_step = value
        .current_step()
        .cloned()
        .map(node_flow_step)
        .transpose()?;
    let remaining_steps = value
        .remaining_steps()
        .iter()
        .cloned()
        .map(node_flow_step)
        .collect::<Result<Vec<_>>>()?;
    let revision = u32::try_from(value.revision()).map_err(|_| invalid_input())?;
    let completed_steps = u32::try_from(value.completed_steps()).map_err(|_| invalid_input())?;

    Ok(NodeAuthFlow {
        id: value.id().to_string(),
        realm_id: value.realm_id().to_string(),
        intent: node_flow_intent(value.intent())?,
        status: node_flow_status(value.status())?,
        revision,
        completed_steps,
        current_step,
        remaining_steps,
        created_at: value.created_at().to_rfc3339(),
        updated_at: value.updated_at().to_rfc3339(),
        expires_at: value.expires_at().to_rfc3339(),
    })
}

fn parse_realm(value: &str) -> Result<RealmId> {
    RealmId::parse(value).map_err(node_error)
}

fn account_email_delivery(value: sdk_auth_core::ChallengeDispatch) -> NodeAccountEmailDelivery {
    NodeAccountEmailDelivery {
        recipient_email: value.recipient_email,
        token: value.token.expose_secret().to_owned(),
        expires_at: value.expires_at.to_rfc3339(),
    }
}

fn node_error(error: AuthError) -> Error {
    Error::new(
        Status::GenericFailure,
        format!("{}:{}", error.code().as_str(), error.message()),
    )
}

#[cfg(test)]
mod auth_flow_binding_tests {
    use super::*;
    use sdk_auth_core::{AuthFlow, AuthFlowStatus};

    fn flow_time() -> DateTime<Utc> {
        DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_000)
    }

    #[test]
    fn provider_verified_email_cannot_be_raised_by_the_boolean() {
        assert!(matches!(
            federated_email_evidence(true, Some("provider_verified".to_owned())),
            Ok(EmailEvidenceGrade::ProviderVerified)
        ));
        assert!(matches!(
            federated_email_evidence(false, None),
            Ok(EmailEvidenceGrade::Hint)
        ));
        assert!(federated_email_evidence(true, None).is_err());
        assert!(federated_email_evidence(true, Some("verified".to_owned())).is_err());
    }

    #[test]
    fn discriminated_flow_steps_round_trip_without_losing_provider_data() -> Result<()> {
        let input = NodeAuthFlowStep::VerifyPrimary {
            methods: vec![
                NodePrimaryAuthMethod::Password,
                NodePrimaryAuthMethod::Federated {
                    provider_id: "google".to_owned(),
                },
            ],
        };

        let core = core_flow_step(input)?;
        let output = node_flow_step(core)?;
        assert!(matches!(
            output,
            NodeAuthFlowStep::VerifyPrimary { methods }
                if matches!(methods.as_slice(), [
                    NodePrimaryAuthMethod::Password,
                    NodePrimaryAuthMethod::Federated { provider_id }
                ] if provider_id == "google")
        ));
        Ok(())
    }

    #[test]
    fn flow_projection_contains_only_secret_free_resume_state() -> Result<()> {
        let now = flow_time();
        let flow = AuthFlow::new(
            RealmId::new(),
            AuthFlowIntent::SignIn,
            vec![
                AuthFlowStep::Identify,
                AuthFlowStep::VerifySecondFactor {
                    methods: vec![SecondFactorMethod::Totp],
                },
            ],
            now,
            now + Duration::minutes(5),
        )
        .map_err(node_error)?;

        let projection = node_auth_flow(flow)?;
        assert_eq!(projection.revision, 0);
        assert_eq!(projection.completed_steps, 0);
        assert_eq!(projection.status, NodeAuthFlowStatus::Pending);
        assert!(matches!(
            projection.current_step,
            Some(NodeAuthFlowStep::Identify)
        ));
        assert_eq!(projection.remaining_steps.len(), 2);
        assert_eq!(projection.created_at, now.to_rfc3339());
        assert_eq!(
            projection.expires_at,
            (now + Duration::minutes(5)).to_rfc3339()
        );
        Ok(())
    }

    #[test]
    fn invalid_federated_method_is_rejected_by_the_core_plan() -> Result<()> {
        let now = flow_time();
        let step = core_flow_step(NodeAuthFlowStep::VerifyPrimary {
            methods: vec![NodePrimaryAuthMethod::Federated {
                provider_id: "Google!".to_owned(),
            }],
        })?;
        assert!(
            AuthFlow::new(
                RealmId::new(),
                AuthFlowIntent::SignIn,
                vec![step],
                now,
                now + Duration::minutes(5),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn terminal_flow_projection_omits_current_and_remaining_steps() -> Result<()> {
        let now = flow_time();
        let mut flow = AuthFlow::new(
            RealmId::new(),
            AuthFlowIntent::StepUp,
            vec![AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Passkey],
            }],
            now,
            now + Duration::minutes(5),
        )
        .map_err(node_error)?;
        flow.advance(
            0,
            AuthFlowStepKind::VerifyPrimary,
            now + Duration::seconds(1),
        )
        .map_err(node_error)?;
        assert_eq!(flow.status(), AuthFlowStatus::Completed);

        let projection = node_auth_flow(flow)?;
        assert_eq!(projection.status, NodeAuthFlowStatus::Completed);
        assert!(projection.current_step.is_none());
        assert!(projection.remaining_steps.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod config_option_tests {
    use sdk_auth_crypto::SecretVault as _;

    use super::*;

    fn misconfigured_message<T>(result: Result<T>) -> Option<String> {
        result
            .err()
            .map(|error| error.reason.clone())
            .filter(|reason| reason.starts_with("MISCONFIGURED:"))
    }

    /// Another host of the same database derives the same keys, so a wrong
    /// purpose here would only show when the two meet.
    #[test]
    fn a_root_gives_each_option_the_key_of_its_purpose() -> Result<()> {
        let root = [0x42; 32];
        let first = Generation::new(1).ok_or_else(invalid_input)?;
        let expected =
            RootKeyring::from_roots([(first, &root[..])], Some(first), None).map_err(node_error)?;
        let keys = NodeKeys::new(NodeKeyOptions {
            active_key_id: None,
            vault_keys: None,
            root_keys: Some(vec![NodeRootKey {
                generation: 1,
                material: Uint8Array::from(root.to_vec()),
            }]),
            active_generation: Some(1),
            lookup_generation: None,
        })?;
        for (key, purpose) in [
            (keys.email_pepper(None)?, Purpose::EmailOtp),
            (keys.redis_privacy_key(None)?, Purpose::RedisPrivacy),
        ] {
            let subkey = expected.active_subkey(purpose).map_err(node_error)?;
            assert!(subkey.is_some_and(|subkey| subkey.expose_secret() == key.expose_secret()));
        }
        let (id, vault_keys) = expected.vault_keys(Purpose::Vault).map_err(node_error)?;
        let vault = XChaCha20Vault::new(id.unwrap_or_default(), vault_keys).map_err(node_error)?;
        let sealed = keys.vault.seal(b"seed", b"aad").map_err(node_error)?;
        assert_eq!(sealed.key_id(), "root:1");
        let opened = vault.open(&sealed, b"aad").map_err(node_error)?;
        assert_eq!(opened.expose_secret(), b"seed");
        Ok(())
    }

    #[test]
    fn hashing_options_are_bounded_and_never_echo_the_value() {
        assert!(hash_executor(None, None).is_ok());
        assert!(hash_executor(Some(1), Some(100)).is_ok());
        assert!(hash_executor(Some(256), Some(30_000)).is_ok());
        for (limit, wait, field) in [
            (Some(0), None, "maxConcurrentHashes"),
            (Some(257), None, "maxConcurrentHashes"),
            (None, Some(99), "hashQueueTimeoutMs"),
            (None, Some(30_001), "hashQueueTimeoutMs"),
        ] {
            let message = misconfigured_message(hash_executor(limit, wait)).unwrap_or_default();
            assert!(message.contains(field), "{message}");
            assert!(
                !message.contains("257") && !message.contains("30001"),
                "{message}"
            );
        }
    }

    #[test]
    fn session_floor_is_rfc3339_and_not_far_ahead() -> Result<()> {
        assert_eq!(parse_session_floor(None)?, None);
        let past = Utc::now() - Duration::days(1);
        assert_eq!(parse_session_floor(Some(past.to_rfc3339()))?, Some(past));
        let soon = Utc::now() + Duration::minutes(4);
        assert_eq!(parse_session_floor(Some(soon.to_rfc3339()))?, Some(soon));
        for value in [
            (Utc::now() + Duration::minutes(6)).to_rfc3339(),
            "not-a-date".to_owned(),
            "2026-12-08T10:00:00".to_owned(),
        ] {
            let message =
                misconfigured_message(parse_session_floor(Some(value.clone()))).unwrap_or_default();
            assert!(message.contains("sessionIssuedAfter"), "{message}");
            assert!(!message.contains(&value), "{message}");
        }
        Ok(())
    }

    #[test]
    fn password_options_are_bounded_and_never_echo_the_value() {
        let words = |count: usize, word: &str| Some(vec![word.to_owned(); count]);
        assert!(password_policy(None, None, None).is_ok());
        assert!(password_policy(Some(8), words(100, "abc"), Some("Ax".to_owned())).is_ok());
        assert!(password_policy(Some(64), words(1, &"w".repeat(64)), None).is_ok());
        for (min_length, context_words, field) in [
            (Some(7), None, "passwordMinLength"),
            (Some(65), None, "passwordMinLength"),
            (Some(u32::MAX), None, "passwordMinLength"),
            (None, words(101, "abc"), "passwordContextWords"),
            (None, words(1, "zq"), "passwordContextWords"),
            (None, words(1, &"zq".repeat(33)), "passwordContextWords"),
        ] {
            let message = misconfigured_message(password_policy(min_length, context_words, None))
                .unwrap_or_default();
            assert!(message.contains(field), "{message}");
            assert!(
                !message.contains("65") && !message.contains("zq"),
                "{message}"
            );
        }
    }
}
