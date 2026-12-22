//! Passkey orchestration against a misbehaving WebAuthn provider: whatever the
//! provider returns, the core never registers or signs in on a bad result,
//! counts failed assertions per ceremony, and reports provider faults
//! distinctly from user errors.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, Ordering},
};

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sdk_auth_core::{
    AuthConfig, Authentication, AuthenticatorManagementProof, BeginPasskeyLoginRequest,
    BeginPasskeyRegistrationRequest, BeginTotpEnrollmentRequest, Clock as _,
    ConfirmTotpEnrollmentRequest, FinishPasskeyLoginRequest, FinishPasskeyRegistrationRequest,
    LoginOutcome, LoginRequest, RegisterRequest, RenamePasskeyRequest, SdkAuth, SecondFactorProof,
    VersionedPasskeyCredential, WebAuthnAuthenticationResult, WebAuthnCeremony, WebAuthnEngine,
    WebAuthnProviderMetadata, WebAuthnRegistrationResult,
};
use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_testing::ManualClock;
use sdk_auth_types::{
    AuthenticationMethod, DeviceContext, PasskeyId, RealmId, SecretBytes, SecretString, UserId,
};

#[path = "support/totp.rs"]
mod totp_support;
use totp_support::test_totp;

const PASSWORD: &str = "correct horse battery staple";
const PROVIDER: &str = "edge-passkey-provider";
const STATE: &[u8] = b"edge-ceremony-state";
const RESPONSE: &str = "{\"id\":\"browser-response\"}";

/// What the provider does on its next ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Script {
    Honest,
    ForeignCeremony,
    Reject,
    Misconfigured,
    IncompatibleCredential,
    EmptyCredential,
    NotUserVerified,
    UnknownCredential,
}

/// A provider whose answers the test scripts; every registration it accepts
/// yields a distinct credential id.
struct ScriptedWebAuthn {
    provider_id: String,
    script: Mutex<Script>,
    registrations: AtomicU8,
}

impl ScriptedWebAuthn {
    fn new(provider_id: &str) -> Self {
        Self {
            provider_id: provider_id.to_owned(),
            script: Mutex::new(Script::Honest),
            registrations: AtomicU8::new(1),
        }
    }

    fn set(&self, script: Script) -> Result<(), AuthError> {
        *self
            .script
            .lock()
            .map_err(|_| AuthError::storage_unavailable())? = script;
        Ok(())
    }

    fn current(&self) -> Result<Script, AuthError> {
        self.script
            .lock()
            .map(|guard| *guard)
            .map_err(|_| AuthError::storage_unavailable())
    }

    fn ceremony(&self) -> Result<WebAuthnCeremony, AuthError> {
        let provider_id = if self.current()? == Script::ForeignCeremony {
            "another-provider".to_owned()
        } else {
            self.provider_id.clone()
        };
        Ok(WebAuthnCeremony {
            public_options_json: "{\"publicKey\":{}}".to_owned(),
            provider_id,
            state_format: 1,
            state: STATE.to_vec(),
        })
    }

    fn provider_fault() -> AuthError {
        AuthError::new(
            ErrorCode::Misconfigured,
            "relying party origin is not configured",
            false,
        )
    }
}

impl WebAuthnEngine for ScriptedWebAuthn {
    fn metadata(&self) -> WebAuthnProviderMetadata {
        WebAuthnProviderMetadata {
            provider_id: self.provider_id.clone(),
            state_format: 1,
            credential_format: 1,
        }
    }

    fn start_registration(
        &self,
        _realm_id: RealmId,
        _user_id: UserId,
        _user_name: &str,
        _display_name: &str,
        _existing: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnCeremony, AuthError> {
        self.ceremony()
    }

    fn finish_registration(
        &self,
        _realm_id: RealmId,
        _response_json: &str,
        state: &[u8],
        _state_format: u16,
    ) -> Result<WebAuthnRegistrationResult, AuthError> {
        if state != STATE {
            return Err(AuthError::invalid_credentials());
        }
        let id = self.registrations.fetch_add(1, Ordering::Relaxed);
        let mut result = WebAuthnRegistrationResult {
            credential_id: vec![id; 32],
            provider_id: self.provider_id.clone(),
            credential_format: 1,
            credential_blob: vec![id, 0],
        };
        match self.current()? {
            Script::Reject => return Err(AuthError::invalid_credentials()),
            Script::Misconfigured => return Err(Self::provider_fault()),
            Script::IncompatibleCredential => result.credential_format = 2,
            Script::EmptyCredential => result.credential_id.clear(),
            _ => {}
        }
        Ok(result)
    }

    fn start_authentication(
        &self,
        _realm_id: RealmId,
        _credentials: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnCeremony, AuthError> {
        self.ceremony()
    }

    fn finish_authentication(
        &self,
        _realm_id: RealmId,
        _response_json: &str,
        state: &[u8],
        _state_format: u16,
        credentials: &[VersionedPasskeyCredential],
    ) -> Result<WebAuthnAuthenticationResult, AuthError> {
        let first = credentials
            .first()
            .filter(|_| state == STATE)
            .ok_or_else(AuthError::invalid_credentials)?;
        let mut result = WebAuthnAuthenticationResult {
            credential_id: first.credential_id.clone(),
            provider_id: self.provider_id.clone(),
            credential_format: 1,
            credential_blob: first.blob.clone(),
            signature_counter: 1,
            user_verified: true,
            backup_eligible: false,
            backed_up: false,
        };
        match self.current()? {
            Script::Reject => return Err(AuthError::invalid_credentials()),
            Script::Misconfigured => return Err(Self::provider_fault()),
            Script::NotUserVerified => result.user_verified = false,
            Script::UnknownCredential => result.credential_id = vec![0xEE; 32],
            _ => {}
        }
        Ok(result)
    }
}

fn start() -> Result<DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 8, 10, 0, 0)
        .single()
        .ok_or_else(AuthError::storage_unavailable)
}

fn sdk(
    store: &Arc<MemoryAuthStore>,
    engine: Arc<ScriptedWebAuthn>,
    clock: Arc<ManualClock>,
    config: AuthConfig,
) -> Result<SdkAuth, AuthError> {
    SdkAuth::builder()
        .store(Arc::clone(store))
        .passkey_store(store.clone())
        .webauthn_engine(engine)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "passkey-edges-v1",
            vec![VaultKey::new(
                "passkey-edges-v1",
                SecretBytes::new(vec![0x7E; 32]),
            )?],
        )?))
        .clock(clock)
        .auth_config(config)
        .build()
}

struct Fixture {
    sdk: SdkAuth,
    engine: Arc<ScriptedWebAuthn>,
    store: Arc<MemoryAuthStore>,
    clock: Arc<ManualClock>,
    realm_id: RealmId,
}

impl Fixture {
    fn new(config: AuthConfig) -> Result<Self, AuthError> {
        let store = Arc::new(MemoryAuthStore::new());
        let clock = Arc::new(ManualClock::new(start()?));
        let engine = Arc::new(ScriptedWebAuthn::new(PROVIDER));
        let sdk = sdk(&store, Arc::clone(&engine), Arc::clone(&clock), config)?;
        Ok(Self {
            sdk,
            engine,
            store,
            clock,
            realm_id: RealmId::new(),
        })
    }

    const fn client(&self) -> Client<'_> {
        Client {
            sdk: &self.sdk,
            realm_id: self.realm_id,
        }
    }
}

/// One SDK instance seen through the calls a browser host makes.
#[derive(Clone, Copy)]
struct Client<'a> {
    sdk: &'a SdkAuth,
    realm_id: RealmId,
}

impl Client<'_> {
    async fn register(self, email: &str, verify: bool) -> Result<(), AuthError> {
        let registration = self
            .sdk
            .identity()
            .register(RegisterRequest {
                realm_id: self.realm_id,
                email: email.to_owned(),
                password: SecretString::new(PASSWORD),
                device: DeviceContext::default(),
            })
            .await?;
        if verify {
            self.sdk
                .identity()
                .verify_email(
                    self.realm_id,
                    &SecretString::new(registration.verification.token.expose_secret()),
                )
                .await?;
        }
        Ok(())
    }

    async fn sign_in(self, email: &str) -> Result<Authentication, AuthError> {
        match self
            .sdk
            .authentication()
            .login(LoginRequest {
                realm_id: self.realm_id,
                email: email.to_owned(),
                password: SecretString::new(PASSWORD),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?
        {
            LoginOutcome::Authenticated(authentication) => Ok(*authentication),
            _ => Err(AuthError::storage_unavailable()),
        }
    }

    async fn begin_registration(
        self,
        session: &Authentication,
        label: &str,
    ) -> Result<SecretString, AuthError> {
        self.begin_registration_with(
            session,
            label,
            AuthenticatorManagementProof::Password {
                password: SecretString::new(PASSWORD),
                second_factor: None,
            },
        )
        .await
    }

    async fn begin_registration_with(
        self,
        session: &Authentication,
        label: &str,
        proof: AuthenticatorManagementProof,
    ) -> Result<SecretString, AuthError> {
        let passkeys = self
            .sdk
            .passkeys()
            .ok_or_else(AuthError::storage_unavailable)?;
        let challenge = passkeys
            .begin_registration(BeginPasskeyRegistrationRequest {
                realm_id: self.realm_id,
                access_token: access(session),
                label: label.to_owned(),
                proof,
            })
            .await?;
        Ok(SecretString::new(challenge.ceremony_token.expose_secret()))
    }

    async fn finish_registration(
        self,
        session: &Authentication,
        ceremony: &SecretString,
        response_json: &str,
    ) -> Result<(), AuthError> {
        let passkeys = self
            .sdk
            .passkeys()
            .ok_or_else(AuthError::storage_unavailable)?;
        passkeys
            .finish_registration(FinishPasskeyRegistrationRequest {
                realm_id: self.realm_id,
                access_token: access(session),
                ceremony_token: SecretString::new(ceremony.expose_secret()),
                response_json: response_json.to_owned(),
            })
            .await
            .map(drop)
    }

    /// Registers and verifies an account, signs in and adds one passkey.
    async fn enroll(self, email: &str) -> Result<Authentication, AuthError> {
        self.register(email, true).await?;
        let session = self.sign_in(email).await?;
        let ceremony = self.begin_registration(&session, "Security key").await?;
        self.finish_registration(&session, &ceremony, RESPONSE)
            .await?;
        Ok(session)
    }

    async fn begin_login(self, email: &str) -> Result<SecretString, AuthError> {
        let passkeys = self
            .sdk
            .passkeys()
            .ok_or_else(AuthError::storage_unavailable)?;
        let challenge = passkeys
            .begin_login(BeginPasskeyLoginRequest {
                realm_id: self.realm_id,
                email: email.to_owned(),
                remember_me: false,
                device: DeviceContext::default(),
            })
            .await?;
        Ok(SecretString::new(challenge.ceremony_token.expose_secret()))
    }

    async fn finish_login(self, ceremony: &SecretString) -> Result<Authentication, AuthError> {
        let passkeys = self
            .sdk
            .passkeys()
            .ok_or_else(AuthError::storage_unavailable)?;
        passkeys
            .finish_login(FinishPasskeyLoginRequest {
                realm_id: self.realm_id,
                ceremony_token: SecretString::new(ceremony.expose_secret()),
                response_json: RESPONSE.to_owned(),
            })
            .await
    }

    async fn labels(self, session: &Authentication) -> Result<Vec<String>, AuthError> {
        let passkeys = self
            .sdk
            .passkeys()
            .ok_or_else(AuthError::storage_unavailable)?;
        Ok(passkeys
            .list(self.realm_id, &access(session))
            .await?
            .into_iter()
            .map(|passkey| passkey.label)
            .collect())
    }
}

fn access(session: &Authentication) -> SecretString {
    SecretString::new(session.tokens.access_token.expose_secret())
}

fn code<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[tokio::test]
async fn invalid_provider_metadata_or_a_half_configured_pair_is_refused() -> Result<(), AuthError> {
    for provider_id in [String::new(), "p".repeat(65)] {
        let built = sdk(
            &Arc::new(MemoryAuthStore::new()),
            Arc::new(ScriptedWebAuthn::new(&provider_id)),
            Arc::new(ManualClock::new(start()?)),
            AuthConfig::default(),
        );
        assert_eq!(
            code(built),
            Some(ErrorCode::Misconfigured),
            "provider id {provider_id:?}"
        );
    }

    let store = Arc::new(MemoryAuthStore::new());
    let half = SdkAuth::builder()
        .store(Arc::clone(&store))
        .passkey_store(store)
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "passkey-edges-v1",
            vec![VaultKey::new(
                "passkey-edges-v1",
                SecretBytes::new(vec![0x7E; 32]),
            )?],
        )?))
        .build();
    assert_eq!(
        code(half),
        Some(ErrorCode::Misconfigured),
        "a passkey store without a WebAuthn provider must not start"
    );
    Ok(())
}

#[tokio::test]
async fn a_ceremony_issued_for_another_provider_is_an_internal_fault() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    let session = client.enroll("foreign@example.com").await?;
    fixture.engine.set(Script::ForeignCeremony)?;

    assert_eq!(
        code(client.begin_registration(&session, "Second key").await),
        Some(ErrorCode::Internal)
    );
    assert_eq!(
        code(client.begin_login("foreign@example.com").await),
        Some(ErrorCode::Internal)
    );
    Ok(())
}

#[tokio::test]
async fn bad_registration_results_never_store_a_passkey() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    client.register("register@example.com", true).await?;
    let session = client.sign_in("register@example.com").await?;

    for (script, expected) in [
        (Script::Reject, ErrorCode::InvalidCredentials),
        (Script::Misconfigured, ErrorCode::Misconfigured),
        (Script::IncompatibleCredential, ErrorCode::Internal),
        (Script::EmptyCredential, ErrorCode::Internal),
    ] {
        fixture.engine.set(Script::Honest)?;
        let ceremony = client.begin_registration(&session, "Key").await?;
        fixture.engine.set(script)?;
        assert_eq!(
            code(
                client
                    .finish_registration(&session, &ceremony, RESPONSE)
                    .await
            ),
            Some(expected),
            "{script:?}"
        );
    }

    assert!(client.labels(&session).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn registration_refuses_malformed_input_and_other_sessions() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    client.register("owner@example.com", true).await?;
    let first = client.sign_in("owner@example.com").await?;
    let second = client.sign_in("owner@example.com").await?;
    let config = AuthConfig::default();

    let long_label = "k".repeat(config.max_passkey_label_chars + 1);
    for label in ["   ", long_label.as_str()] {
        assert_eq!(
            code(client.begin_registration(&first, label).await),
            Some(ErrorCode::InvalidInput)
        );
    }

    let ceremony = client.begin_registration(&first, "Key").await?;
    let oversized = "x".repeat(config.max_webauthn_json_bytes + 1);
    for response in ["", oversized.as_str()] {
        assert_eq!(
            code(
                client
                    .finish_registration(&first, &ceremony, response)
                    .await
            ),
            Some(ErrorCode::InvalidInput)
        );
    }
    assert_eq!(
        code(
            client
                .finish_registration(&second, &ceremony, RESPONSE)
                .await
        ),
        Some(ErrorCode::InvalidCredentials),
        "a ceremony is bound to the session that started it"
    );
    assert_eq!(
        code(
            client
                .finish_registration(&first, &SecretString::new("not-a-ceremony"), RESPONSE)
                .await
        ),
        Some(ErrorCode::InvalidCredentials)
    );

    // None of the refusals consumed the ceremony of the genuine session.
    client
        .finish_registration(&first, &ceremony, RESPONSE)
        .await?;
    assert_eq!(client.labels(&first).await?, ["Key"]);
    Ok(())
}

#[tokio::test]
async fn the_passkey_limit_per_account_is_enforced() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig {
        max_passkeys_per_user: 1,
        ..AuthConfig::default()
    })?;
    let client = fixture.client();
    let session = client.enroll("limit@example.com").await?;

    assert_eq!(
        code(client.begin_registration(&session, "Second key").await),
        Some(ErrorCode::Conflict)
    );
    assert_eq!(client.labels(&session).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn passkey_login_needs_a_verified_account_with_a_passkey() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    client.register("unverified@example.com", false).await?;
    client.register("no-passkey@example.com", true).await?;

    for email in [
        "unverified@example.com",
        "no-passkey@example.com",
        "nobody@example.com",
    ] {
        assert_eq!(
            code(client.begin_login(email).await),
            Some(ErrorCode::InvalidCredentials),
            "{email} gets the same generic refusal"
        );
    }
    Ok(())
}

#[tokio::test]
async fn bad_assertions_are_refused_and_counted_per_ceremony() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    client.enroll("assert@example.com").await?;

    fixture.engine.set(Script::Misconfigured)?;
    let ceremony = client.begin_login("assert@example.com").await?;
    assert_eq!(
        code(client.finish_login(&ceremony).await),
        Some(ErrorCode::Misconfigured),
        "a provider fault is not reported as a wrong passkey"
    );

    for script in [
        Script::NotUserVerified,
        Script::UnknownCredential,
        Script::Reject,
    ] {
        fixture.engine.set(script)?;
        let ceremony = client.begin_login("assert@example.com").await?;
        assert_eq!(
            code(client.finish_login(&ceremony).await),
            Some(ErrorCode::InvalidCredentials),
            "{script:?}"
        );
    }

    fixture.engine.set(Script::Reject)?;
    let ceremony = client.begin_login("assert@example.com").await?;
    let allowed = AuthConfig::default().max_passkey_attempts;
    for attempt in 1..allowed {
        assert_eq!(
            code(client.finish_login(&ceremony).await),
            Some(ErrorCode::InvalidCredentials),
            "attempt {attempt}"
        );
    }
    assert_eq!(
        code(client.finish_login(&ceremony).await),
        Some(ErrorCode::RateLimited),
        "the last allowed failure locks the ceremony"
    );
    fixture.engine.set(Script::Honest)?;
    assert_eq!(
        code(client.finish_login(&ceremony).await),
        Some(ErrorCode::RateLimited),
        "a locked ceremony stays locked even for a valid assertion"
    );

    let fresh = client.begin_login("assert@example.com").await?;
    let session = client.finish_login(&fresh).await?;
    assert_eq!(
        session.session.authentication_method,
        AuthenticationMethod::Passkey
    );
    assert!(session.session.assurance().user_verified);
    Ok(())
}

#[tokio::test]
async fn unknown_expired_used_and_mismatched_ceremonies_are_refused() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    let session = client.enroll("ceremony@example.com").await?;

    assert_eq!(
        code(
            client
                .finish_login(&SecretString::new("not-a-ceremony"))
                .await
        ),
        Some(ErrorCode::InvalidCredentials)
    );
    let registration = client.begin_registration(&session, "Spare key").await?;
    assert_eq!(
        code(client.finish_login(&registration).await),
        Some(ErrorCode::InvalidCredentials),
        "a registration ceremony never signs anyone in"
    );

    let ceremony = client.begin_login("ceremony@example.com").await?;
    let signed_in = client.finish_login(&ceremony).await?;
    assert_eq!(signed_in.user.id, session.user.id);
    assert_eq!(
        code(client.finish_login(&ceremony).await),
        Some(ErrorCode::TokenReused),
        "a ceremony signs in once"
    );

    let stale = client.begin_login("ceremony@example.com").await?;
    fixture
        .clock
        .advance(AuthConfig::default().passkey_ceremony_ttl + Duration::seconds(1))?;
    assert_eq!(
        code(client.finish_login(&stale).await),
        Some(ErrorCode::TokenExpired)
    );
    Ok(())
}

#[tokio::test]
async fn ceremonies_pending_under_a_replaced_provider_are_a_misconfiguration()
-> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    let session = client.enroll("swap@example.com").await?;
    let registration = client.begin_registration(&session, "Spare key").await?;
    let login = client.begin_login("swap@example.com").await?;

    let replacement = sdk(
        &fixture.store,
        Arc::new(ScriptedWebAuthn::new("replacement-provider")),
        Arc::clone(&fixture.clock),
        AuthConfig::default(),
    )?;
    let replaced = Client {
        sdk: &replacement,
        realm_id: fixture.realm_id,
    };
    assert_eq!(
        code(
            replaced
                .finish_registration(&session, &registration, RESPONSE)
                .await
        ),
        Some(ErrorCode::Misconfigured)
    );
    assert_eq!(
        code(replaced.finish_login(&login).await),
        Some(ErrorCode::Misconfigured)
    );

    // The refusals neither consumed nor counted the pending ceremonies.
    client
        .finish_registration(&session, &registration, RESPONSE)
        .await?;
    client.finish_login(&login).await?;
    assert_eq!(client.labels(&session).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn only_the_owner_can_rename_a_passkey() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    let owner = client.enroll("rename@example.com").await?;
    client.register("intruder@example.com", true).await?;
    let intruder = client.sign_in("intruder@example.com").await?;
    let passkeys = fixture
        .sdk
        .passkeys()
        .ok_or_else(AuthError::storage_unavailable)?;
    let passkey_id = passkeys
        .list(fixture.realm_id, &access(&owner))
        .await?
        .first()
        .map(|passkey| passkey.id)
        .ok_or_else(AuthError::storage_unavailable)?;
    let request =
        |session: &Authentication, passkey_id: PasskeyId, label: &str| RenamePasskeyRequest {
            realm_id: fixture.realm_id,
            access_token: access(session),
            passkey_id,
            label: label.to_owned(),
        };

    assert_eq!(
        code(passkeys.rename(request(&owner, passkey_id, "  ")).await),
        Some(ErrorCode::InvalidInput)
    );
    assert!(
        !passkeys
            .rename(request(&intruder, passkey_id, "Mine now"))
            .await?,
        "another account cannot rename it"
    );
    assert!(
        !passkeys
            .rename(request(&owner, PasskeyId::new(), "Ghost"))
            .await?,
        "an unknown id renames nothing"
    );
    assert!(
        passkeys
            .rename(request(&owner, passkey_id, "  Work key  "))
            .await?
    );
    assert_eq!(client.labels(&owner).await?, ["Work key"]);
    Ok(())
}

#[tokio::test]
async fn a_password_session_cannot_claim_a_stronger_proof() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    client.register("claims@example.com", true).await?;
    let session = client.sign_in("claims@example.com").await?;

    for proof in [
        AuthenticatorManagementProof::CurrentPasskeySession,
        AuthenticatorManagementProof::CurrentMfaSession,
        AuthenticatorManagementProof::RecentSignIn {
            second_factor: None,
        },
    ] {
        let label = format!("{proof:?}");
        assert_eq!(
            code(client.begin_registration_with(&session, "Key", proof).await),
            Some(ErrorCode::PermissionDenied),
            "{label}"
        );
    }
    assert_eq!(
        code(
            client
                .begin_registration_with(
                    &session,
                    "Key",
                    AuthenticatorManagementProof::Password {
                        password: SecretString::new("not the account password"),
                        second_factor: None,
                    },
                )
                .await
        ),
        Some(ErrorCode::InvalidCredentials)
    );
    assert!(client.labels(&session).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_fresh_passkey_session_may_add_another_passkey() -> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    client.enroll("fresh@example.com").await?;
    let ceremony = client.begin_login("fresh@example.com").await?;
    let passkey_session = client.finish_login(&ceremony).await?;

    let second = client
        .begin_registration_with(
            &passkey_session,
            "Backup key",
            AuthenticatorManagementProof::CurrentPasskeySession,
        )
        .await?;
    client
        .finish_registration(&passkey_session, &second, RESPONSE)
        .await?;
    assert_eq!(client.labels(&passkey_session).await?.len(), 2);

    fixture
        .clock
        .advance(AuthConfig::default().passkey_management_max_age + Duration::seconds(1))?;
    assert_eq!(
        code(
            client
                .begin_registration_with(
                    &passkey_session,
                    "Third key",
                    AuthenticatorManagementProof::CurrentPasskeySession,
                )
                .await
        ),
        Some(ErrorCode::PermissionDenied),
        "the passkey session is no longer fresh"
    );
    Ok(())
}

fn password_proof(second_factor: Option<SecondFactorProof>) -> AuthenticatorManagementProof {
    AuthenticatorManagementProof::Password {
        password: SecretString::new(PASSWORD),
        second_factor,
    }
}

#[tokio::test]
async fn a_password_proof_carries_a_second_factor_exactly_when_one_is_enrolled()
-> Result<(), AuthError> {
    let fixture = Fixture::new(AuthConfig::default())?;
    let client = fixture.client();
    client.register("mfa-proof@example.com", true).await?;
    let session = client.sign_in("mfa-proof@example.com").await?;

    let without_factor = client
        .begin_registration_with(
            &session,
            "Key",
            password_proof(Some(SecondFactorProof::Totp(SecretString::new("123456")))),
        )
        .await;
    assert_eq!(
        code(without_factor),
        Some(ErrorCode::InvalidInput),
        "a second factor the account does not have is malformed input"
    );

    let mfa = fixture.sdk.mfa();
    let enrollment = mfa
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id: fixture.realm_id,
            access_token: access(&session),
            password: SecretString::new(PASSWORD),
            issuer: "SDK Auth Passkeys".to_owned(),
        })
        .await?;
    let seed = enrollment.base32_secret.expose_secret().to_owned();
    mfa.confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
        realm_id: fixture.realm_id,
        access_token: access(&session),
        enrollment_id: enrollment.id,
        code: SecretString::new(test_totp(&seed, fixture.clock.now().timestamp())?),
        trust_current_device: false,
    })
    .await?;

    assert_eq!(
        code(
            client
                .begin_registration_with(&session, "Key", password_proof(None))
                .await
        ),
        Some(ErrorCode::SecondFactorInvalid),
        "the password alone no longer proves an MFA account"
    );
    assert!(client.labels(&session).await?.is_empty());

    // A fresh time step, so the code is not a replay of the enrollment code.
    fixture.clock.advance(Duration::seconds(30))?;
    let fresh = test_totp(&seed, fixture.clock.now().timestamp())?;
    let ceremony = client
        .begin_registration_with(
            &session,
            "Key",
            password_proof(Some(SecondFactorProof::Totp(SecretString::new(fresh)))),
        )
        .await?;
    client
        .finish_registration(&session, &ceremony, RESPONSE)
        .await?;
    assert_eq!(client.labels(&session).await?, vec!["Key".to_owned()]);
    Ok(())
}
