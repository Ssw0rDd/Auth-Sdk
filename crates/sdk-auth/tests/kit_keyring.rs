//! `AuthKitBuilder::keyring`: adopting a root key over a vault key that is
//! already in use, a root on standby, and the email-code pepper.
#![cfg(feature = "memory")]

use std::cell::RefCell;
use std::io::Write;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};

use sdk_auth::chrono::{DateTime, Utc};
use sdk_auth::crypto::VaultKey;
use sdk_auth::keys::{Generation, KeyState, Purpose, RootKeyring};
use sdk_auth::memory::MemoryAuthStore;
use sdk_auth::prelude::*;
use sdk_auth::{BeginTotpEnrollmentRequest, Clock, ConfirmTotpEnrollmentRequest};
use tracing_subscriber::util::SubscriberInitExt as _;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PASSWORD: &str = "a long and unique passphrase 42";

struct TestClock(AtomicI64);

impl TestClock {
    fn next_step(&self) {
        self.0.fetch_add(30, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.0.load(Ordering::SeqCst), 0).unwrap_or_default()
    }
}

/// One deployment: the store and the clock outlive each configuration.
struct Site {
    store: Arc<MemoryAuthStore>,
    clock: Arc<TestClock>,
    realm: RealmId,
}

impl Site {
    fn new() -> Self {
        Self {
            store: sdk_auth::storage::memory(),
            clock: Arc::new(TestClock(AtomicI64::new(1_800_000_000))),
            realm: RealmId::new(),
        }
    }

    async fn start(&self, builder: AuthKitBuilder) -> Result<AuthKit, AuthError> {
        builder
            .store(Arc::clone(&self.store))
            .clock(Arc::clone(&self.clock) as _)
            .breach_check_off()
            .build()
            .await
    }

    /// Registers `email` with a TOTP factor sealed by `kit`; its seed.
    async fn enroll(&self, kit: &AuthKit, email: &str) -> TestResult<String> {
        let registration = kit
            .identity()
            .register(RegisterRequest {
                realm_id: self.realm,
                email: email.to_owned(),
                password: SecretString::new(PASSWORD),
                device: DeviceContext::default(),
            })
            .await?;
        let token = SecretString::new(registration.verification.token.expose_secret());
        kit.identity().verify_email(self.realm, &token).await?;
        let LoginOutcome::Authenticated(session) = self.password(kit, email).await? else {
            return Err("a second factor before enrolling one".into());
        };
        let access = || SecretString::new(session.tokens.access_token.expose_secret());
        let enrollment = kit
            .mfa()
            .begin_totp_enrollment(BeginTotpEnrollmentRequest {
                realm_id: self.realm,
                access_token: access(),
                password: SecretString::new(PASSWORD),
                issuer: "Example".to_owned(),
            })
            .await?;
        let seed = enrollment.base32_secret.expose_secret().to_owned();
        kit.mfa()
            .confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
                realm_id: self.realm,
                access_token: access(),
                enrollment_id: enrollment.id,
                code: self.code(&seed)?,
                trust_current_device: false,
            })
            .await?;
        Ok(seed)
    }

    async fn password(&self, kit: &AuthKit, email: &str) -> Result<LoginOutcome, AuthError> {
        kit.authentication()
            .login(LoginRequest {
                realm_id: self.realm,
                email: email.to_owned(),
                password: SecretString::new(PASSWORD),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await
    }

    /// Signs in with both factors, which opens the sealed seed.
    async fn sign_in(&self, kit: &AuthKit, email: &str, seed: &str) -> TestResult {
        let LoginOutcome::SecondFactorRequired(challenge) = self.password(kit, email).await? else {
            return Err("no second factor".into());
        };
        kit.authentication()
            .complete_login(CompleteLoginRequest {
                realm_id: self.realm,
                challenge_token: SecretString::new(challenge.token.expose_secret()),
                proof: SecondFactorProof::Totp(self.code(seed)?),
                trust_device: false,
            })
            .await?;
        Ok(())
    }

    /// The RFC 6238 code of the next time step, so no code is used twice.
    fn code(&self, seed: &str) -> TestResult<SecretString> {
        use hmac::{Hmac, KeyInit as _, Mac as _};
        self.clock.next_step();
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&base32(seed)?)?;
        mac.update(&(self.clock.now().timestamp() / 30).to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let at = usize::from(digest[19] & 0x0f);
        let window = u32::from_be_bytes(digest[at..at + 4].try_into()?) & 0x7fff_ffff;
        Ok(SecretString::new(format!("{:06}", window % 1_000_000)))
    }
}

fn base32(text: &str) -> TestResult<Vec<u8>> {
    let (mut bits, mut count, mut bytes) = (0_u32, 0, Vec::new());
    for symbol in text.bytes() {
        let value = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .iter()
            .position(|known| *known == symbol)
            .ok_or("not base32")?;
        bits = (bits << 5) | u32::try_from(value)?;
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from((bits >> count) & 0xff)?);
            bits &= (1 << count) - 1;
        }
    }
    Ok(bytes)
}

/// The key in use before the root. Its id looks like a generation, and is not.
fn legacy() -> Result<VaultKey, AuthError> {
    VaultKey::new("r1", SecretBytes::new(vec![0x5a; 32]))
}

fn root(state: KeyState) -> TestResult<Arc<RootKeyring>> {
    let first = Generation::new(1).ok_or("generation 1")?;
    Ok(Arc::new(RootKeyring::from_root(&[0x42; 32], first, state)?))
}

fn message<T>(result: Result<T, AuthError>) -> Option<String> {
    result.err().map(|error| error.message().to_owned())
}

#[tokio::test]
async fn a_root_takes_over_a_vault_key_in_use() -> TestResult {
    let site = Site::new();
    let before = site.start(AuthKit::builder().vault_key(legacy()?)).await?;
    let old = site.enroll(&before, "old@example.com").await?;

    // On standby the root seals nothing, so going back needs nothing.
    let standby = site
        .start(
            AuthKit::builder()
                .vault_key(legacy()?)
                .keyring(root(KeyState::Standby)?),
        )
        .await?;
    site.sign_in(&standby, "old@example.com", &old).await?;
    let waiting = site.enroll(&standby, "waiting@example.com").await?;
    site.sign_in(&before, "waiting@example.com", &waiting)
        .await?;

    // Active, in either call order: the old key opens and the root seals.
    let keyring = root(KeyState::Active)?;
    let active = site
        .start(
            AuthKit::builder()
                .keyring(Arc::clone(&keyring))
                .vault_key(legacy()?),
        )
        .await?;
    let derived_at_start = keyring.derivations();
    site.sign_in(&active, "old@example.com", &old).await?;
    let new = site.enroll(&active, "new@example.com").await?;
    assert!(
        site.sign_in(&before, "new@example.com", &new)
            .await
            .is_err(),
        "a kit without the root opened what the root sealed"
    );
    // An instance still on standby reads what the active one sealed.
    site.sign_in(&standby, "new@example.com", &new).await?;

    // The rewrap moves the two older factors, and then the root is enough.
    assert_eq!(active.mfa().rewrap_mfa_secrets(site.realm, 10).await?, 2);
    assert_eq!(active.mfa().rewrap_mfa_secrets(site.realm, 10).await?, 0);
    assert_eq!(
        keyring.derivations(),
        derived_at_start,
        "a request derived a key"
    );
    let alone = site
        .start(AuthKit::builder().keyring(root(KeyState::Active)?))
        .await?;
    // The key derived for the vault, and no other, is what sealed them.
    let (_, derived) = keyring.vault_keys(Purpose::Vault)?;
    let by_hand = derived
        .into_iter()
        .fold(AuthKit::builder().vault_key(legacy()?), |kit, key| {
            kit.retired_vault_key(key)
        });
    let by_hand = site.start(by_hand).await?;
    for (email, seed) in [
        ("old@example.com", &old),
        ("waiting@example.com", &waiting),
        ("new@example.com", &new),
    ] {
        site.sign_in(&alone, email, seed).await?;
        site.sign_in(&by_hand, email, seed).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_key_equal_to_the_root_is_refused() -> TestResult {
    let same = || VaultKey::new("auth-v1", SecretBytes::new(vec![0x42; 32]));
    let builder = || -> TestResult<AuthKitBuilder> {
        Ok(AuthKit::builder().keyring(root(KeyState::Active)?))
    };
    let mut refused = vec![
        builder()?.vault_key(same()?),
        builder()?.retired_vault_key(same()?),
    ];
    #[cfg(feature = "email-otp")]
    refused.push(builder()?.email_otp_key(SecretBytes::new(vec![0x42; 32])));
    for kit in refused.drain(..) {
        assert_eq!(
            message(Site::new().start(kit).await).as_deref(),
            Some("every key must differ from the root keys")
        );
    }
    Ok(())
}

/// The same adoption through the environment, with a legacy id that looks
/// like a generation.
#[tokio::test]
async fn the_environment_adopts_a_root_the_same_way() -> TestResult {
    use base64::Engine as _;
    let base64 = |byte: u8| base64::engine::general_purpose::STANDARD.encode([byte; 32]);
    let legacy = [
        ("SDK_AUTH_VAULT_KEY_B64", base64(0x5a)),
        ("SDK_AUTH_VAULT_KEY_ID", "r1".to_owned()),
    ];
    let root = |state: &str| {
        [
            ("SDK_AUTH_ROOT_KEY_B64", base64(0x42)),
            ("SDK_AUTH_ROOT_KEY_GENERATION", "1".to_owned()),
            ("SDK_AUTH_ROOT_KEY_STATE", state.to_owned()),
        ]
    };
    let site = Site::new();
    let start = async |pairs: Vec<(&str, String)>| {
        let mut env: std::collections::HashMap<String, String> = pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        env.insert("SDK_AUTH_STORE".to_owned(), "memory".to_owned());
        site.start(AuthKitBuilder::from_env_source(&env).await?)
            .await
    };
    let before = start(legacy.to_vec()).await?;
    let old = site.enroll(&before, "old@example.com").await?;

    let standby = start([legacy.to_vec(), root("standby").to_vec()].concat()).await?;
    site.sign_in(&standby, "old@example.com", &old).await?;
    let waiting = site.enroll(&standby, "waiting@example.com").await?;
    site.sign_in(&before, "waiting@example.com", &waiting)
        .await?;

    let active = start([legacy.to_vec(), root("active").to_vec()].concat()).await?;
    site.sign_in(&active, "old@example.com", &old).await?;
    let new = site.enroll(&active, "new@example.com").await?;
    site.sign_in(&standby, "new@example.com", &new).await?;
    assert_eq!(active.mfa().rewrap_mfa_secrets(site.realm, 10).await?, 2);
    let alone = start(root("active").to_vec()).await?;
    for (email, seed) in [
        ("old@example.com", &old),
        ("waiting@example.com", &waiting),
        ("new@example.com", &new),
    ] {
        site.sign_in(&alone, email, seed).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_root_on_standby_does_not_replace_the_vault_key() -> TestResult {
    let site = Site::new();
    assert_eq!(
        message(
            site.start(AuthKit::builder().keyring(root(KeyState::Standby)?))
                .await
        )
        .as_deref(),
        Some("a vault key is required")
    );
    Ok(())
}

thread_local! {
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct ThreadLog;

impl Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOGGED.with(|logged| logged.borrow_mut().extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn the_published_test_keyring_is_announced() -> TestResult {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    assert!(INSTALLED.get_or_init(|| {
        tracing_subscriber::fmt()
            .with_writer(|| ThreadLog)
            .with_ansi(false)
            .finish()
            .try_init()
            .is_ok()
    }));
    let site = Site::new();
    let warnings = || {
        LOGGED.with(|logged| {
            String::from_utf8_lossy(&logged.borrow())
                .matches("published test keys")
                .count()
        })
    };
    site.start(AuthKit::builder().keyring(root(KeyState::Active)?))
        .await?;
    assert_eq!(warnings(), 0);
    let published = RootKeyring::published_test_keyring(Generation::new(1), None)?;
    // A database of its own: the first one knows generation 1 by another key.
    let site = Site::new();
    site.start(AuthKit::builder().keyring(Arc::new(published)))
        .await?;
    assert_eq!(warnings(), 1);
    Ok(())
}

#[cfg(feature = "email-otp")]
mod email_otp {
    use sdk_auth::keys::Purpose;
    use sdk_auth::{CompleteEmailOtpRequest, RequestEmailOtpRequest};

    use super::*;

    const EMAIL: &str = "code@example.com";

    impl Site {
        async fn request_code(&self, kit: &AuthKit) -> TestResult<SecretString> {
            let outcome = kit
                .authentication()
                .request_email_otp(RequestEmailOtpRequest {
                    realm_id: self.realm,
                    email: EMAIL.to_owned(),
                    network_hash: None,
                    device_hash: None,
                })
                .await?;
            Ok(outcome.delivery.ok_or("no code was sent")?.code)
        }

        async fn use_code(&self, kit: &AuthKit, code: SecretString) -> Result<(), AuthError> {
            kit.authentication()
                .complete_email_otp(CompleteEmailOtpRequest {
                    realm_id: self.realm,
                    email: EMAIL.to_owned(),
                    code,
                    remember_me: false,
                    device: DeviceContext::default(),
                })
                .await
                .map(|_| ())
        }
    }

    fn builder() -> AuthKitBuilder {
        AuthKit::builder().email_otp(EmailOtpMode::SignInOrSignUp)
    }

    #[tokio::test]
    async fn the_pepper_comes_from_the_root_unless_one_was_given() -> TestResult {
        let site = Site::new();
        let keyring = root(KeyState::Active)?;
        let derived = site.start(builder().keyring(Arc::clone(&keyring))).await?;
        // The same pepper given by hand reads the code: it is that subkey.
        let subkey = keyring
            .active_subkey(Purpose::EmailOtp)?
            .ok_or("no subkey")?;
        let by_hand = site
            .start(builder().vault_key(legacy()?).email_otp_key(subkey))
            .await?;
        let code = site.request_code(&derived).await?;
        site.use_code(&by_hand, code).await?;

        // A pepper given by hand wins over the root: codes already sent stay
        // valid when the root is turned on.
        let pepper = || SecretBytes::new(vec![0x33; 32]);
        let before = site
            .start(builder().vault_key(legacy()?).email_otp_key(pepper()))
            .await?;
        let after = site
            .start(builder().keyring(keyring).email_otp_key(pepper()))
            .await?;
        site.clock.0.fetch_add(3_600, Ordering::SeqCst);
        let code = site.request_code(&before).await?;
        site.use_code(&after, code).await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_root_on_standby_gives_no_pepper() -> TestResult {
        let site = Site::new();
        let standby = builder()
            .vault_key(legacy()?)
            .keyring(root(KeyState::Standby)?);
        assert_eq!(
            message(site.start(standby).await).as_deref(),
            Some("email OTP requires a 32-byte key")
        );
        Ok(())
    }
}
