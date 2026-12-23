//! Cross-adapter contract of sealed password hashes (ADR 0021): a stored hash
//! signs in only the account it was written for.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use std::sync::{Arc, Condvar, Mutex, PoisonError};

use chrono::{Duration, Utc};
use sdk_auth_core::{
    AtomicSecurityCounters, AuthService, AuthStore, ChangePasswordRequest, LoginOutcome,
    LoginRequest, PasswordSeal, RegisterRequest, RehashPassword, ResetPasswordRequest,
    RootKeyStore, check_root_keys, password_sealer,
};
use sdk_auth_crypto::{
    Generation, KeyState, OsTokenGenerator, PasswordEngine, RootKeyring, VaultKey, XChaCha20Vault,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_sqlite::SqliteAuthStore;
use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, SecretString, UserId};

const ANA: &str = "ana@example.test";
const BOB: &str = "bob@example.test";
const ANAS: &str = "Unlisted harbor lantern 58";
const BOBS: &str = "Another harbor lantern 59";
const CHANGED: &str = "Changed harbor lantern 60";
const RESET: &str = "Restored harbor lantern 61";
const FIRST: [u8; 32] = [0x42; 32];
const SECOND: [u8; 32] = [0x44; 32];
const INTEGRITY: &str = "sdk_auth_integrity_failures_total";

/// Where a password operation stops until the test, or another one, arrives.
#[derive(Default)]
struct Meeting {
    arrived: Mutex<u32>,
    changed: Condvar,
}

impl Meeting {
    fn arrive(&self) {
        *self.arrived.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.changed.notify_all();
    }

    fn wait_for(&self, count: u32) -> Result<(), AuthError> {
        let arrived = self.arrived.lock().unwrap_or_else(PoisonError::into_inner);
        let limit = std::time::Duration::from_secs(10);
        let waited = self
            .changed
            .wait_timeout_while(arrived, limit, |arrived| *arrived < count);
        let (_arrived, timeout) = waited.unwrap_or_else(PoisonError::into_inner);
        if timeout.timed_out() {
            return Err(AuthError::crypto_failure());
        }
        Ok(())
    }
}

/// Argon2 is not what these tests are about.
#[derive(Default)]
struct PlainEngine {
    /// Two parties have to be at the verification at the same time.
    at_verify: Option<Arc<Meeting>>,
    /// The same for the new hash.
    at_hash: Option<Arc<Meeting>>,
    rehash: bool,
}

impl PasswordEngine for PlainEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        if let Some(meeting) = &self.at_hash {
            meeting.arrive();
            meeting.wait_for(2)?;
        }
        Ok(format!("$plain${}", password.expose_secret()))
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        if let Some(meeting) = &self.at_verify {
            meeting.arrive();
            meeting.wait_for(2)?;
        }
        Ok(encoded == format!("$plain${}", password.expose_secret()))
    }

    fn fake_verify(&self, _password: &SecretString) -> Result<(), AuthError> {
        Ok(())
    }

    fn needs_rehash(&self, _encoded: &str) -> bool {
        self.rehash
    }
}

struct Host {
    service: AuthService,
    counters: Arc<AtomicSecurityCounters>,
}

impl Host {
    fn new<S: AuthStore + 'static>(
        store: &Arc<S>,
        keyring: Option<&RootKeyring>,
        seal: Option<PasswordSeal>,
    ) -> Result<Self, AuthError> {
        Self::with_engine(store, keyring, seal, PlainEngine::default())
    }

    fn with_engine<S: AuthStore + 'static>(
        store: &Arc<S>,
        keyring: Option<&RootKeyring>,
        seal: Option<PasswordSeal>,
        engine: PlainEngine,
    ) -> Result<Self, AuthError> {
        let counters = Arc::new(AtomicSecurityCounters::new());
        let vault_key = VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?;
        let mut builder = AuthService::builder()
            .store(store.clone())
            .password_engine(Arc::new(engine))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(Arc::new(XChaCha20Vault::new("test-v1", vec![vault_key])?))
            .security_signals(counters.clone());
        if let Some(sealer) = password_sealer(keyring, seal, Utc::now())? {
            builder = builder.password_sealer(sealer);
        }
        Ok(Self {
            service: builder.build()?,
            counters,
        })
    }

    async fn register(
        &self,
        realm_id: RealmId,
        email: &str,
        password: &str,
    ) -> Result<UserId, AuthError> {
        let registration = self
            .service
            .register(RegisterRequest {
                realm_id,
                email: email.to_owned(),
                password: SecretString::new(password),
                device: DeviceContext::default(),
            })
            .await?;
        let token = SecretString::new(registration.verification.token.expose_secret());
        self.service.verify_email(realm_id, &token).await?;
        Ok(registration.user.id)
    }

    /// Signs in and returns the access token.
    async fn login(
        &self,
        realm_id: RealmId,
        email: &str,
        password: &str,
    ) -> Result<SecretString, AuthError> {
        let outcome = self
            .service
            .login(LoginRequest {
                realm_id,
                email: email.to_owned(),
                password: SecretString::new(password),
                remember_me: false,
                device: DeviceContext::default(),
                trusted_device_token: None,
                device_token: None,
            })
            .await?;
        match outcome {
            LoginOutcome::Authenticated(session) => Ok(SecretString::new(
                session.tokens.access_token.expose_secret(),
            )),
            _ => Err(AuthError::storage_unavailable()),
        }
    }

    fn rejected_hashes(&self) -> u64 {
        let counters = self.counters.snapshot();
        let mut found = counters.iter().filter(|counter| counter.name == INTEGRITY);
        found.next().map_or(0, |counter| counter.value)
    }
}

fn generation(value: u16) -> Result<Generation, AuthError> {
    Generation::new(value).ok_or_else(AuthError::invalid_input)
}

/// Generations 1 and 2, with `active` sealing.
fn both(active: u16) -> Result<RootKeyring, AuthError> {
    RootKeyring::from_roots(
        [(generation(1)?, &FIRST[..]), (generation(2)?, &SECOND[..])],
        Some(generation(active)?),
        None,
    )
}

fn root(number: u16, state: KeyState) -> Result<RootKeyring, AuthError> {
    let material = if number == 1 { &FIRST } else { &SECOND };
    RootKeyring::from_root(material, generation(number)?, state)
}

fn legacy() -> Option<PasswordSeal> {
    Some(PasswordSeal::AcceptLegacy {
        until: Utc::now() + Duration::days(30),
    })
}

async fn stored(store: &impl AuthStore, realm: RealmId, user: UserId) -> Result<String, AuthError> {
    store
        .find_user_by_id(realm, user)
        .await?
        .and_then(|stored| stored.password_hash)
        .ok_or_else(AuthError::storage_unavailable)
}

/// What someone who writes to the database, and has no key, can do.
async fn overwrite(
    store: &impl AuthStore,
    realm_id: RealmId,
    user_id: UserId,
    hash: String,
) -> Result<(), AuthError> {
    let expected_password_hash = stored(store, realm_id, user_id).await?;
    let written = store
        .rehash_password(RehashPassword {
            realm_id,
            user_id,
            expected_password_hash,
            new_password_hash: hash,
            now: Utc::now(),
        })
        .await?;
    assert!(written);
    Ok(())
}

fn code<T>(result: &Result<T, AuthError>) -> Option<ErrorCode> {
    result.as_ref().err().map(AuthError::code)
}

pub async fn exercise_a_hash_belongs_to_its_account<S: AuthStore + RootKeyStore + 'static>(
    store: Arc<S>,
) -> Result<(), AuthError> {
    let realm = RealmId::new();
    let keyring = root(1, KeyState::Active)?;
    let host = Host::new(&store, Some(&keyring), Some(PasswordSeal::Require))?;
    let ana = host.register(realm, ANA, ANAS).await?;
    let bob = host.register(realm, BOB, BOBS).await?;
    let sealed = stored(store.as_ref(), realm, ana).await?;
    assert!(sealed.starts_with("sdk-seal/1:root:1:"), "{sealed}");
    let access = host.login(realm, ANA, ANAS).await?;
    host.login(realm, BOB, BOBS).await?;
    assert_eq!(host.rejected_hashes(), 0);

    // The hash of another account, and one written without the key.
    let bobs = stored(store.as_ref(), realm, bob).await?;
    let planted = [bobs, format!("$plain${BOBS}")];
    for (index, hash) in (1..).zip(planted) {
        overwrite(store.as_ref(), realm, ana, hash).await?;
        let taken = host.login(realm, ANA, BOBS).await;
        assert_eq!(code(&taken), Some(ErrorCode::InvalidCredentials));
        assert_eq!(host.rejected_hashes(), 2 * index - 1);
        // The current password of a session is checked the same way.
        let changed = host
            .service
            .change_password(ChangePasswordRequest {
                realm_id: realm,
                access_token: SecretString::new(access.expose_secret()),
                current_password: SecretString::new(BOBS),
                new_password: SecretString::new(CHANGED),
                second_factor: None,
            })
            .await;
        assert_eq!(code(&changed), Some(ErrorCode::InvalidCredentials));
        assert_eq!(host.rejected_hashes(), 2 * index);
    }
    overwrite(store.as_ref(), realm, ana, sealed).await?;
    host.login(realm, ANA, ANAS).await?;
    Ok(())
}

pub async fn exercise_legacy_hashes_are_sealed_at_login<S: AuthStore + RootKeyStore + 'static>(
    store: Arc<S>,
) -> Result<(), AuthError> {
    let realm = RealmId::new();
    let before = Host::new(&store, None, None)?;
    let ana = before.register(realm, ANA, ANAS).await?;
    let access = before.login(realm, ANA, ANAS).await?;
    let phc = stored(store.as_ref(), realm, ana).await?;
    assert_eq!(phc, format!("$plain${ANAS}"));
    let revision = async || {
        let found = store.find_password_user_by_email(realm, ANA).await?;
        Ok::<_, AuthError>(found.map(|found| found.revision))
    };
    let first = revision().await?;

    let keyring = root(1, KeyState::Active)?;
    let standby = root(1, KeyState::Standby)?;
    let require = Host::new(&store, Some(&keyring), Some(PasswordSeal::Require))?;
    let refused = require.login(realm, ANA, ANAS).await;
    assert_eq!(code(&refused), Some(ErrorCode::InvalidCredentials));
    let opening = Host::new(&store, Some(&keyring), None)?;
    opening.login(realm, ANA, ANAS).await?;
    assert_eq!(stored(store.as_ref(), realm, ana).await?, phc);

    // Two sign-ins that read the same hash: one stores the new form, both get
    // in, whether that is a new seal or a new hash.
    for rehash in [true, false] {
        let before = stored(store.as_ref(), realm, ana).await?;
        if before != phc {
            overwrite(store.as_ref(), realm, ana, phc.clone()).await?;
        }
        let engine = PlainEngine {
            at_verify: Some(Arc::default()),
            rehash,
            ..PlainEngine::default()
        };
        let host = Host::with_engine(&store, Some(&keyring), legacy(), engine)?;
        let host = Arc::new(host);
        let sign_in = || {
            let (host, runtime) = (host.clone(), tokio::runtime::Handle::current());
            tokio::task::spawn_blocking(move || {
                runtime.block_on(async { host.login(realm, ANA, ANAS).await.map(drop) })
            })
        };
        let (one, other) = tokio::join!(sign_in(), sign_in());
        one.map_err(|_| AuthError::storage_unavailable())??;
        other.map_err(|_| AuthError::storage_unavailable())??;
    }
    let sealed = stored(store.as_ref(), realm, ana).await?;
    assert!(sealed.starts_with("sdk-seal/1:root:1:"), "{sealed}");

    // The password did not change: no revision, and the session still serves.
    assert_eq!(revision().await?, first);
    require.service.validate_access(realm, &access).await?;
    require.login(realm, ANA, ANAS).await?;
    // One that does not seal takes no seal away, not even for a new hash.
    let engine = PlainEngine {
        rehash: true,
        ..PlainEngine::default()
    };
    Host::with_engine(&store, Some(&keyring), None, engine)?
        .login(realm, ANA, ANAS)
        .await?;
    Host::new(&store, Some(&standby), None)?
        .login(realm, ANA, ANAS)
        .await?;
    assert_eq!(stored(store.as_ref(), realm, ana).await?, sealed);
    // Without the key the hash proves nothing.
    let refused = before.login(realm, ANA, ANAS).await;
    assert_eq!(code(&refused), Some(ErrorCode::InvalidCredentials));
    assert_eq!(before.rejected_hashes(), 1);
    Ok(())
}

pub async fn exercise_sealed_passwords_follow_the_key<S: AuthStore + RootKeyStore + 'static>(
    store: Arc<S>,
) -> Result<(), AuthError> {
    let (realm, now) = (RealmId::new(), Utc::now());
    let first = root(1, KeyState::Active)?;
    check_root_keys(store.as_ref(), Some(&first), now).await?;
    let plain = Host::new(&store, None, None)?;
    let host = Host::new(&store, Some(&first), legacy())?;
    let ana = host.register(realm, ANA, ANAS).await?;
    let bob = plain.register(realm, BOB, BOBS).await?;

    // A change seals what it writes, also when the old password got a new seal
    // after it was proven.
    let access_token = host.login(realm, ANA, ANAS).await?;
    overwrite(store.as_ref(), realm, ana, format!("$plain${ANAS}")).await?;
    let meeting = Arc::new(Meeting::default());
    let engine = PlainEngine {
        at_hash: Some(meeting.clone()),
        ..PlainEngine::default()
    };
    let changing = Host::with_engine(&store, Some(&first), legacy(), engine)?;
    let runtime = tokio::runtime::Handle::current();
    let change = tokio::task::spawn_blocking(move || {
        runtime.block_on(changing.service.change_password(ChangePasswordRequest {
            realm_id: realm,
            access_token,
            current_password: SecretString::new(ANAS),
            new_password: SecretString::new(CHANGED),
            second_factor: None,
        }))
    });
    let proven = meeting.clone();
    tokio::task::spawn_blocking(move || proven.wait_for(1))
        .await
        .map_err(|_| AuthError::storage_unavailable())??;
    assert_eq!(host.service.reseal_passwords(realm).await?.moved, 2);
    meeting.arrive();
    change
        .await
        .map_err(|_| AuthError::storage_unavailable())??;
    host.login(realm, ANA, CHANGED).await?;
    let link = host
        .service
        .request_password_reset(realm, ANA.to_owned())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    host.service
        .reset_password(ResetPasswordRequest {
            realm_id: realm,
            reset_token: SecretString::new(link.token.expose_secret()),
            new_password: SecretString::new(RESET),
            device: DeviceContext::default(),
        })
        .await?;
    host.login(realm, ANA, RESET).await?;
    let sealed = stored(store.as_ref(), realm, ana).await?;
    assert!(sealed.starts_with("sdk-seal/1:root:1:"), "{sealed}");

    // The key cannot leave while a password is under it.
    let second = root(2, KeyState::Active)?;
    for missing in [Some(&second), None] {
        let checked = check_root_keys(store.as_ref(), missing, now).await;
        assert_eq!(code(&checked), Some(ErrorCode::Misconfigured));
    }
    assert_eq!(
        plain.service.reseal_passwords(realm).await?,
        Default::default()
    );
    // A service that does not seal cannot tell the operator that all is done.
    let idle = Host::new(&store, Some(&both(2)?), None)?;
    let standby = Host::new(&store, Some(&root(1, KeyState::Standby)?), None)?;
    for host in [&idle, &standby] {
        let refused = host.service.reseal_passwords(realm).await;
        assert_eq!(code(&refused), Some(ErrorCode::Misconfigured));
    }
    let host = Host::new(&store, Some(&both(2)?), legacy())?;
    check_root_keys(store.as_ref(), Some(&both(2)?), now).await?;
    assert_eq!(host.service.reseal_passwords(realm).await?.moved, 2);
    assert_eq!(
        host.service.reseal_passwords(realm).await?,
        Default::default()
    );
    assert_eq!(
        idle.service.reseal_passwords(realm).await?,
        Default::default()
    );
    for user in [ana, bob] {
        let sealed = stored(store.as_ref(), realm, user).await?;
        assert!(sealed.starts_with("sdk-seal/1:root:2:"), "{sealed}");
    }
    check_root_keys(store.as_ref(), Some(&second), now).await?;
    let host = Host::new(&store, Some(&second), Some(PasswordSeal::Require))?;
    host.login(realm, ANA, RESET).await?;
    host.login(realm, BOB, BOBS).await?;

    // What does not open is reported, and does not stop the others.
    let anas = stored(store.as_ref(), realm, ana).await?;
    overwrite(store.as_ref(), realm, bob, format!("$plain${BOBS}")).await?;
    let left = host.service.reseal_passwords(realm).await?;
    assert_eq!((left.moved, left.unopened, left.unsealed), (0, 0, 1));
    let third = both(1)?;
    let back = Host::new(&store, Some(&third), legacy())?;
    overwrite(store.as_ref(), realm, bob, anas.clone()).await?;
    let left = back.service.reseal_passwords(realm).await?;
    assert_eq!((left.moved, left.unopened, left.unsealed), (1, 1, 0));
    overwrite(store.as_ref(), realm, bob, String::new()).await?;
    let left = back.service.reseal_passwords(realm).await?;
    assert_eq!((left.moved, left.unopened, left.unsealed), (0, 1, 0));

    // The pages follow the ids, and leave no account out.
    let all = store.password_hashes(realm, None, 10).await?;
    let mut one_by_one = store.password_hashes(realm, None, 1).await?;
    let after = one_by_one.first().map(|(user, _)| *user);
    one_by_one.extend(store.password_hashes(realm, after, 1).await?);
    assert!(all.len() == 2 && all == one_by_one);
    let last = all.last().map(|(user, _)| *user);
    assert!(store.password_hashes(realm, last, 10).await?.is_empty());
    assert!(
        store
            .password_hashes(RealmId::new(), None, 10)
            .await?
            .is_empty()
    );
    Ok(())
}

macro_rules! password_seal_tests {
    ($($name:ident => $exercise:ident),* $(,)?) => {
        $(
            mod $name {
                use super::*;

                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn memory() -> Result<(), AuthError> {
                    $exercise(Arc::new(MemoryAuthStore::new())).await
                }

                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn sqlite() -> Result<(), AuthError> {
                    $exercise(Arc::new(SqliteAuthStore::in_memory()?)).await
                }
            }
        )*
    };
}

password_seal_tests! {
    owner => exercise_a_hash_belongs_to_its_account,
    legacy_hashes => exercise_legacy_hashes_are_sealed_at_login,
    rotation => exercise_sealed_passwords_follow_the_key,
}

#[test]
fn accept_legacy_ends() -> Result<(), AuthError> {
    let now = Utc::now();
    let keyring = root(1, KeyState::Active)?;
    let ends = |until| {
        let seal = Some(PasswordSeal::AcceptLegacy { until });
        password_sealer(Some(&keyring), seal, now).is_ok()
    };
    assert!(ends(now + Duration::days(90)));
    assert!(!ends(now + Duration::days(91)));
    assert!(!ends(now));
    // Nothing to seal with.
    let require = Some(PasswordSeal::Require);
    let standby = root(1, KeyState::Standby)?;
    assert!(password_sealer(Some(&standby), require, now).is_err());
    assert!(password_sealer(None, require, now).is_err());
    assert!(password_sealer(None, None, now)?.is_none());

    let until = Some("2027-01-01T00:00:00Z");
    assert_eq!(PasswordSeal::parse(Some("require"), None)?, require);
    assert_eq!(PasswordSeal::parse(None, None)?, None);
    assert!(matches!(
        PasswordSeal::parse(Some("accept-legacy"), until)?,
        Some(PasswordSeal::AcceptLegacy { .. })
    ));
    for (mode, until) in [
        (Some("accept-legacy"), None),
        (Some("accept-legacy"), Some("2027-01-01")),
        (Some("require"), until),
        (Some("on"), None),
        (None, until),
    ] {
        let read = PasswordSeal::parse(mode, until);
        assert_eq!(code(&read), Some(ErrorCode::Misconfigured), "{mode:?}");
    }
    Ok(())
}
