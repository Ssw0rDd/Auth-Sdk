//! Latency harness for the authentication hot paths.
//!
//! ```sh
//! cargo run --release -p sdk-auth --example load --features sqlite,postgres,tokio -- sqlite 32 20
//! SDK_AUTH_TEST_POSTGRES_URL=postgres://... \
//!   cargo run --release -p sdk-auth --example load --features postgres,tokio -- postgres 32 20
//! ```
//!
//! Arguments: `<memory|sqlite|postgres> [concurrent tasks] [rounds] [mix]`.
//! Every task owns one account and one session. With the default mix `all`,
//! each round runs ten `validate_access` calls and one refresh, and every
//! tenth round adds a full password login (Argon2 dominates that number by
//! design).
//!
//! The mixes `validate`, `refresh` and `login` run one call of that kind per
//! round, and `setup` only signs each account up and in. With
//! `pg_stat_statements` reset before each run, the difference between a mix
//! and `setup` divided by `tasks * rounds` is the statement count of one
//! call (`docs/QUALITY_GATES.md`).
//!
//! The PostgreSQL mode migrates and writes test accounts into the database
//! named by `SDK_AUTH_TEST_POSTGRES_URL`. Never point it at production. For the
//! local test service without TLS, also set
//! `SDK_AUTH_LOAD_INSECURE_LOCALHOST=1` (accepted for loopback hosts only).

use std::sync::Arc;
use std::time::{Duration, Instant};

use sdk_auth::prelude::*;

const PASSWORD: &str = "load harness passphrase 0042";

#[derive(Default)]
struct Samples {
    validate: Vec<Duration>,
    refresh: Vec<Duration>,
    login: Vec<Duration>,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), AuthError> {
    let mut args = std::env::args().skip(1);
    let store = args.next().unwrap_or_else(|| "memory".to_owned());
    let tasks = parse(args.next(), 16)?;
    let rounds = parse(args.next(), 20)?;
    let mix = Mix::parse(args.next())?;

    let (auth, cleanup) = kit(&store).await?;
    let auth = Arc::new(auth);
    let realm = RealmId::new();

    let started = Instant::now();
    let mut handles = Vec::with_capacity(tasks);
    for index in 0..tasks {
        let auth = Arc::clone(&auth);
        handles.push(tokio::spawn(async move {
            run_task(&auth, realm, index, rounds, mix).await
        }));
    }
    let mut samples = Samples::default();
    for handle in handles {
        let task = handle
            .await
            .map_err(|_| AuthError::storage_unavailable())??;
        samples.validate.extend(task.validate);
        samples.refresh.extend(task.refresh);
        samples.login.extend(task.login);
    }
    let wall = started.elapsed();

    println!("store={store} tasks={tasks} rounds={rounds} mix={mix:?} wall={wall:.2?}");
    println!(
        "{:<16} {:>8} {:>10} {:>10} {:>10} {:>10}",
        "operation", "count", "p50", "p95", "p99", "max"
    );
    report("validate_access", samples.validate);
    report("refresh", samples.refresh);
    report("login", samples.login);

    drop(auth);
    cleanup();
    Ok(())
}

/// Which calls each round makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mix {
    All,
    Validate,
    Refresh,
    Login,
    Setup,
}

impl Mix {
    fn parse(value: Option<String>) -> Result<Self, AuthError> {
        match value.as_deref() {
            None | Some("all") => Ok(Self::All),
            Some("validate") => Ok(Self::Validate),
            Some("refresh") => Ok(Self::Refresh),
            Some("login") => Ok(Self::Login),
            Some("setup") => Ok(Self::Setup),
            Some(_) => Err(AuthError::new(
                ErrorCode::InvalidInput,
                "mix must be all, validate, refresh, login or setup",
                false,
            )),
        }
    }
}

async fn run_task(
    auth: &AuthKit,
    realm: RealmId,
    index: usize,
    rounds: usize,
    mix: Mix,
) -> Result<Samples, AuthError> {
    let email = format!("load-{index}@example.com");
    let registration = auth
        .identity()
        .register(RegisterRequest {
            realm_id: realm,
            email: email.clone(),
            password: SecretString::new(PASSWORD),
            device: Default::default(),
        })
        .await?;
    let token = SecretString::new(registration.verification.token.expose_secret());
    auth.identity().verify_email(realm, &token).await?;

    let mut samples = Samples::default();
    let mut session = login(auth, realm, &email, &mut samples).await?;
    samples.login.clear();
    match mix {
        Mix::All => {}
        Mix::Setup => return Ok(samples),
        Mix::Validate => {
            let access = SecretString::new(session.tokens.access_token.expose_secret());
            for _ in 0..rounds {
                let started = Instant::now();
                auth.authentication()
                    .validate_access(realm, &access)
                    .await?;
                samples.validate.push(started.elapsed());
            }
            return Ok(samples);
        }
        Mix::Refresh => {
            for _ in 0..rounds {
                let refresh_token = SecretString::new(session.tokens.refresh_token.expose_secret());
                let started = Instant::now();
                session = auth
                    .authentication()
                    .refresh(RefreshRequest {
                        realm_id: realm,
                        refresh_token,
                    })
                    .await?;
                samples.refresh.push(started.elapsed());
            }
            return Ok(samples);
        }
        Mix::Login => {
            for _ in 0..rounds {
                login(auth, realm, &email, &mut samples).await?;
            }
            return Ok(samples);
        }
    }
    for round in 0..rounds {
        let access = SecretString::new(session.tokens.access_token.expose_secret());
        for _ in 0..10 {
            let started = Instant::now();
            auth.authentication()
                .validate_access(realm, &access)
                .await?;
            samples.validate.push(started.elapsed());
        }
        let refresh_token = SecretString::new(session.tokens.refresh_token.expose_secret());
        let started = Instant::now();
        session = auth
            .authentication()
            .refresh(RefreshRequest {
                realm_id: realm,
                refresh_token,
            })
            .await?;
        samples.refresh.push(started.elapsed());
        if round % 10 == 9 {
            login(auth, realm, &email, &mut samples).await?;
        }
    }
    Ok(samples)
}

async fn login(
    auth: &AuthKit,
    realm: RealmId,
    email: &str,
    samples: &mut Samples,
) -> Result<Authentication, AuthError> {
    let started = Instant::now();
    let outcome = auth
        .authentication()
        .login(LoginRequest {
            realm_id: realm,
            email: email.to_owned(),
            password: SecretString::new(PASSWORD),
            remember_me: false,
            device: DeviceContext::default(),
            trusted_device_token: None,
            device_token: None,
        })
        .await?;
    samples.login.push(started.elapsed());
    match outcome {
        LoginOutcome::Authenticated(authentication) => Ok(*authentication),
        _ => Err(AuthError::new(
            ErrorCode::Misconfigured,
            "load accounts must not have a second factor",
            false,
        )),
    }
}

type Cleanup = Box<dyn FnOnce()>;

async fn kit(store: &str) -> Result<(AuthKit, Cleanup), AuthError> {
    // The harness measures hashing and storage: a Pwned Passwords lookup per
    // sign-up would add the network to every number.
    let builder = AuthKit::builder().breach_check_off().ephemeral_dev_keys();
    let (builder, cleanup): (AuthKitBuilder, Cleanup) = match store {
        "memory" => (builder.store(sdk_auth::storage::memory()), Box::new(|| {})),
        #[cfg(feature = "sqlite")]
        "sqlite" => {
            let path = std::env::temp_dir().join(format!("sdk-auth-load-{}.db", RealmId::new()));
            let store = sdk_auth::storage::sqlite(&path)?;
            (
                builder.store(store),
                Box::new(move || {
                    for suffix in ["", "-wal", "-shm"] {
                        let mut file = path.clone().into_os_string();
                        file.push(suffix);
                        let _ = std::fs::remove_file(file);
                    }
                }),
            )
        }
        #[cfg(feature = "postgres")]
        "postgres" => {
            let url = std::env::var("SDK_AUTH_TEST_POSTGRES_URL").map_err(|_| {
                AuthError::new(
                    ErrorCode::Misconfigured,
                    "set SDK_AUTH_TEST_POSTGRES_URL to a disposable database",
                    false,
                )
            })?;
            // Plain TCP is accepted only for a loopback server (the local
            // test service); anything else still requires verify-full TLS.
            let config = || {
                let mut config = sdk_auth::postgres::PostgresConfig::new(SecretString::new(&url));
                config.allow_insecure_localhost =
                    std::env::var("SDK_AUTH_LOAD_INSECURE_LOCALHOST").is_ok_and(|flag| flag == "1");
                config
            };
            sdk_auth::postgres::PostgresMigrator::migrate(&config()).await?;
            let store = sdk_auth::postgres::PostgresAuthStore::connect(config()).await?;
            (builder.store(Arc::new(store)), Box::new(|| {}))
        }
        _ => {
            return Err(AuthError::new(
                ErrorCode::InvalidInput,
                "store must be memory, sqlite or postgres (enable its feature)",
                false,
            ));
        }
    };
    Ok((builder.build().await?, cleanup))
}

fn parse(value: Option<String>, default: usize) -> Result<usize, AuthError> {
    match value {
        None => Ok(default),
        Some(value) => value
            .parse()
            .ok()
            .filter(|parsed| *parsed > 0)
            .ok_or_else(|| {
                AuthError::new(ErrorCode::InvalidInput, "expected a positive number", false)
            }),
    }
}

fn report(name: &str, mut samples: Vec<Duration>) {
    if samples.is_empty() {
        return;
    }
    samples.sort_unstable();
    let at = |quantile: f64| {
        let index = ((samples.len() as f64 - 1.0) * quantile).round() as usize;
        samples[index.min(samples.len() - 1)]
    };
    println!(
        "{:<16} {:>8} {:>10.2?} {:>10.2?} {:>10.2?} {:>10.2?}",
        name,
        samples.len(),
        at(0.50),
        at(0.95),
        at(0.99),
        samples[samples.len() - 1]
    );
}
