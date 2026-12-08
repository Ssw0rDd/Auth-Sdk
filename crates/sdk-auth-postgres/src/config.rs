use std::{fmt, net::IpAddr, str::FromStr as _, time::Duration};

use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::SecretString;
use sqlx::{
    ConnectOptions as _, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use url::Url;

/// Bounded PostgreSQL pool and session timeout policy.
#[derive(Debug, Clone)]
pub struct PostgresPoolConfig {
    /// Maximum concurrent connections owned by this SDK instance.
    pub max_connections: u32,
    /// Connections established eagerly.
    pub min_connections: u32,
    /// Maximum wait for a checked-out connection.
    pub acquire_timeout: Duration,
    /// Maximum time allowed for initial pool connection.
    pub connect_timeout: Duration,
    /// Idle connection retirement threshold.
    pub idle_timeout: Duration,
    /// Maximum connection lifetime.
    pub max_lifetime: Duration,
    /// Per-session PostgreSQL statement timeout.
    pub statement_timeout: Duration,
    /// Per-session PostgreSQL lock wait timeout.
    pub lock_timeout: Duration,
    /// Maximum idle duration inside a transaction.
    pub idle_in_transaction_session_timeout: Duration,
    /// Pings each connection before handing it out. Off by default: the ping
    /// costs one round trip per query, and a dead connection already fails
    /// its query with a retryable error and leaves the pool.
    pub test_before_acquire: bool,
}

impl Default for PostgresPoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 16,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(3),
            connect_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(10 * 60),
            max_lifetime: Duration::from_secs(30 * 60),
            statement_timeout: Duration::from_secs(5),
            lock_timeout: Duration::from_secs(2),
            idle_in_transaction_session_timeout: Duration::from_secs(10),
            test_before_acquire: false,
        }
    }
}

/// Secret-redacting PostgreSQL connection policy.
pub struct PostgresConfig {
    /// Database URL. Its password and host never appear in `Debug` or SDK errors.
    pub database_url: SecretString,
    /// Pool and database-session bounds.
    pub pool: PostgresPoolConfig,
    /// Non-sensitive server-side application label.
    pub application_name: String,
    /// Allows plaintext only for loopback development databases. The URL host,
    /// any `host` or `hostaddr` query override and `PGHOSTADDR` must all be
    /// loopback TCP; a Unix-socket path is refused.
    pub allow_insecure_localhost: bool,
}

impl PostgresConfig {
    /// Creates a secure-by-default PostgreSQL configuration.
    #[must_use]
    pub fn new(database_url: SecretString) -> Self {
        Self {
            database_url,
            pool: PostgresPoolConfig::default(),
            application_name: "sdk-auth".to_owned(),
            allow_insecure_localhost: false,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), AuthError> {
        let parsed = Url::parse(self.database_url.expose_secret())
            .map_err(|_| AuthError::invalid_input())?;
        if !matches!(parsed.scheme(), "postgres" | "postgresql")
            || self.pool.max_connections == 0
            || self.pool.min_connections > self.pool.max_connections
            || self.pool.max_connections > 1_024
            || self.application_name.is_empty()
            || self.application_name.len() > 64
            || !self
                .application_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || [
                self.pool.acquire_timeout,
                self.pool.connect_timeout,
                self.pool.statement_timeout,
                self.pool.lock_timeout,
                self.pool.idle_in_transaction_session_timeout,
            ]
            .into_iter()
            .any(|duration| duration.is_zero())
        {
            return Err(AuthError::invalid_input());
        }
        if self.allow_insecure_localhost && !plaintext_stays_on_loopback(&parsed) {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "insecure PostgreSQL transport is restricted to loopback",
                false,
            ));
        }
        Ok(())
    }

    fn connect_options(&self) -> Result<PgConnectOptions, AuthError> {
        self.validate()?;
        let parsed = Url::parse(self.database_url.expose_secret())
            .map_err(|_| AuthError::invalid_input())?;
        let ssl_mode = if self.allow_insecure_localhost && plaintext_stays_on_loopback(&parsed) {
            PgSslMode::Disable
        } else {
            PgSslMode::VerifyFull
        };
        PgConnectOptions::from_str(self.database_url.expose_secret())
            .map(|options| {
                options
                    .ssl_mode(ssl_mode)
                    .application_name(&self.application_name)
                    .disable_statement_logging()
            })
            .map_err(|_| AuthError::invalid_input())
    }
}

impl fmt::Debug for PostgresConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresConfig")
            .field("database_url", &"[REDACTED]")
            .field("pool", &self.pool)
            .field("application_name", &self.application_name)
            .field("allow_insecure_localhost", &self.allow_insecure_localhost)
            .finish()
    }
}

pub(crate) async fn connect_pool(config: &PostgresConfig) -> Result<PgPool, AuthError> {
    let options = config.connect_options()?;
    let statement_timeout = duration_setting(config.pool.statement_timeout)?;
    let lock_timeout = duration_setting(config.pool.lock_timeout)?;
    let idle_transaction_timeout =
        duration_setting(config.pool.idle_in_transaction_session_timeout)?;
    let pool = PgPoolOptions::new()
        .max_connections(config.pool.max_connections)
        .min_connections(config.pool.min_connections)
        .acquire_timeout(config.pool.acquire_timeout)
        .idle_timeout(Some(config.pool.idle_timeout))
        .max_lifetime(Some(config.pool.max_lifetime))
        .test_before_acquire(config.pool.test_before_acquire)
        .after_connect(move |connection, _metadata| {
            let statement_timeout = statement_timeout.clone();
            let lock_timeout = lock_timeout.clone();
            let idle_transaction_timeout = idle_transaction_timeout.clone();
            Box::pin(async move {
                sqlx::query("SELECT set_config('statement_timeout',$1,FALSE),set_config('lock_timeout',$2,FALSE),set_config('idle_in_transaction_session_timeout',$3,FALSE)")
                    .bind(statement_timeout)
                    .bind(lock_timeout)
                    .bind(idle_transaction_timeout)
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_lazy_with(options);
    tokio::time::timeout(config.pool.connect_timeout, pool.acquire())
        .await
        .map_err(|_| AuthError::dependency_unavailable())?
        .map_err(super::mapping::storage)?;
    Ok(pool)
}

fn duration_setting(duration: Duration) -> Result<String, AuthError> {
    u64::try_from(duration.as_millis())
        .map(|milliseconds| format!("{milliseconds}ms"))
        .map_err(|_| AuthError::invalid_input())
}

/// `host` as `Url::host_str` gives it: IPv6 comes in brackets.
fn is_loopback_host(host: Option<&str>) -> bool {
    host.is_some_and(|host| matches!(host, "localhost" | "127.0.0.1" | "[::1]"))
}

fn is_loopback_ip(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether plaintext to `database_url` stays on this machine, by the rule
/// [`PostgresConfig::allow_insecure_localhost`] enforces: the URL host, any
/// `host` or `hostaddr` query override and `PGHOSTADDR` are all loopback TCP.
/// An unparsable URL or a Unix-socket path is not loopback.
#[must_use]
pub fn is_loopback_database_url(database_url: &str) -> bool {
    Url::parse(database_url).is_ok_and(|url| plaintext_stays_on_loopback(&url))
}

/// Judges the URL with `PGHOSTADDR` as sqlx reads it from the environment.
fn plaintext_stays_on_loopback(url: &Url) -> bool {
    plaintext_target_is_loopback(url, std::env::var("PGHOSTADDR").ok().as_deref())
}

/// Whether every input sqlx 0.9 uses to pick the server is loopback. After the
/// URL host, sqlx applies the `host` and `hostaddr` query parameters, and
/// without a `hostaddr` parameter it dials `PGHOSTADDR` (ignored when it is
/// not an IP address). A Unix-socket path (`host=/...`) is refused: the
/// insecure flag covers loopback TCP only, as it already did for a socket
/// path in the URL host.
fn plaintext_target_is_loopback(url: &Url, env_hostaddr: Option<&str>) -> bool {
    if !is_loopback_host(url.host_str()) {
        return false;
    }
    let mut hostaddr_in_url = false;
    for (key, value) in url.query_pairs() {
        match &*key {
            "host" if value != "localhost" && !is_loopback_ip(&value) => return false,
            "hostaddr" => {
                hostaddr_in_url = true;
                if !is_loopback_ip(&value) {
                    return false;
                }
            }
            _ => {}
        }
    }
    hostaddr_in_url
        || env_hostaddr
            .and_then(|value| value.parse::<IpAddr>().ok())
            .is_none_or(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_is_restricted_to_loopback_hosts() {
        for (url, loopback) in [
            ("postgres://sdk@127.0.0.1:5432/db", true),
            ("postgres://sdk@localhost/db", true),
            ("postgres://sdk@[::1]:5432/db", true),
            ("postgres://sdk@db.example.test/db", false),
            // sqlx dials these query overrides instead of the URL host.
            ("postgres://sdk@localhost/db?host=db.example.test", false),
            ("postgres://sdk@localhost/db?hostaddr=192.0.2.10", false),
            (
                "postgres://sdk@localhost/db?host=/var/run/postgresql",
                false,
            ),
        ] {
            let mut config = PostgresConfig::new(SecretString::new(url));
            assert!(config.validate().is_ok(), "{url}: TLS is always allowed");
            config.allow_insecure_localhost = true;
            assert_eq!(config.validate().is_ok(), loopback, "{url}");
        }
    }

    #[test]
    fn plaintext_requires_every_host_override_to_be_loopback() -> Result<(), AuthError> {
        for (url, loopback) in [
            ("postgres://sdk@localhost/db?host=localhost", true),
            ("postgres://sdk@localhost/db?host=127.0.0.1", true),
            ("postgres://sdk@localhost/db?host=::1", true),
            ("postgres://sdk@[::1]/db?hostaddr=127.0.0.1", true),
            ("postgres://sdk@127.0.0.1/db?hostaddr=::1", true),
            (
                "postgres://sdk@localhost/db?port=5433&sslmode=disable",
                true,
            ),
            ("postgres://sdk@localhost/db?host=db.example.test", false),
            ("postgres://sdk@localhost/db?h%6Fst=db.example.test", false),
            (
                "postgres://sdk@localhost/db?host=localhost&host=db.example.test",
                false,
            ),
            (
                "postgres://sdk@localhost/db?host=/var/run/postgresql",
                false,
            ),
            (
                "postgres://sdk@localhost/db?host=%2Fvar%2Frun%2Fpostgresql",
                false,
            ),
            ("postgres://sdk@localhost/db?hostaddr=192.0.2.10", false),
            ("postgres://sdk@localhost/db?hostaddr=not-an-address", false),
            ("postgres://sdk@db.example.test/db?host=localhost", false),
        ] {
            let parsed = Url::parse(url).map_err(|_| AuthError::invalid_input())?;
            assert_eq!(
                plaintext_target_is_loopback(&parsed, None),
                loopback,
                "{url}"
            );
        }
        Ok(())
    }

    #[test]
    fn plaintext_judges_pghostaddr_as_sqlx_reads_it() -> Result<(), AuthError> {
        let plain =
            Url::parse("postgres://sdk@localhost/db").map_err(|_| AuthError::invalid_input())?;
        assert!(plaintext_target_is_loopback(&plain, Some("127.0.0.1")));
        assert!(!plaintext_target_is_loopback(&plain, Some("192.0.2.10")));
        // sqlx ignores a value that is not an IP address.
        assert!(plaintext_target_is_loopback(
            &plain,
            Some("db.example.test")
        ));
        // A `hostaddr` parameter replaces the environment value.
        let pinned = Url::parse("postgres://sdk@localhost/db?hostaddr=127.0.0.1")
            .map_err(|_| AuthError::invalid_input())?;
        assert!(plaintext_target_is_loopback(&pinned, Some("192.0.2.10")));
        Ok(())
    }

    #[test]
    fn exported_predicate_applies_the_config_rule() {
        assert!(is_loopback_database_url("postgres://sdk@[::1]:5432/db"));
        assert!(is_loopback_database_url("postgres://sdk@localhost/db"));
        assert!(!is_loopback_database_url(
            "postgres://sdk@localhost/db?host=db.example.test"
        ));
        assert!(!is_loopback_database_url("not a database url"));
    }

    /// Pins the sqlx behavior the check mirrors, so an upgrade that changes it
    /// fails here.
    #[test]
    fn sqlx_dials_the_query_overrides() -> Result<(), AuthError> {
        let options =
            |url: &str| PgConnectOptions::from_str(url).map_err(|_| AuthError::invalid_input());
        assert_eq!(
            options("postgres://sdk@localhost/db?host=db.example.test")?.get_host(),
            "db.example.test"
        );
        assert!(
            options("postgres://sdk@localhost/db?host=/var/run/postgresql")?
                .get_socket()
                .is_some()
        );
        assert!(
            options("postgres://sdk@localhost/db?hostaddr=192.0.2.10")?
                .to_url_lossy()
                .query_pairs()
                .any(|(key, value)| key == "hostaddr" && value == "192.0.2.10")
        );
        Ok(())
    }
}
