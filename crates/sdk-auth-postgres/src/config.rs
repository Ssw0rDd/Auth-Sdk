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

    /// The sqlx options this configuration connects with: TLS `verify-full`,
    /// or plaintext when [`Self::allow_insecure_localhost`] is set and the
    /// connection stays on loopback TCP. The plaintext rule judges the options
    /// sqlx built from the URL and the `PG*` environment, not a second reading
    /// of them, and pins the address it judged. `sdk-auth-migrate` uses this,
    /// so both make the same TLS decision.
    ///
    /// # Errors
    ///
    /// `INVALID_INPUT` for an unparsable URL or out-of-range pool settings, and
    /// `MISCONFIGURED` when plaintext is allowed but the connection would leave
    /// loopback, when `PGHOSTADDR` changed while sqlx read it, or when a pgpass
    /// file sqlx would read has a line sqlx would log.
    ///
    /// # Security
    ///
    /// The options hold the database password, and their `Debug` output, from
    /// sqlx, prints it: do not log them, `dbg!` them or put them in an error.
    pub fn connect_options(&self) -> Result<PgConnectOptions, AuthError> {
        self.connect_options_with(|| std::env::var("PGHOSTADDR").ok())
    }

    /// [`Self::connect_options`] with the `PGHOSTADDR` reader passed in, so
    /// tests need not change the process environment.
    fn connect_options_with(
        &self,
        mut env_hostaddr: impl FnMut() -> Option<String>,
    ) -> Result<PgConnectOptions, AuthError> {
        let parsed = Url::parse(self.database_url.expose_secret())
            .map_err(|_| AuthError::invalid_input())?;
        self.validate_bounds(&parsed)?;
        // Only query keys sqlx reads reach it, so it has nothing to log.
        let screened = crate::url_query::screen(&parsed)?;
        let database_url = screened
            .as_ref()
            .map_or(self.database_url.expose_secret(), Url::as_str);
        // sqlx would log a malformed pgpass line, password included.
        crate::pgpass::check(screened.as_ref().unwrap_or(&parsed))?;
        let judged_env = env_hostaddr();
        let mut options =
            PgConnectOptions::from_str(database_url).map_err(|_| AuthError::invalid_input())?;
        let ssl_mode = if self.allow_insecure_localhost {
            // sqlx read `PGHOSTADDR` on its own during the parse. A value that
            // changed around that read may be the one sqlx took, unjudged.
            if env_hostaddr() != judged_env {
                return Err(AuthError::new(
                    ErrorCode::Misconfigured,
                    "PGHOSTADDR changed while the PostgreSQL options were built",
                    false,
                ));
            }
            let hostaddr = dialed_hostaddr(&parsed, judged_env.as_deref());
            if !plaintext_stays_on_loopback(&parsed, &options, hostaddr) {
                return Err(AuthError::new(
                    ErrorCode::Misconfigured,
                    "insecure PostgreSQL transport is restricted to loopback",
                    false,
                ));
            }
            // sqlx read `PGHOSTADDR` on its own; dial the address judged here.
            if let Some(hostaddr) = hostaddr {
                options = options.hostaddr(hostaddr);
            }
            PgSslMode::Disable
        } else {
            PgSslMode::VerifyFull
        };
        Ok(options
            .ssl_mode(ssl_mode)
            .application_name(&self.application_name)
            .disable_statement_logging())
    }

    fn validate_bounds(&self, parsed: &Url) -> Result<(), AuthError> {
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
        Ok(())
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

/// `localhost` or a loopback address, bracketed or not.
fn is_loopback_name(host: &str) -> bool {
    host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The address sqlx 0.9 dials instead of resolving the host: the last
/// `hostaddr` query parameter (sqlx already refused one that is not an IP
/// address), else `PGHOSTADDR` when it is an IP address, as sqlx reads it.
/// sqlx has no getter for it, and `to_url_lossy` can panic on a username
/// that does not fit back into a URL, so it is derived from the same inputs.
fn dialed_hostaddr(url: &Url, env_hostaddr: Option<&str>) -> Option<IpAddr> {
    url.query_pairs()
        .filter(|(key, _)| key == "hostaddr")
        .filter_map(|(_, value)| value.parse::<IpAddr>().ok())
        .last()
        .or_else(|| env_hostaddr.and_then(|value| value.parse::<IpAddr>().ok()))
}

/// Whether plaintext stays on this machine. The options sqlx built must dial
/// loopback TCP: no Unix socket (a `/` host, from the URL, a `host` parameter
/// or a default socket directory), a loopback host and, when set, a loopback
/// `hostaddr`. The text must agree: the URL host and every `host` or
/// `hostaddr` parameter, even one a later value overrides, are loopback too.
fn plaintext_stays_on_loopback(
    url: &Url,
    options: &PgConnectOptions,
    hostaddr: Option<IpAddr>,
) -> bool {
    options.get_socket().is_none()
        && is_loopback_name(options.get_host())
        && hostaddr.is_none_or(|ip| ip.is_loopback())
        && url.host_str().is_some_and(is_loopback_name)
        && url.query_pairs().all(|(key, value)| match &*key {
            "host" => is_loopback_name(&value),
            "hostaddr" => value.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
            _ => true,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `PGHOSTADDR` reader that returns `value` every time.
    fn env(value: Option<&str>) -> impl FnMut() -> Option<String> + '_ {
        move || value.map(str::to_owned)
    }

    /// Whether plaintext is allowed for `url` with this `PGHOSTADDR`.
    fn plaintext_allowed(url: &str, env_hostaddr: Option<&str>) -> bool {
        let mut config = PostgresConfig::new(SecretString::new(url));
        config.allow_insecure_localhost = true;
        config.connect_options_with(env(env_hostaddr)).is_ok()
    }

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
            let config = PostgresConfig::new(SecretString::new(url));
            assert!(
                config.connect_options_with(env(None)).is_ok(),
                "{url}: TLS is always allowed"
            );
            assert_eq!(plaintext_allowed(url, None), loopback, "{url}");
        }
    }

    #[test]
    fn plaintext_requires_every_host_override_to_be_loopback() {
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
            // The last value wins in sqlx; the earlier remote one still counts.
            (
                "postgres://sdk@localhost/db?hostaddr=192.0.2.10&hostaddr=127.0.0.1",
                false,
            ),
        ] {
            assert_eq!(plaintext_allowed(url, None), loopback, "{url}");
        }
    }

    #[test]
    fn plaintext_judges_pghostaddr_as_sqlx_reads_it() {
        let plain = "postgres://sdk@localhost/db";
        assert!(plaintext_allowed(plain, Some("127.0.0.1")));
        assert!(!plaintext_allowed(plain, Some("192.0.2.10")));
        // sqlx ignores a value that is not an IP address.
        assert!(plaintext_allowed(plain, Some("db.example.test")));
        // A `hostaddr` parameter replaces the environment value.
        assert!(plaintext_allowed(
            "postgres://sdk@localhost/db?hostaddr=127.0.0.1",
            Some("192.0.2.10")
        ));
    }

    #[test]
    fn plaintext_options_dial_the_judged_address() -> Result<(), AuthError> {
        let hostaddr = |options: &PgConnectOptions| {
            options
                .to_url_lossy()
                .query_pairs()
                .find(|(key, _)| key == "hostaddr")
                .map(|(_, value)| value.into_owned())
        };
        let mut config = PostgresConfig::new(SecretString::new("postgres://sdk@[::1]:5432/db"));
        config.allow_insecure_localhost = true;
        let pinned = config.connect_options_with(env(Some("127.0.0.1")))?;
        assert!(matches!(pinned.get_ssl_mode(), PgSslMode::Disable));
        assert_eq!(hostaddr(&pinned).as_deref(), Some("127.0.0.1"));
        config.allow_insecure_localhost = false;
        let tls = config.connect_options_with(env(Some("192.0.2.10")))?;
        assert!(matches!(tls.get_ssl_mode(), PgSslMode::VerifyFull));
        // The username decodes to `[::/x`, which `to_url_lossy` cannot put
        // back into a URL; the rule never calls it.
        assert!(plaintext_allowed(
            "postgres://%5B%3A%3A%2Fx@localhost/db",
            None
        ));
        Ok(())
    }

    /// sqlx reads `PGHOSTADDR` itself, after the read judged here: a value set
    /// or cleared in between would be dialed in plaintext unjudged.
    #[test]
    fn pghostaddr_changed_during_the_parse_is_refused() -> Result<(), AuthError> {
        let mut config = PostgresConfig::new(SecretString::new("postgres://sdk@localhost/db"));
        config.allow_insecure_localhost = true;
        for (before, after) in [
            (None, Some("192.0.2.10")),
            (Some("127.0.0.1"), Some("192.0.2.10")),
            (Some("127.0.0.1"), None),
        ] {
            let mut reads = [before, after].into_iter();
            let error = config
                .connect_options_with(|| reads.next().flatten().map(str::to_owned))
                .err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::Misconfigured),
                "{before:?} then {after:?}"
            );
            assert!(
                error.is_some_and(|error| !error.message().contains("192.0.2.10")),
                "{before:?} then {after:?}"
            );
        }
        // A value that holds still is judged as before.
        let mut reads = [Some("127.0.0.1"), Some("127.0.0.1")].into_iter();
        config.connect_options_with(|| reads.next().flatten().map(str::to_owned))?;
        // TLS checks the host name, whatever address sqlx dials.
        config.allow_insecure_localhost = false;
        let mut reads = [None, Some("192.0.2.10")].into_iter();
        config.connect_options_with(|| reads.next().flatten().map(str::to_owned))?;
        Ok(())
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
        // Why `dialed_hostaddr` exists: no getter, and `to_url_lossy` panics on
        // a username that does not fit back into a URL.
        let odd = options("postgres://%5B%3A%3A%2Fx@localhost/db")?;
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| odd.to_url_lossy())).is_err()
        );
        Ok(())
    }
}
