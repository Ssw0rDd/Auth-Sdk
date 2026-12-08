//! A one-off comparison of this node's clock with PostgreSQL's.
//!
//! Each node stamps flows and sessions with its own clock, and
//! `MAX_CLOCK_SKEW` bounds how far apart two nodes may be. The database clock
//! stands in for the other nodes: each node within half the tolerance of it
//! keeps every pair within the tolerance. The probe runs once, in the
//! background, after the store connects. It never fails the connection, and
//! it logs time figures only: never the URL, the host, the user, the database,
//! or a sqlx error.

use chrono::{DateTime, Utc};
use sdk_auth_core::MAX_CLOCK_SKEW;
use sqlx::PgPool;

/// Bounds the whole probe, connection included.
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

const MESSAGE: &str = "clock difference between this node and PostgreSQL exceeds the tolerance; run NTP on every node";

/// Starts the probe on the current Tokio runtime and returns at once. Outside
/// one (sqlx needs it, so this should not happen) there is no probe.
pub(crate) fn spawn(pool: PgPool) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move { probe(&pool, Utc::now).await });
    }
}

/// Reads the database clock once and warns when it is too far from `now`.
async fn probe(pool: &PgPool, now: impl Fn() -> DateTime<Utc>) {
    match tokio::time::timeout(PROBE_TIMEOUT, read(pool, &now)).await {
        Ok(Ok(reading)) => {
            if let Some(skew) = reading.skew() {
                tracing::warn!(
                    offset_ms = skew.offset_ms,
                    rtt_ms = skew.rtt_ms,
                    threshold_ms = skew.threshold_ms,
                    "{MESSAGE}"
                );
            }
        }
        // The error can name the host or the user: say only that it failed.
        Ok(Err(_)) | Err(_) => tracing::debug!("PostgreSQL clock probe did not complete"),
    }
}

async fn read(pool: &PgPool, now: &impl Fn() -> DateTime<Utc>) -> Result<Reading, sqlx::Error> {
    // Connect first, so the round trip times the query alone.
    let mut connection = pool.acquire().await?;
    let sent = now();
    let database = sqlx::query_scalar::<_, DateTime<Utc>>("SELECT clock_timestamp()")
        .fetch_one(&mut *connection)
        .await?;
    Ok(Reading {
        sent,
        database,
        received: now(),
    })
}

/// The database time and this node's times either side of the query.
#[derive(Debug, Clone, Copy)]
struct Reading {
    sent: DateTime<Utc>,
    database: DateTime<Utc>,
    received: DateTime<Utc>,
}

/// A difference worth a warning, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Skew {
    /// Database clock minus this node's, at the middle of the round trip.
    offset_ms: i64,
    rtt_ms: i64,
    threshold_ms: i64,
}

impl Reading {
    /// The skew, when it exceeds half the tolerance plus what the round trip
    /// leaves unknown (the database read its clock somewhere inside it).
    fn skew(self) -> Option<Skew> {
        let rtt = self.received - self.sent;
        let offset = self.database - (self.sent + rtt / 2);
        let threshold = MAX_CLOCK_SKEW / 2 + rtt / 2;
        (offset.abs() > threshold).then(|| Skew {
            offset_ms: offset.num_milliseconds(),
            rtt_ms: rtt.num_milliseconds(),
            threshold_ms: threshold.num_milliseconds(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use chrono::Duration;
    use sdk_auth_error::AuthError;
    use sdk_auth_types::SecretString;
    use sqlx::postgres::PgPoolOptions;
    use tracing::subscriber::DefaultGuard;

    use super::*;
    use crate::PostgresConfig;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| io::Error::other("log sink poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Sink {
        fn text(&self) -> String {
            self.0
                .lock()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_default()
        }
    }

    /// Captures every level on this thread until the guard drops.
    fn capture() -> (Sink, DefaultGuard) {
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .finish();
        (sink, tracing::subscriber::set_default(subscriber))
    }

    fn reading(offset_ms: i64, rtt_ms: i64) -> Reading {
        let sent = DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_000);
        let rtt = Duration::milliseconds(rtt_ms);
        Reading {
            sent,
            database: sent + rtt / 2 + Duration::milliseconds(offset_ms),
            received: sent + rtt,
        }
    }

    #[test]
    fn the_offset_is_judged_against_half_the_tolerance_plus_half_the_round_trip() {
        assert_eq!(
            reading(1_500, 0).skew(),
            Some(Skew {
                offset_ms: 1_500,
                rtt_ms: 0,
                threshold_ms: 1_000
            })
        );
        assert_eq!(
            reading(-1_500, 0).skew(),
            Some(Skew {
                offset_ms: -1_500,
                rtt_ms: 0,
                threshold_ms: 1_000
            })
        );
        assert_eq!(reading(800, 500).skew(), None);
        assert_eq!(reading(1_250, 500).skew(), None);
        assert_eq!(
            reading(-1_251, 500).skew().map(|skew| skew.threshold_ms),
            Some(1_250)
        );
        assert_eq!(reading(1_000, 0).skew(), None);
    }

    /// A database the probe cannot reach: one DEBUG line, with nothing from
    /// the URL or the error, within the timeout.
    #[tokio::test]
    async fn a_probe_that_fails_says_only_that() -> Result<(), AuthError> {
        for url in [
            // Name resolution fails.
            "postgres://u1-canary:s3cr3t-canary@canary-db.internal:6543/canary_db?options=-csearch_path%3Dcanary_x&application_name=canary-app",
            // Documentation address: the connection never completes.
            "postgres://u1-canary:s3cr3t-canary@192.0.2.1:1/canary_db?options=-csearch_path%3Dcanary_x&application_name=canary-app",
        ] {
            let options = PostgresConfig::new(SecretString::new(url)).connect_options()?;
            let pool = PgPoolOptions::new()
                .acquire_timeout(std::time::Duration::from_secs(30))
                .connect_lazy_with(options);
            let (sink, guard) = capture();
            let started = std::time::Instant::now();
            probe(&pool, Utc::now).await;
            assert!(started.elapsed() < std::time::Duration::from_secs(5));
            drop(guard);
            let logged = sink.text();
            let probe_lines: Vec<&str> = logged
                .lines()
                .filter(|line| line.contains("clock probe"))
                .collect();
            assert_eq!(
                probe_lines,
                ["DEBUG PostgreSQL clock probe did not complete"],
                "{logged}"
            );
            for canary in [
                "u1-canary",
                "s3cr3t",
                "canary-db",
                "192.0.2.1",
                "6543",
                "canary_db",
                "canary_x",
                "canary-app",
            ] {
                assert!(!logged.contains(canary), "{canary} reached the log");
            }
        }
        Ok(())
    }

    /// Against the test server, with this node's clock shifted: a warning
    /// with time figures only, and none when the clocks agree.
    #[tokio::test]
    async fn a_probe_warns_with_time_figures_only() -> Result<(), AuthError> {
        let Some(url) = sdk_auth_testing::service_url("SDK_AUTH_TEST_POSTGRES_URL") else {
            return Ok(());
        };
        let parsed = url::Url::parse(&url).map_err(|_| AuthError::invalid_input())?;
        let mut config = PostgresConfig::new(SecretString::new(url.clone()));
        config.allow_insecure_localhost = true;
        let pool = crate::config::connect_pool(&config).await?;
        for (shift_ms, warned) in [(1_500, true), (-1_500, true), (0, false)] {
            let (sink, guard) = capture();
            probe(&pool, || Utc::now() + Duration::milliseconds(shift_ms)).await;
            drop(guard);
            let logged = sink.text();
            let warnings: Vec<&str> = logged
                .lines()
                .filter(|line| line.contains(MESSAGE))
                .collect();
            assert_eq!(warnings.len(), usize::from(warned), "{shift_ms}: {logged}");
            if let Some(line) = warnings.first() {
                let fields = line
                    .split_once(MESSAGE)
                    .map(|(_, fields)| fields.trim())
                    .unwrap_or_default();
                let names: Vec<&str> = fields
                    .split(' ')
                    .filter_map(|field| field.split_once('=').map(|(name, _)| name))
                    .collect();
                assert_eq!(names, ["offset_ms", "rtt_ms", "threshold_ms"], "{line}");
                let sign = if shift_ms > 0 {
                    "offset_ms=-"
                } else {
                    "offset_ms=1"
                };
                assert!(fields.starts_with(sign), "{line}");
            }
            // Never print the URL: it holds the password.
            for (part, value) in [
                ("password", parsed.password().unwrap_or_default()),
                ("user", parsed.username()),
                ("database", parsed.path().trim_start_matches('/')),
                ("port", &parsed.port().unwrap_or(5432).to_string()),
            ] {
                assert!(
                    value.is_empty() || !logged.contains(value),
                    "the {part} reached the log"
                );
            }
        }
        pool.close().await;
        Ok(())
    }
}
