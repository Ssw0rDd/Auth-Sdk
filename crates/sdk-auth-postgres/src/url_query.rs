//! The query keys a PostgreSQL URL may carry.
//!
//! sqlx 0.9.1 reads the keys in [`ACCEPTED`] and logs every other key at WARN
//! with its value, so a mistyped `pasword=` or a `sslpassword=` would reach
//! the log in plain text. Some libpq keys people add for security
//! (`channel_binding=require`, `sslcrl`, ...) it ignores without a word. Here
//! a key sqlx reads passes, a harmless libpq key is removed with a warning
//! before sqlx sees it, and anything else is refused. No message names a
//! value or an unknown key: a pasted secret can sit in either.

use sdk_auth_error::{AuthError, ErrorCode};
use url::Url;

/// The keys sqlx 0.9.1 reads, plus `options[...]`.
const ACCEPTED: &[&str] = &[
    "sslmode",
    "ssl-mode",
    "sslrootcert",
    "ssl-root-cert",
    "ssl-ca",
    "sslcert",
    "ssl-cert",
    "sslkey",
    "ssl-key",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "user",
    "password",
    "application_name",
    "statement-cache-capacity",
    "options",
];

const UNKNOWN: &str = "PostgreSQL URL: a query parameter is not supported. Allowed: sslmode, sslrootcert, sslcert, sslkey, host, hostaddr, port, dbname, user, password, application_name, statement-cache-capacity, options.";

macro_rules! not_supported {
    ($($key:literal),* $(,)?) => {
        &[$(($key, concat!("PostgreSQL URL: query parameter `", $key, "` is not supported; remove it."))),*]
    };
}

/// Keys from libpq, Prisma-style and JDBC URLs that sqlx does not read. They
/// are named in the refusal; any other unknown key is not.
const NOT_SUPPORTED: &[(&str, &str)] = not_supported![
    "schema",
    "pgbouncer",
    "connection_limit",
    "pool_timeout",
    "socket_timeout",
    "statement_cache_size",
    "sslaccept",
    "sslidentity",
    "sslpassword",
    "ssl",
    "sslfactory",
    "currentSchema",
    "keepalives",
    "keepalives_idle",
    "keepalives_interval",
    "keepalives_count",
    "tcp_user_timeout",
    "client_encoding",
    "fallback_application_name",
    "sslsni",
    "sslcompression",
    "ssl_min_protocol_version",
    "ssl_max_protocol_version",
    "sslcertmode",
    "service",
    "passfile",
    "requirepeer",
    "krbsrvname",
    "load_balance_hosts",
    "replication",
];

/// What happens to one query parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// sqlx reads it.
    Keep,
    /// Removed before sqlx sees it; the message is logged at WARN.
    Remove(&'static str),
    /// The URL is refused with this message.
    Refuse(&'static str),
}

fn verdict(key: &str, value: &str) -> Verdict {
    if ACCEPTED.contains(&key) || key.starts_with("options[") {
        return Verdict::Keep;
    }
    match (key, value) {
        ("channel_binding", "disable" | "prefer") => Verdict::Remove(
            "PostgreSQL URL: query parameter `channel_binding` is ignored; sqlx authenticates with SCRAM without channel binding.",
        ),
        ("channel_binding", "require") => Verdict::Refuse(
            "PostgreSQL URL: `channel_binding=require` cannot be honored (no SCRAM channel binding in sqlx); remove it. Verify-full TLS still authenticates the server.",
        ),
        ("connect_timeout", _) => Verdict::Remove(
            "PostgreSQL URL: query parameter `connect_timeout` is ignored; PostgresPoolConfig::connect_timeout applies.",
        ),
        ("target_session_attrs", "any" | "read-write" | "primary") => Verdict::Remove(
            "PostgreSQL URL: query parameter `target_session_attrs` is ignored; SDK-Auth connects to the one server the URL names.",
        ),
        ("target_session_attrs", "read-only" | "standby" | "prefer-standby") => Verdict::Refuse(
            "PostgreSQL URL: `target_session_attrs` asks for a standby, and SDK-Auth does not run on one; remove it.",
        ),
        ("sslcrl", _) => Verdict::Refuse(
            "PostgreSQL URL: query parameter `sslcrl` is not supported: sqlx does not check revocation lists; remove it. Rotate the server certificate, or pin the CA with sslrootcert.",
        ),
        ("sslcrldir", _) => Verdict::Refuse(
            "PostgreSQL URL: query parameter `sslcrldir` is not supported: sqlx does not check revocation lists; remove it. Rotate the server certificate, or pin the CA with sslrootcert.",
        ),
        ("sslnegotiation", "postgres") => Verdict::Remove(
            "PostgreSQL URL: query parameter `sslnegotiation` is ignored; sqlx negotiates TLS the standard PostgreSQL way.",
        ),
        ("sslnegotiation", "direct") => Verdict::Refuse(
            "PostgreSQL URL: `sslnegotiation=direct` cannot be honored (sqlx has no direct TLS negotiation); remove it.",
        ),
        ("gssencmode", "disable" | "prefer") => Verdict::Remove(
            "PostgreSQL URL: query parameter `gssencmode` is ignored; sqlx has no GSSAPI encryption.",
        ),
        ("gssencmode", "require") => Verdict::Refuse(
            "PostgreSQL URL: `gssencmode=require` cannot be honored (sqlx has no GSSAPI); remove it.",
        ),
        ("channel_binding", _) => Verdict::Refuse(
            "PostgreSQL URL: query parameter `channel_binding` has an unsupported value; remove it.",
        ),
        ("target_session_attrs", _) => Verdict::Refuse(
            "PostgreSQL URL: query parameter `target_session_attrs` has an unsupported value; remove it.",
        ),
        ("sslnegotiation", _) => Verdict::Refuse(
            "PostgreSQL URL: query parameter `sslnegotiation` has an unsupported value; remove it.",
        ),
        ("gssencmode", _) => Verdict::Refuse(
            "PostgreSQL URL: query parameter `gssencmode` has an unsupported value; remove it.",
        ),
        _ => Verdict::Refuse(
            NOT_SUPPORTED
                .iter()
                .find(|(known, _)| *known == key)
                .map_or(UNKNOWN, |(_, message)| message),
        ),
    }
}

/// Screens the query of `url`. Returns the URL to hand sqlx: `None` when
/// nothing was removed (use the text as given), else a copy without the
/// removed keys, so sqlx never logs them.
///
/// # Errors
///
/// `MISCONFIGURED` with a message that names a known key at most.
pub(crate) fn screen(url: &Url) -> Result<Option<Url>, AuthError> {
    let mut removed = false;
    for (index, (key, value)) in url.query_pairs().enumerate() {
        match verdict(&key, &value) {
            Verdict::Keep => {}
            Verdict::Remove(message) => {
                tracing::warn!("{message}");
                removed = true;
            }
            Verdict::Refuse(message) => {
                if message == UNKNOWN {
                    // The position is the only thing safe to say about it.
                    tracing::warn!(position = index + 1, "{UNKNOWN}");
                }
                return Err(AuthError::new(ErrorCode::Misconfigured, message, false));
            }
        }
    }
    if !removed {
        return Ok(None);
    }
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, value)| verdict(key, value) == Verdict::Keep)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let mut screened = url.clone();
    if kept.is_empty() {
        screened.set_query(None);
    } else {
        screened.query_pairs_mut().clear().extend_pairs(kept);
    }
    Ok(Some(screened))
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use sdk_auth_types::SecretString;
    use sqlx::postgres::PgConnectOptions;

    use super::*;
    use crate::PostgresConfig;
    use crate::test_log::logged;

    const CANARY: &str = "S3CR3T-CANARY";

    /// The query handed to sqlx: `None` when the URL is used as given.
    fn screened(query: &str) -> Result<Option<String>, AuthError> {
        let url = Url::parse(&format!("postgres://sdk@localhost/db?{query}"))
            .map_err(|_| AuthError::invalid_input())?;
        screen(&url).map(|url| url.map(|url| url.query().unwrap_or_default().to_owned()))
    }

    #[test]
    fn keys_sqlx_reads_pass_untouched() -> Result<(), AuthError> {
        for query in [
            "sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem",
            "ssl-mode=require&ssl-root-cert=ca.pem&ssl-ca=ca.pem",
            "sslcert=c.pem&ssl-cert=c.pem&sslkey=k.pem&ssl-key=k.pem",
            "host=localhost&hostaddr=127.0.0.1&port=5433&dbname=db&user=u&password=p",
            "application_name=app&statement-cache-capacity=10",
            "options=-c%20search_path%3Dauth&options[statement_timeout]=5s",
            // sqlx decodes keys, and so does the check.
            "h%6Fst=localhost",
        ] {
            assert_eq!(screened(query)?, None, "{query}");
        }
        Ok(())
    }

    /// Pins [`ACCEPTED`] to sqlx: each key, with a value sqlx takes, goes
    /// through sqlx's own parse without the line sqlx logs for a key it does
    /// not read. An upgrade that stops reading one fails here.
    #[test]
    fn sqlx_reads_every_accepted_key() -> Result<(), sqlx::Error> {
        let value = |key: &str| match key {
            "sslmode" | "ssl-mode" => "require",
            "hostaddr" => "127.0.0.1",
            "port" => "5433",
            "statement-cache-capacity" => "10",
            _ => "x",
        };
        let queries = ACCEPTED
            .iter()
            .copied()
            .map(|key| format!("{key}={}", value(key)))
            .chain(["options[statement_timeout]=5s".to_owned()]);
        for query in queries {
            let (result, log) = logged(|| {
                PgConnectOptions::from_str(&format!("postgres://sdk@localhost/db?{query}"))
            });
            result?;
            assert!(!log.contains("ignoring unrecognized"), "{query}: {log}");
        }
        // The line the loop looks for, from a key sqlx does not read.
        let (_, log) =
            logged(|| PgConnectOptions::from_str("postgres://sdk@localhost/db?mystery=1"));
        assert!(
            log.contains("ignoring unrecognized connect parameter"),
            "{log}"
        );
        Ok(())
    }

    #[test]
    fn harmless_libpq_keys_are_removed_with_a_warning() -> Result<(), AuthError> {
        for (query, kept, warning) in [
            (
                "channel_binding=prefer&sslmode=require",
                "sslmode=require",
                "`channel_binding` is ignored",
            ),
            (
                "channel_binding=disable",
                "",
                "`channel_binding` is ignored",
            ),
            (
                "connect_timeout=10&port=5433",
                "port=5433",
                "PostgresPoolConfig::connect_timeout applies",
            ),
            // Every copy of a removed key goes.
            (
                "connect_timeout=5&connect_timeout=10",
                "",
                "`connect_timeout` is ignored",
            ),
            (
                "target_session_attrs=any",
                "",
                "`target_session_attrs` is ignored",
            ),
            (
                "target_session_attrs=read-write",
                "",
                "`target_session_attrs` is ignored",
            ),
            (
                "target_session_attrs=primary",
                "",
                "`target_session_attrs` is ignored",
            ),
            ("sslnegotiation=postgres", "", "`sslnegotiation` is ignored"),
            ("gssencmode=disable", "", "`gssencmode` is ignored"),
            ("gssencmode=prefer", "", "`gssencmode` is ignored"),
            // The kept values reach sqlx as they decode today.
            (
                "options=-c%20search_path%3Dauth&gssencmode=prefer",
                "options=-c+search_path%3Dauth",
                "`gssencmode` is ignored",
            ),
        ] {
            let (result, log) = logged(|| screened(query));
            assert_eq!(result?.as_deref(), Some(kept), "{query}");
            assert!(log.contains(warning), "{query}: {log}");
        }
        Ok(())
    }

    #[test]
    fn unsupported_keys_are_refused_by_name() {
        for (query, message) in [
            (
                "channel_binding=require",
                "`channel_binding=require` cannot be honored",
            ),
            (
                "channel_binding=maybe",
                "`channel_binding` has an unsupported value",
            ),
            ("target_session_attrs=read-only", "asks for a standby"),
            ("target_session_attrs=standby", "asks for a standby"),
            ("target_session_attrs=prefer-standby", "asks for a standby"),
            (
                "target_session_attrs=whatever",
                "`target_session_attrs` has an unsupported value",
            ),
            ("sslcrl=/etc/ssl/crl.pem", "`sslcrl` is not supported"),
            ("sslcrldir=/etc/ssl/crl", "`sslcrldir` is not supported"),
            (
                "sslnegotiation=direct",
                "`sslnegotiation=direct` cannot be honored",
            ),
            (
                "gssencmode=require",
                "`gssencmode=require` cannot be honored",
            ),
            ("sslpassword=x", "`sslpassword` is not supported"),
            ("pgbouncer=true", "`pgbouncer` is not supported"),
            ("currentSchema=auth", "`currentSchema` is not supported"),
            ("keepalives_idle=30", "`keepalives_idle` is not supported"),
            // A refused copy refuses the URL, whatever came before it.
            (
                "channel_binding=prefer&channel_binding=require",
                "`channel_binding=require` cannot be honored",
            ),
        ] {
            let error = screened(query).err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::Misconfigured),
                "{query}"
            );
            assert!(
                error.is_some_and(|error| error.message().contains(message)),
                "{query}"
            );
        }
    }

    #[test]
    fn an_unknown_key_is_reported_by_position_only() {
        for query in ["sslmode=require&port=5433&mystery=1", "SSLMODE=require"] {
            let (result, log) = logged(|| screened(query));
            assert_eq!(
                result.as_ref().err().map(|error| error.message()),
                Some(UNKNOWN),
                "{query}"
            );
            assert!(
                !log.contains("mystery") && !log.contains("SSLMODE"),
                "{log}"
            );
        }
        let (_, log) = logged(|| screened("sslmode=require&port=5433&mystery=1"));
        assert!(log.contains("position=3"), "{log}");
    }

    /// Why keys are removed before sqlx parses the URL.
    #[test]
    fn sqlx_logs_the_value_of_a_key_it_does_not_read() {
        let (_, log) = logged(|| {
            PgConnectOptions::from_str(&format!(
                "postgres://sdk@localhost/db?connect_timeout={CANARY}"
            ))
        });
        assert!(log.contains(CANARY), "{log}");
    }

    #[test]
    fn nothing_pasted_into_the_query_is_repeated() {
        for query in [
            CANARY.to_owned(),
            format!("{CANARY}=1"),
            format!("mystery={CANARY}"),
            format!("sslpassword={CANARY}"),
            format!("channel_binding={CANARY}"),
            format!("sslcrl={CANARY}"),
            format!("connect_timeout={CANARY}"),
            format!("sslmode=require&connect_timeout={CANARY}&gssencmode=prefer"),
        ] {
            let url = format!("postgres://sdk@db.example.test/db?{query}");
            let (result, log) =
                logged(|| PostgresConfig::new(SecretString::new(url)).connect_options());
            assert!(!log.contains(CANARY), "{query}: {log}");
            if let Err(error) = result {
                assert!(!error.message().contains(CANARY), "{query}");
                assert!(!format!("{error:?}").contains(CANARY), "{query}");
            }
        }
    }
}
