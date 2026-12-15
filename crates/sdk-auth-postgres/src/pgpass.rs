//! The pgpass files sqlx reads, checked before it reads them.
//!
//! With no password in the URL, in a `password` query parameter or in
//! `PGPASSWORD`, sqlx 0.9.1 reads `PGPASSFILE` and then the default file, and
//! logs at WARN each line it cannot parse, with the line itself: a password
//! saved without its other fields reaches the log. A tracing dispatcher scoped
//! over the parse would hide it, but setting any dispatcher, even a scoped
//! one, turns off tracing's fallback to the `log` crate for the whole process,
//! and an application that logs through `log` would lose every event. So each
//! file sqlx would read is checked first, with sqlx's own line rules, and a
//! line sqlx would log refuses the configuration by its number.

use std::{
    env,
    fs::File,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

use sdk_auth_error::{AuthError, ErrorCode};
use url::Url;

const MALFORMED: &str = "PostgreSQL pgpass file: a line is malformed, and sqlx would log it with the password; the log gives its number";

/// Refuses the configuration when a pgpass file sqlx would read for `url`, the
/// URL handed to sqlx, has a line sqlx would log. A file that cannot be opened
/// is skipped, as sqlx skips it.
pub(crate) fn check(url: &Url) -> Result<(), AuthError> {
    if sqlx_has_a_password(url, env::var("PGPASSWORD").is_ok()) {
        return Ok(());
    }
    // sqlx moves on to the default file when `PGPASSFILE` gave no password,
    // which depends on the entries it matched, so both are checked.
    let files = [
        env::var_os("PGPASSFILE").map(|path| ("PGPASSFILE", PathBuf::from(path))),
        default_file().map(|path| ("default", path)),
    ];
    for (file, path) in files.into_iter().flatten() {
        if let Some(line) = malformed_line(&path) {
            tracing::warn!(
                file,
                line,
                "PostgreSQL pgpass file has a malformed line; fix or remove it"
            );
            return Err(AuthError::new(ErrorCode::Misconfigured, MALFORMED, false));
        }
    }
    Ok(())
}

/// Whether sqlx gets a password without a pgpass file: from the URL, from a
/// `password` query parameter or from `PGPASSWORD`.
fn sqlx_has_a_password(url: &Url, env_password: bool) -> bool {
    env_password || url.password().is_some() || url.query_pairs().any(|(key, _)| key == "password")
}

/// Where sqlx 0.9.1 looks after `PGPASSFILE`.
#[cfg(not(target_os = "windows"))]
fn default_file() -> Option<PathBuf> {
    env::home_dir().map(|home| home.join(".pgpass"))
}

/// Where sqlx 0.9.1 looks after `PGPASSFILE`, found the way sqlx finds it.
#[cfg(target_os = "windows")]
fn default_file() -> Option<PathBuf> {
    use etcetera::BaseStrategy as _;
    etcetera::base_strategy::Windows::new()
        .ok()
        .map(|dirs| dirs.data_dir().join("postgresql").join("pgpass.conf"))
}

/// The number, from 1, of the first line sqlx would log in the file at
/// `path`. Like sqlx, it skips a file it cannot open and, on Linux, one that
/// others may read or write.
fn malformed_line(path: &Path) -> Option<usize> {
    let file = File::open(path).ok()?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if !file
            .metadata()
            .is_ok_and(|metadata| metadata.permissions().mode() & 0o77 == 0)
        {
            return None;
        }
    }
    first_malformed(BufReader::new(file))
}

/// sqlx's loop over the lines: a line starting with `#` is skipped before its
/// end of line is trimmed, and reading stops at the first line that is not
/// UTF-8, or at any read error.
fn first_malformed(mut reader: impl BufRead) -> Option<usize> {
    let mut line = String::new();
    let mut number = 0;
    while let Ok(read) = reader.read_line(&mut line) {
        if read == 0 {
            break;
        }
        number += 1;
        if !line.starts_with('#') {
            let trimmed = line.strip_suffix('\n').map_or(line.as_str(), |rest| {
                rest.strip_suffix('\r').unwrap_or(rest)
            });
            if is_malformed(trimmed) {
                return Some(number);
            }
        }
        line.clear();
    }
    None
}

/// sqlx's `load_password_from_line` fails, and sqlx logs the line, when the
/// line, neither blank nor a comment, ends before its password: it has fewer
/// than four `:` that no `\` escapes. sqlx compares the four fields before the
/// password in order and stops at the first that differs, so it may never
/// reach the end of a short line; here every line is read as if each field
/// matched.
fn is_malformed(line: &str) -> bool {
    if matches!(line.trim_end().chars().next(), None | Some('#')) {
        return false;
    }
    let mut rest = line;
    !(0..4).all(|_| skip_field(&mut rest))
}

/// sqlx's `find_next_field`: moves `line` past the next `:` that no `\`
/// escapes, or returns `false` when the line ends first.
fn skip_field(line: &mut &str) -> bool {
    let text = *line;
    let mut escaping = false;
    for (index, character) in text.char_indices() {
        if character == ':' && !escaping {
            *line = text.get(index + 1..).unwrap_or_default();
            return true;
        }
        escaping = character == '\\' && !escaping;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::{self, Write as _};
    use std::process::Command;
    use std::str::FromStr as _;
    use std::sync::Mutex;

    use sdk_auth_types::SecretString;
    use sqlx::postgres::PgConnectOptions;

    use super::*;
    use crate::PostgresConfig;
    use crate::test_log::logged;

    const CANARY: &str = "S3CR3T-CANARY";
    /// Set to a scratch directory in a child run; absent in the parent run.
    const CHILD: &str = "SDK_AUTH_TEST_PGPASS_CHILD";
    const URL: &str = "postgres://sdk@localhost/db";
    /// What sqlx logs before a line it cannot parse.
    const SQLX_WARNING: &str = "Malformed line in pgpass file";

    /// Lines with every field before the password `*`, so sqlx compares them
    /// all, and whether sqlx logs the line.
    const LINES: &[(&str, bool)] = &[
        ("*:*:*:*:pw", false),
        ("*:*:*:*:", false),
        ("*:*:*:*:p\\:w", false),
        ("*:*:*:*:pw:more", false),
        // An escaped `\` leaves the `:` after it unescaped.
        ("*:*:*:*\\\\:pw", false),
        ("#*:*", false),
        ("", false),
        ("   ", false),
        (CANARY, true),
        ("*:*:*:*", true),
        ("*:*:*", true),
        // An escaped `:` does not end the field.
        ("*:*:*:*\\:pw", true),
        // Only a `#` in the first column makes a comment.
        (" # note", true),
    ];

    #[test]
    fn a_line_is_malformed_when_it_ends_before_its_password() {
        for &(line, logs) in LINES {
            assert_eq!(is_malformed(line), logs, "{line:?}");
        }
    }

    #[test]
    fn lines_are_numbered_and_read_as_sqlx_reads_them() {
        assert_eq!(
            first_malformed(&b"# note\r\n*:*:*:*:pw\r\nbare\r\n"[..]),
            Some(3)
        );
        assert_eq!(first_malformed(&b"*:*:*:*:pw\nbare"[..]), Some(2));
        // The end of line goes before the line is read: `*:*:*:*` is short.
        assert_eq!(first_malformed(&b"*:*:*:*\r\n"[..]), Some(1));
        assert_eq!(first_malformed(&b"#bare\n\n   \n*:*:*:*:pw\n"[..]), None);
        assert_eq!(first_malformed(&b""[..]), None);
        // sqlx stops at a line that is not UTF-8 and never reads past it.
        assert_eq!(first_malformed(&b"*:*:*:*:pw\n\xff\nbare\n"[..]), None);
    }

    #[test]
    fn sqlx_reads_a_pgpass_file_only_without_a_password() -> Result<(), url::ParseError> {
        for (url, env_password, has) in [
            ("postgres://sdk@localhost/db", false, false),
            ("postgres://sdk@localhost/db?sslmode=require", false, false),
            ("postgres://sdk:pw@localhost/db", false, true),
            ("postgres://sdk@localhost/db?password=pw", false, true),
            ("postgres://sdk@localhost/db", true, true),
        ] {
            assert_eq!(
                sqlx_has_a_password(&Url::parse(url)?, env_password),
                has,
                "{url}"
            );
        }
        Ok(())
    }

    /// Writes a pgpass file sqlx reads: owner-only on Unix, as sqlx skips one
    /// that others can read on Linux.
    fn write_pgpass(path: &Path, text: &str) -> io::Result<()> {
        let _stale = std::fs::remove_file(path);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path)?.write_all(text.as_bytes())
    }

    /// The default file sqlx reads in a child run, whose `APPDATA` and `HOME`
    /// are `dir`.
    fn default_in(dir: &Path) -> PathBuf {
        if cfg!(target_os = "windows") {
            dir.join("postgresql").join("pgpass.conf")
        } else {
            dir.join(".pgpass")
        }
    }

    /// The crate forbids `unsafe`, so no test sets `PGPASSFILE` on itself: it
    /// runs this binary again as a child that runs only `test`, with
    /// `PGPASSFILE` and the default file in a scratch directory and no
    /// `PGPASSWORD`, and the child checks.
    fn run_child(test: &str) -> io::Result<()> {
        // Each child test gets its own directory: the parents run in parallel.
        let name = test.rsplit("::").next().unwrap_or(test);
        let dir = env::temp_dir().join(format!("sdk-auth-{}-{name}", std::process::id()));
        let _stale = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("postgresql"))?;
        let output = Command::new(env::current_exe()?)
            .args(["--exact", test, "--test-threads=1"])
            .env(CHILD, &dir)
            .env("PGPASSFILE", dir.join("pgpass.conf"))
            // Where sqlx finds the default file: `APPDATA` on Windows, `HOME`
            // elsewhere.
            .env("APPDATA", &dir)
            .env("HOME", &dir)
            .env_remove("PGPASSWORD")
            .output();
        let _removed = std::fs::remove_dir_all(&dir);
        let output = output?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        // The filter matched the test, so the child really ran the checks.
        assert!(stdout.contains("1 passed"), "{stdout}");
        Ok(())
    }

    #[test]
    fn a_pgpass_line_sqlx_would_log_refuses_the_configuration() -> io::Result<()> {
        let Some(dir) = env::var_os(CHILD).map(PathBuf::from) else {
            return run_child(
                "pgpass::tests::a_pgpass_line_sqlx_would_log_refuses_the_configuration",
            );
        };
        let pgpassfile = dir.join("pgpass.conf");
        let connect = || logged(|| PostgresConfig::new(SecretString::new(URL)).connect_options());

        // Pins `is_malformed` to sqlx: each line alone, every field matching.
        for &(line, logs) in LINES {
            write_pgpass(&pgpassfile, &format!("{line}\n"))?;
            let (_, raw) = logged(|| PgConnectOptions::from_str(URL));
            assert_eq!(raw.contains(SQLX_WARNING), logs, "{line:?}");
            assert_eq!(connect().0.is_err(), logs, "{line:?}");
        }

        // sqlx logs the line; the configuration is refused by number only.
        write_pgpass(
            &pgpassfile,
            &format!("# test\nelsewhere:*:*:*:pw\n{CANARY}\n"),
        )?;
        let (_, raw) = logged(|| PgConnectOptions::from_str(URL));
        assert!(raw.contains(CANARY), "sqlx did not log the line");
        let (result, log) = connect();
        let error = result.err();
        assert_eq!(
            error.as_ref().map(AuthError::code),
            Some(ErrorCode::Misconfigured)
        );
        assert!(error.is_some_and(|error| !format!("{error:?}").contains(CANARY)));
        assert!(!log.contains(CANARY), "the log repeats the line");
        assert!(
            log.contains("line=3") && log.contains("PGPASSFILE"),
            "{log}"
        );

        // sqlx reads the default file when `PGPASSFILE` gives no password.
        write_pgpass(&pgpassfile, "elsewhere:*:*:*:pw\n")?;
        write_pgpass(&default_in(&dir), &format!("{CANARY}\n"))?;
        let (_, raw) = logged(|| PgConnectOptions::from_str(URL));
        assert!(raw.contains(CANARY), "sqlx did not read the default file");
        let (result, log) = connect();
        assert!(result.is_err());
        assert!(!log.contains(CANARY), "the log repeats the line");
        assert!(log.contains("line=1") && log.contains("default"), "{log}");

        // With a password sqlx reads neither file.
        let with_password = "postgres://sdk:pw@localhost/db";
        assert!(
            PostgresConfig::new(SecretString::new(with_password))
                .connect_options()
                .is_ok()
        );
        Ok(())
    }

    /// Collects what reaches the `log` crate.
    struct Capture(Mutex<Vec<String>>);

    impl log::Log for Capture {
        fn enabled(&self, _metadata: &log::Metadata<'_>) -> bool {
            true
        }

        fn log(&self, record: &log::Record<'_>) {
            if let Ok(mut lines) = self.0.lock() {
                lines.push(record.args().to_string());
            }
        }

        fn flush(&self) {}
    }

    /// Setting a tracing dispatcher, even a scoped one, turns off tracing's
    /// fallback to `log` for the whole process. The pgpass check sets none, so
    /// an application that logs only through `log` keeps every event. The
    /// child starts with no dispatcher ever set.
    #[test]
    fn a_log_only_application_keeps_tracing_events_after_connect_options() -> io::Result<()> {
        static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));
        let Some(dir) = env::var_os(CHILD).map(PathBuf::from) else {
            return run_child(
                "pgpass::tests::a_log_only_application_keeps_tracing_events_after_connect_options",
            );
        };
        log::set_logger(&CAPTURE).map_err(|_| io::Error::other("a logger is already set"))?;
        log::set_max_level(log::LevelFilter::Trace);
        write_pgpass(&dir.join("pgpass.conf"), "elsewhere:*:*:*:pw\n")?;

        assert!(
            PostgresConfig::new(SecretString::new(URL))
                .connect_options()
                .is_ok()
        );
        assert!(!tracing::dispatcher::has_been_set());
        tracing::warn!("an event after connect_options");
        let lines = CAPTURE
            .0
            .lock()
            .map(|lines| lines.clone())
            .map_err(|_| io::Error::other("capture poisoned"))?;
        assert!(
            lines
                .iter()
                .any(|line| line.contains("an event after connect_options")),
            "{lines:?}"
        );
        Ok(())
    }
}
