//! `sdk-auth-server keygen --out <dir>`: a fresh root key and the webhook
//! secret, one file per variable. With `--legacy`, one key per purpose in
//! place of the root.
//!
//! Each key goes to `<dir>/<VARIABLE>`, read back through `<VARIABLE>_FILE`.
//! Keys that only work next to another setting (the webhook secret needs
//! `SDK_AUTH_DELIVERY_WEBHOOK_URL`) are written too, but their lines are
//! printed commented out with that requirement, so pasting the output as is
//! starts.
//! The command never prints a key, never overwrites a file (an existing one
//! stops it before anything is written) and, on Unix, creates the directory
//! `0700` and the files `0600`. On Windows the files inherit the directory's
//! ACL: keep `<dir>` outside shared folders.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand_core::{OsRng, RngCore as _};
use sdk_auth::webhook::WebhookSecret;
use sdk_auth::{AuthError, ErrorCode};
use zeroize::Zeroizing;

/// What each generated file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// Base64 of 32 random bytes.
    Random32,
    /// `whsec_` and base64 of 32 random bytes.
    WebhookSecret,
}

/// A variable `keygen` writes a file for, what the file holds, and what the
/// variable needs besides itself.
pub type GeneratedKey = (&'static str, KeyKind, Option<&'static str>);

const WEBHOOK_SECRET: GeneratedKey = (
    "SDK_AUTH_DELIVERY_WEBHOOK_SECRET",
    KeyKind::WebhookSecret,
    Some("with SDK_AUTH_DELIVERY_WEBHOOK_URL"),
);

/// What `keygen` writes. With [`GENERATED_LEGACY`], every `random-32`
/// variable of the catalog plus the delivery webhook secret.
pub const GENERATED: &[GeneratedKey] = &[
    ("SDK_AUTH_ROOT_KEY_B64", KeyKind::Random32, None),
    WEBHOOK_SECRET,
];

/// What `keygen --legacy` writes: one key per purpose.
pub const GENERATED_LEGACY: &[GeneratedKey] = &[
    ("SDK_AUTH_VAULT_KEY_B64", KeyKind::Random32, None),
    ("SDK_AUTH_BFF_KEY_B64", KeyKind::Random32, None),
    ("SDK_AUTH_BFF_INDEX_KEY_B64", KeyKind::Random32, None),
    ("SDK_AUTH_NETWORK_HASH_KEY_B64", KeyKind::Random32, None),
    (
        "SDK_AUTH_REDIS_PRIVACY_KEY_B64",
        KeyKind::Random32,
        Some("with SDK_AUTH_REDIS_URL"),
    ),
    (
        "SDK_AUTH_EMAIL_OTP_KEY_B64",
        KeyKind::Random32,
        Some("with email one-time codes (email_otp in SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS)"),
    ),
    WEBHOOK_SECRET,
];

fn failure(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

fn material(kind: KeyKind) -> Result<Zeroizing<String>, AuthError> {
    match kind {
        KeyKind::Random32 => {
            let mut bytes = Zeroizing::new([0_u8; 32]);
            OsRng
                .try_fill_bytes(bytes.as_mut_slice())
                .map_err(|_| AuthError::crypto_failure())?;
            Ok(Zeroizing::new(STANDARD.encode(bytes.as_slice())))
        }
        KeyKind::WebhookSecret => WebhookSecret::generate().map(|(_, encoded)| encoded),
    }
}

/// Writes every key of `keys` ([`GENERATED`] or [`GENERATED_LEGACY`]) into
/// `dir` and returns the `_FILE` lines to put in the environment (paths only); conditional ones come
/// commented out after a line saying what they need.
pub fn generate(dir: &Path, keys: &[GeneratedKey]) -> Result<Vec<String>, AuthError> {
    create_private_dir(dir)?;
    // Absolute, so the printed paths work from any directory; unlike
    // `canonicalize`, without the Windows verbatim-path prefix.
    let dir =
        std::path::absolute(dir).map_err(|_| failure("the key directory cannot be resolved"))?;
    // Checked before writing anything, so a refusal leaves no partial set. Both
    // formats count: a root next to per-purpose keys is an adoption, with an
    // order of its own, and never a side effect of running this again.
    for (name, _, _) in GENERATED.iter().chain(GENERATED_LEGACY) {
        if fs::symlink_metadata(dir.join(name)).is_ok() {
            return Err(failure(
                "a key file already exists in the directory; keygen never overwrites",
            ));
        }
    }
    let mut written: Vec<PathBuf> = Vec::with_capacity(keys.len());
    let mut lines = Vec::with_capacity(keys.len() * 2);
    for (name, kind, needs) in keys {
        let path = dir.join(name);
        if let Err(error) = material(*kind).and_then(|key| write_new(&path, &key)) {
            for done in &written {
                let _ = fs::remove_file(done);
            }
            return Err(error);
        }
        match needs {
            None => lines.push(format!("{name}_FILE={}", shown(&path))),
            Some(needs) => {
                lines.push(format!("# {needs}:"));
                lines.push(format!("# {name}_FILE={}", shown(&path)));
            }
        }
        written.push(path);
    }
    Ok(lines)
}

/// The path as it goes into a `_FILE` line. On Windows the separators are `/`,
/// which Windows accepts and which `. ./sdk-auth.env` in a POSIX shell does not
/// eat the way it eats a backslash.
fn shown(path: &Path) -> String {
    let text = path.display().to_string();
    if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text
    }
}

fn create_private_dir(dir: &Path) -> Result<(), AuthError> {
    if let Ok(metadata) = fs::symlink_metadata(dir) {
        if !metadata.is_dir() {
            return Err(failure("the key directory path is not a directory"));
        }
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|_| failure("the key directory cannot be created"))
}

/// Creates `path` exclusively (an existing file or link fails) and writes.
fn write_new(path: &Path, content: &str) -> Result<(), AuthError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| failure("a key file cannot be created"))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|_| failure("a key file cannot be written"))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use sdk_auth::env::secret_var;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        std::env::temp_dir().join(format!(
            "sdk-auth-keygen-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[cfg(windows)]
    #[test]
    fn a_printed_path_has_no_backslash_on_windows() -> Result<(), AuthError> {
        let lines = generate(&scratch("slashes").join("keys"), GENERATED_LEGACY)?;
        for line in lines.iter().filter(|line| line.contains("_FILE=")) {
            assert!(!line.contains('\\'), "{line}");
        }
        Ok(())
    }

    #[test]
    fn keys_are_written_once_and_read_back_through_file_variables() -> Result<(), AuthError> {
        let dir = scratch("roundtrip").join("keys");
        let lines = generate(&dir, GENERATED_LEGACY)?;
        let mut env = HashMap::new();
        let mut values = BTreeSet::new();
        let mut active = 0;
        for line in &lines {
            let assignment = line.strip_prefix("# ").unwrap_or(line);
            let Some((name, path)) = assignment.split_once('=') else {
                assert!(line.starts_with("# with ") && line.ends_with(':'), "{line}");
                continue;
            };
            assert!(name.ends_with("_FILE"));
            assert!(Path::new(path).is_absolute(), "{path}");
            if !line.starts_with('#') {
                active += 1;
            }
            env.insert(name.to_owned(), path.to_owned());
        }
        // Lines that work alone are active; the rest wait for their setting.
        assert_eq!(
            active,
            GENERATED_LEGACY
                .iter()
                .filter(|(_, _, needs)| needs.is_none())
                .count()
        );
        assert_eq!(env.len(), GENERATED_LEGACY.len());
        for (name, kind, _) in GENERATED_LEGACY {
            let value = secret_var(&env, name)?.ok_or_else(AuthError::invalid_input)?;
            match kind {
                KeyKind::Random32 => {
                    sdk_auth::keys::secret_from_base64(&value)?;
                }
                KeyKind::WebhookSecret => {
                    assert!(value.starts_with("whsec_"));
                    WebhookSecret::parse(&value)?;
                }
            }
            // No line carries key material.
            assert!(lines.iter().all(|line| !line.contains(value.as_str())));
            values.insert(value.to_string());
        }
        assert_eq!(
            values.len(),
            GENERATED_LEGACY.len(),
            "every key is distinct"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |path: &Path| {
                fs::metadata(path).map(|metadata| metadata.permissions().mode() & 0o777)
            };
            assert_eq!(mode(&dir).ok(), Some(0o700));
            assert_eq!(mode(&dir.join(GENERATED_LEGACY[0].0)).ok(), Some(0o600));
        }

        // A second run refuses and leaves the first set untouched.
        let before = fs::read(dir.join(GENERATED_LEGACY[0].0)).ok();
        assert!(generate(&dir, GENERATED_LEGACY).is_err());
        assert_eq!(fs::read(dir.join(GENERATED_LEGACY[0].0)).ok(), before);
        let _ = fs::remove_dir_all(scratch("roundtrip"));
        Ok(())
    }

    #[test]
    fn one_existing_file_stops_the_whole_run() -> Result<(), AuthError> {
        let dir = scratch("partial");
        fs::create_dir_all(&dir).map_err(|_| AuthError::invalid_input())?;
        let last = GENERATED_LEGACY[GENERATED_LEGACY.len() - 1].0;
        fs::write(dir.join(last), "keep me").map_err(|_| AuthError::invalid_input())?;
        assert!(generate(&dir, GENERATED_LEGACY).is_err());
        for (name, _, _) in &GENERATED_LEGACY[..GENERATED_LEGACY.len() - 1] {
            assert!(!dir.join(name).exists(), "{name} was written");
        }
        assert_eq!(
            fs::read_to_string(dir.join(last)).ok().as_deref(),
            Some("keep me")
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn a_directory_holding_the_other_format_is_refused() -> Result<(), AuthError> {
        for (held, asked) in [(GENERATED_LEGACY, GENERATED), (GENERATED, GENERATED_LEGACY)] {
            let dir = scratch("mixed");
            fs::create_dir_all(&dir).map_err(|_| AuthError::invalid_input())?;
            fs::write(dir.join(held[0].0), "keep me").map_err(|_| AuthError::invalid_input())?;
            assert!(generate(&dir, asked).is_err());
            assert_eq!(fs::read_dir(&dir).map(Iterator::count).ok(), Some(1));
            let _ = fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    #[test]
    fn a_file_in_place_of_the_directory_is_refused() -> Result<(), AuthError> {
        let path = scratch("not-a-dir");
        fs::write(&path, "x").map_err(|_| AuthError::invalid_input())?;
        assert!(generate(&path, GENERATED_LEGACY).is_err());
        let _ = fs::remove_file(&path);
        Ok(())
    }
}
