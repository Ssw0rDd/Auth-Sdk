//! `sdk-auth-server`: see the crate README.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use sdk_auth::env::ProcessEnv;
use sdk_auth::types::SecretString;
use sdk_auth::{AuthError, ErrorCode};
use sdk_auth_server::config::{LogSettings, ServerConfig};
use sdk_auth_server::{app, keygen, probe};

const USAGE: &str = "\
usage: sdk-auth-server <command>

commands:
  serve               run the server (configuration from the environment)
  migrate             apply the store's schema migrations and exit
  reseal              seal again, with the key in use, what older keys sealed;
                      run it before removing an older key
  verify-backup <file>
                      check that <file>, a copy of the root key or keyring
                      file, holds the key in use, and record it
  keygen --out <dir> [--legacy]
                      write a fresh root key to <dir>, and the webhook
                      secret; prints the *_FILE lines, never a key.
                      --legacy writes one key per purpose instead
  health              exit 0 when the local server answers GET /readyz with 200
  --version           print the version

Variables: docs/config/env.schema.json";

enum Command {
    Serve,
    Migrate,
    Reseal,
    VerifyBackup { file: PathBuf },
    Keygen { dir: PathBuf, legacy: bool },
    Health,
    Version,
    Help,
}

fn parse(args: &[String]) -> Option<Command> {
    match args {
        [command] if command == "serve" => Some(Command::Serve),
        [command] if command == "migrate" => Some(Command::Migrate),
        [command] if command == "reseal" => Some(Command::Reseal),
        [command, file] if command == "verify-backup" && !file.is_empty() => {
            Some(Command::VerifyBackup {
                file: PathBuf::from(file),
            })
        }
        [command] if command == "health" => Some(Command::Health),
        [command] if command == "--version" || command == "-V" => Some(Command::Version),
        [command] if command == "--help" || command == "-h" || command == "help" => {
            Some(Command::Help)
        }
        [command, flag, dir, rest @ ..]
            if command == "keygen" && flag == "--out" && !dir.is_empty() =>
        {
            let legacy = match rest {
                [] => false,
                [flag] if flag == "--legacy" => true,
                _ => return None,
            };
            Some(Command::Keygen {
                dir: PathBuf::from(dir),
                legacy,
            })
        }
        _ => None,
    }
}

fn init_logging(settings: LogSettings) {
    let Some(level) = settings.level else {
        return;
    };
    let builder = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_writer(std::io::stderr);
    // A second subscriber cannot be installed; the first one stays.
    let _ = if settings.json {
        builder.json().try_init()
    } else {
        builder.with_ansi(false).try_init()
    };
}

/// Prints the error's fixed message: it names the variable at fault and
/// never carries a value.
fn fail(error: &AuthError) -> ExitCode {
    eprintln!("sdk-auth-server: {error} ({})", error.code().as_str());
    ExitCode::FAILURE
}

async fn run(command: Command) -> Result<(), AuthError> {
    match command {
        Command::Serve => {
            let config = ServerConfig::from_env(&ProcessEnv)?;
            app::serve(&ProcessEnv, config, app::termination()).await
        }
        Command::Migrate => {
            sdk_auth::env::migrate(&ProcessEnv).await?;
            println!("migrations applied");
            Ok(())
        }
        Command::Reseal => {
            let config = ServerConfig::from_env(&ProcessEnv)?;
            let (factors, passwords, key) = app::reseal(&ProcessEnv, &config).await?;
            println!("resealed {factors} second factors and {passwords} passwords under {key}");
            Ok(())
        }
        Command::VerifyBackup { file } => {
            let config = ServerConfig::from_env(&ProcessEnv)?;
            let backup = std::fs::read_to_string(file).map(SecretString::new);
            let backup = backup.map_err(|_| {
                AuthError::new(
                    ErrorCode::Misconfigured,
                    "the backup file cannot be read",
                    false,
                )
            })?;
            let key = app::verify_backup(&ProcessEnv, &config, &backup).await?;
            println!("the backup holds {key}, the key in use");
            Ok(())
        }
        Command::Health => {
            let listen = ServerConfig::listen_address(&ProcessEnv)?;
            match probe::http_status(
                probe::probe_address(listen),
                "/readyz",
                Duration::from_secs(3),
            )
            .await
            {
                Ok(200) => Ok(()),
                _ => Err(AuthError::dependency_unavailable()),
            }
        }
        Command::Keygen { dir, legacy } => {
            println!("# sdk-auth-server keygen: key files, never the keys themselves.");
            let keys = if legacy {
                keygen::GENERATED_LEGACY
            } else {
                keygen::GENERATED
            };
            for line in keygen::generate(&dir, keys)? {
                println!("{line}");
            }
            if !legacy {
                println!(
                    "SDK_AUTH_ROOT_KEY_GENERATION=1\n# A deployment that already has keys: keep them, and first give every instance\n# this root with SDK_AUTH_ROOT_KEY_STATE=standby."
                );
            }
            println!(
                "# A new realm id (not a secret); keep it for the life of the deployment:\nSDK_AUTH_REALM_ID={}",
                sdk_auth::types::RealmId::new()
            );
            Ok(())
        }
        Command::Version => {
            println!("sdk-auth-server {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = parse(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match LogSettings::from_env(&ProcessEnv) {
        Ok(settings) => init_logging(settings),
        Err(error) => return fail(&error),
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("sdk-auth-server: cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(command)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn only_exact_commands_parse() {
        assert!(matches!(parse(&args("serve")), Some(Command::Serve)));
        assert!(matches!(parse(&args("migrate")), Some(Command::Migrate)));
        assert!(matches!(parse(&args("health")), Some(Command::Health)));
        assert!(matches!(parse(&args("reseal")), Some(Command::Reseal)));
        assert!(matches!(
            parse(&args("verify-backup copy.json")),
            Some(Command::VerifyBackup { file }) if file.as_os_str() == "copy.json"
        ));
        assert!(parse(&args("verify-backup")).is_none());
        assert!(matches!(
            parse(&args("keygen --out keys")),
            Some(Command::Keygen { dir, legacy: false }) if dir.as_os_str() == "keys"
        ));
        assert!(matches!(
            parse(&args("keygen --out keys --legacy")),
            Some(Command::Keygen { dir, legacy: true }) if dir.as_os_str() == "keys"
        ));
        for bad in [
            "",
            "serve now",
            "keygen",
            "keygen keys",
            "keygen --out",
            "keygen --out keys --root",
            "keygen --out keys --legacy now",
            "keygen --legacy --out keys",
            "Serve",
        ] {
            assert!(parse(&args(bad)).is_none(), "{bad:?}");
        }
    }
}
