//! The shared vectors of `security/conformance/argon2-floor.json`: which Argon2id
//! parameters the OWASP equivalence table accepts, and which of those the ASVS 5.0
//! appendix C also approves. The Node binding and the server's environment parser
//! read the same file.

use sdk_auth_crypto::{Argon2PasswordEngine, Argon2Settings};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    name: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    accepted: bool,
    asvs_appendix_c: Option<bool>,
}

#[test]
fn the_shared_argon2_vectors_hold() -> Result<(), Box<dyn std::error::Error>> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../security/conformance/argon2-floor.json"
    );
    let vectors: Vec<Vector> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    assert!(vectors.iter().any(|vector| vector.accepted));
    assert!(vectors.iter().any(|vector| !vector.accepted));
    for vector in &vectors {
        let settings = Argon2Settings {
            memory_kib: vector.memory_kib,
            iterations: vector.iterations,
            parallelism: vector.parallelism,
        };
        assert_eq!(
            settings.validate().is_ok(),
            vector.accepted,
            "{}",
            vector.name
        );
        if let Some(expected) = vector.asvs_appendix_c {
            assert_eq!(
                settings.meets_asvs_appendix_c(),
                expected,
                "{}",
                vector.name
            );
        }
        if !vector.accepted {
            assert!(
                Argon2PasswordEngine::new(settings).is_err(),
                "{}",
                vector.name
            );
        }
    }
    Ok(())
}
