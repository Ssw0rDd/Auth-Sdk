//! Test-only RFC 6238 proof generation shared by adapter contracts.

// Exercises are public so database adapters can call them through
// `sdk_auth_testing::contracts`; the exercise names document them.
#![allow(missing_docs)]

use hmac::{Hmac, KeyInit as _, Mac as _};
use sdk_auth_error::AuthError;
use sha1::Sha1;

pub fn test_totp(base32: &str, unix_seconds: i64) -> Result<String, AuthError> {
    let seed = decode_base32(base32)?;
    let counter = u64::try_from(unix_seconds).map_err(|_| AuthError::crypto_failure())? / 30;
    let mut mac = Hmac::<Sha1>::new_from_slice(&seed).map_err(|_| AuthError::crypto_failure())?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", binary % 1_000_000))
}

fn decode_base32(value: &str) -> Result<Vec<u8>, AuthError> {
    let mut output = Vec::with_capacity(value.len() * 5 / 8);
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in value.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(AuthError::invalid_input()),
        };
        buffer = (buffer << 5) | u32::from(digit);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if output.len() == 20 {
        Ok(output)
    } else {
        Err(AuthError::invalid_input())
    }
}
