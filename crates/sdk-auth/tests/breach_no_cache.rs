//! The Pwned Passwords client keeps no answers between lookups: a second
//! lookup of the same prefix opens a second connection and takes as long as
//! the first, so the time of a lookup tells nothing about which prefixes
//! were asked before (the timing oracle of review item M1).
#![cfg(feature = "breach-check")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sdk_auth::breach::HibpBreachChecker;
use sdk_auth::{AuthError, ErrorCode, PasswordBreachChecker};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// SHA-1 of the canary password `Breached-Canary-2026!`, upper-case hex.
const CANARY_SHA1: &str = "208B29B63082481921FAF28765DC06799FDDCBAF";
const CANARY_SUFFIX: &str = "9B63082481921FAF28765DC06799FDDCBAF";
/// How long the stand-in holds each answer; a lookup served from memory would
/// come back well under this.
const DELAY: Duration = Duration::from_millis(300);
/// The floor for the second lookup: far under the delay, far over a cache hit.
const FLOOR: Duration = Duration::from_millis(200);

fn failure() -> AuthError {
    AuthError::new(ErrorCode::Internal, "breach test harness failed", false)
}

fn digest(hex: &str) -> Result<Zeroizing<[u8; 20]>, AuthError> {
    let mut bytes = Zeroizing::new([0_u8; 20]);
    for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| failure())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| failure())?;
    }
    Ok(bytes)
}

/// A loopback server that answers after `DELAY` and counts the connections.
async fn slow_stub() -> Result<(u16, Arc<AtomicUsize>), AuthError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| failure())?;
    let port = listener.local_addr().map_err(|_| failure())?.port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(chunk.get(..read).unwrap_or_default()),
                    }
                }
                tokio::time::sleep(DELAY).await;
                let body = format!("{CANARY_SUFFIX}:3\r\n");
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(answer.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Ok((port, connections))
}

#[tokio::test]
async fn a_second_lookup_of_the_same_prefix_opens_its_own_connection() -> Result<(), AuthError> {
    let (port, connections) = slow_stub().await?;
    let checker = HibpBreachChecker::with_url(&format!("http://127.0.0.1:{port}/range/"), true)?;
    assert_eq!(checker.check(&digest(CANARY_SHA1)?).await, Ok(true));
    assert_eq!(checker.check(&digest(CANARY_SHA1)?).await, Ok(true));
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn a_second_lookup_of_the_same_prefix_is_not_faster_than_the_floor() -> Result<(), AuthError>
{
    let (port, _) = slow_stub().await?;
    let checker = HibpBreachChecker::with_url(&format!("http://127.0.0.1:{port}/range/"), true)?;
    assert_eq!(checker.check(&digest(CANARY_SHA1)?).await, Ok(true));
    // Another suffix under the same prefix: the case a prefix cache would answer.
    let sibling = format!("208B2{}", "0".repeat(35));
    let started = Instant::now();
    assert_eq!(checker.check(&digest(&sibling)?).await, Ok(false));
    assert!(
        started.elapsed() >= FLOOR,
        "answered in {:?}",
        started.elapsed()
    );
    Ok(())
}
