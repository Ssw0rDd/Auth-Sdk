//! The Pwned Passwords client against a loopback stand-in: what leaves the
//! process, which answers count, why an answer is refused, the one client
//! behind every lookup, and the address guard.
#![cfg(feature = "breach-check")]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sdk_auth::breach::HibpBreachChecker;
use sdk_auth::{AuthError, BreachUnavailable, ErrorCode, PasswordBreachChecker};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// SHA-1 of the canary password `Breached-Canary-2026!`, upper-case hex.
const CANARY_SHA1: &str = "208B29B63082481921FAF28765DC06799FDDCBAF";
const CANARY_SUFFIX: &str = "9B63082481921FAF28765DC06799FDDCBAF";
const PADDING: &str = "0018A45C4D1DEF81644B54AB7F969B88D65:0";

type Heads = Arc<Mutex<Vec<String>>>;
type Answer = Arc<dyn Fn() -> Vec<u8> + Send + Sync>;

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

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A loopback server answering every request with `answer()` and keeping
/// each request head.
async fn stub(answer: Answer) -> Result<(u16, Heads), AuthError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| failure())?;
    let port = listener.local_addr().map_err(|_| failure())?.port();
    let heads: Heads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&heads);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut head = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => head.extend_from_slice(chunk.get(..read).unwrap_or_default()),
                }
            }
            if let Ok(mut seen) = seen.lock() {
                seen.push(String::from_utf8_lossy(&head).into_owned());
            }
            let _ = socket.write_all(&answer()).await;
            let _ = socket.shutdown().await;
        }
    });
    Ok((port, heads))
}

fn checker(port: u16) -> Result<HibpBreachChecker, AuthError> {
    HibpBreachChecker::with_url(&format!("http://127.0.0.1:{port}/range/"), true)
}

fn heads(seen: &Heads) -> Vec<String> {
    seen.lock().map(|seen| seen.clone()).unwrap_or_default()
}

#[tokio::test]
async fn only_five_hex_digits_leave_with_padding_requested() -> Result<(), AuthError> {
    let body = format!("{PADDING}\r\n{CANARY_SUFFIX}:3\r\n");
    let (port, seen) = stub(Arc::new(move || ok(&body))).await?;
    let checker = checker(port)?;
    assert_eq!(checker.check(&digest(CANARY_SHA1)?).await, Ok(true));
    let heads = heads(&seen);
    let [head] = heads.as_slice() else {
        return Err(failure());
    };
    // Upper-case hex on the wire, and nothing of the rest of the hash.
    assert!(head.starts_with("GET /range/208B2 HTTP/1.1\r\n"), "{head}");
    let lowered = head.to_ascii_lowercase();
    assert!(lowered.contains("\r\nadd-padding: true\r\n"), "{head}");
    assert!(lowered.contains("\r\nuser-agent: sdk-auth/"), "{head}");
    assert!(!head.contains(&CANARY_SUFFIX[..8]), "{head}");
    Ok(())
}

#[tokio::test]
async fn padding_and_counts_below_the_minimum_are_not_a_breach() -> Result<(), AuthError> {
    let padded = format!("{CANARY_SUFFIX}:0\r\n{PADDING}\r\n");
    let (port, _) = stub(Arc::new(move || ok(&padded))).await?;
    assert_eq!(checker(port)?.check(&digest(CANARY_SHA1)?).await, Ok(false));

    let three = format!("{CANARY_SUFFIX}:3\r\n");
    let (port, _) = stub(Arc::new(move || ok(&three))).await?;
    assert_eq!(
        checker(port)?
            .min_count(5)?
            .check(&digest(CANARY_SHA1)?)
            .await,
        Ok(false)
    );
    assert_eq!(
        checker(port)?
            .min_count(3)?
            .check(&digest(CANARY_SHA1)?)
            .await,
        Ok(true)
    );
    Ok(())
}

/// Two lookups share one client: with a source that keeps the connection
/// open, the second goes over the first one's connection. A client per
/// lookup could never do that.
#[tokio::test]
async fn every_lookup_goes_through_one_client() -> Result<(), AuthError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| failure())?;
    let port = listener.local_addr().map_err(|_| failure())?.port();
    let connections = Arc::new(Mutex::new(0_usize));
    let counted = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            if let Ok(mut count) = counted.lock() {
                *count += 1;
            }
            tokio::spawn(async move {
                let body = format!("{CANARY_SUFFIX}:3\r\n");
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let mut head = Vec::new();
                let mut chunk = [0_u8; 1024];
                loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(chunk.get(..read).unwrap_or_default()),
                    }
                    // One answer per request head; the connection stays open.
                    while let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
                        head.drain(..end + 4);
                        if socket.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    let checker = checker(port)?;
    assert_eq!(checker.check(&digest(CANARY_SHA1)?).await, Ok(true));
    let other = format!("FFFFF{CANARY_SUFFIX}");
    assert_eq!(checker.check(&digest(&other)?).await, Ok(true));
    assert_eq!(connections.lock().map(|count| *count).ok(), Some(1));
    Ok(())
}

#[tokio::test]
async fn an_answer_out_of_shape_is_an_outage() -> Result<(), AuthError> {
    let redirect: Answer = Arc::new(|| {
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/range/208B2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
    });
    let huge: Answer = Arc::new(|| {
        let line = format!("{CANARY_SUFFIX}:3\r\n");
        let body = line.repeat(10 * 1024 * 1024 / line.len());
        ok(&body)
    });
    let html: Answer = Arc::new(|| ok("<html><body>maintenance</body></html>"));
    let empty: Answer = Arc::new(|| ok(""));
    let server_error: Answer = Arc::new(|| {
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec()
    });
    for (name, answer, reason) in [
        ("302", redirect, BreachUnavailable::Status),
        ("10 MB", huge, BreachUnavailable::Shape),
        ("html", html, BreachUnavailable::Shape),
        ("empty", empty, BreachUnavailable::Shape),
        ("503", server_error, BreachUnavailable::Status),
    ] {
        let (port, seen) = stub(answer).await?;
        let checker = checker(port)?;
        assert_eq!(
            checker.check(&digest(CANARY_SHA1)?).await,
            Err(reason),
            "{name}"
        );
        // Every lookup asks the source again.
        assert_eq!(
            checker.check(&digest(CANARY_SHA1)?).await,
            Err(reason),
            "{name}"
        );
        assert_eq!(heads(&seen).len(), 2, "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn a_silent_source_times_out() -> Result<(), AuthError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| failure())?;
    let port = listener.local_addr().map_err(|_| failure())?.port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let checker = checker(port)?.timeout(Duration::from_millis(500))?;
    let started = Instant::now();
    assert_eq!(
        checker.check(&digest(CANARY_SHA1)?).await,
        Err(BreachUnavailable::Timeout)
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    Ok(())
}

#[tokio::test]
async fn loopback_needs_the_flag_and_a_url_that_names_it() -> Result<(), AuthError> {
    let body = format!("{CANARY_SUFFIX}:3\r\n");
    let (port, seen) = stub(Arc::new(move || ok(&body))).await?;
    // A name for this host is refused when configured without the flag,
    // rather than failing at every lookup.
    for url in [
        format!("https://localhost:{port}/range/"),
        format!("http://localhost:{port}/range/"),
    ] {
        assert_eq!(
            HibpBreachChecker::with_url(&url, false)
                .err()
                .map(|error| error.code()),
            Some(ErrorCode::Misconfigured),
            "{url}"
        );
    }
    // With the flag, the name reaches the stand-in.
    let checker = HibpBreachChecker::with_url(&format!("http://localhost:{port}/range/"), true)?;
    assert_eq!(checker.check(&digest(CANARY_SHA1)?).await, Ok(true));
    assert_eq!(heads(&seen).len(), 1);
    Ok(())
}
