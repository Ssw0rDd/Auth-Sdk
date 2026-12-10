//! Readiness (`GET /readyz`) and the `health` command.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use sdk_auth::AuthError;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Mutex;
use tokio::time::Instant;

/// One dependency check (the store, Redis).
pub type Probe =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), AuthError>> + Send>> + Send + Sync>;

/// Answers "can this replica serve requests?", at most once per `ttl`.
///
/// Every probe of a pass runs under one lock, so a burst of `/readyz` calls
/// costs one database round trip per `ttl`, never one per call: the public
/// endpoint cannot be used to load the database.
pub struct Readiness {
    probes: Vec<Probe>,
    ttl: Duration,
    timeout: Duration,
    last: Mutex<Option<(Instant, bool)>>,
}

impl Readiness {
    /// Caches each answer for 1 s; a pass slower than 2 s is "not ready".
    #[must_use]
    pub fn new(probes: Vec<Probe>) -> Self {
        Self {
            probes,
            ttl: Duration::from_secs(1),
            timeout: Duration::from_secs(2),
            last: Mutex::new(None),
        }
    }

    /// Whether every probe passed (cached for the configured time).
    pub async fn ready(&self) -> bool {
        let mut last = self.last.lock().await;
        if let Some((at, ready)) = *last
            && at.elapsed() < self.ttl
        {
            return ready;
        }
        let ready = tokio::time::timeout(self.timeout, async {
            for probe in &self.probes {
                if probe().await.is_err() {
                    return false;
                }
            }
            true
        })
        .await
        .unwrap_or(false);
        *last = Some((Instant::now(), ready));
        ready
    }
}

/// Where `health` connects for a server listening on `listen`: the same
/// port on loopback when the server listens on every interface.
#[must_use]
pub const fn probe_address(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// `GET path` over plain HTTP/1.1 within `timeout`; the status code.
/// Enough for a container health check without curl in the image.
pub async fn http_status(
    address: SocketAddr,
    path: &str,
    timeout: Duration,
) -> std::io::Result<u16> {
    tokio::time::timeout(timeout, async {
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let mut head = Vec::with_capacity(64);
        let mut byte = [0_u8; 1];
        while head.len() < 64 && !head.ends_with(b"\r\n") {
            if stream.read(&mut byte).await? == 0 {
                break;
            }
            head.extend_from_slice(&byte);
        }
        let line = String::from_utf8_lossy(&head);
        line.split(' ')
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .filter(|_| line.starts_with("HTTP/1."))
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "not HTTP"))
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "health check timed out"))?
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn counting(calls: &Arc<AtomicUsize>, result: Result<(), AuthError>) -> Probe {
        let calls = Arc::clone(calls);
        Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            let result = result.clone();
            Box::pin(async move { result })
        })
    }

    #[tokio::test]
    async fn readiness_is_cached_and_fails_closed() {
        let calls = Arc::new(AtomicUsize::new(0));
        let healthy = Readiness::new(vec![counting(&calls, Ok(()))]);
        for _ in 0..50 {
            assert!(healthy.ready().await);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one pass per second");

        let failing = Readiness::new(vec![
            counting(&calls, Ok(())),
            counting(&calls, Err(AuthError::storage_unavailable())),
        ]);
        assert!(!failing.ready().await);

        let stuck: Probe = Arc::new(|| Box::pin(std::future::pending()));
        let mut slow = Readiness::new(vec![stuck]);
        slow.timeout = Duration::from_millis(20);
        assert!(!slow.ready().await);
    }

    #[test]
    fn the_probe_targets_loopback_for_wildcard_listeners() {
        let parse = |text: &str| text.parse::<SocketAddr>().ok();
        assert_eq!(
            parse("0.0.0.0:8080").map(probe_address),
            parse("127.0.0.1:8080")
        );
        assert_eq!(parse("[::]:8080").map(probe_address), parse("[::1]:8080"));
        assert_eq!(
            parse("10.0.0.5:9000").map(probe_address),
            parse("10.0.0.5:9000")
        );
    }
}
