//! `probe::http_status`, what the `health` command runs inside a container:
//! a status line is read, anything else is an error, and nothing waits
//! longer than its timeout.

use std::net::SocketAddr;
use std::time::Duration;

use sdk_auth_server::probe::http_status;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// A loopback server that reads the request, then answers `reply` (or holds
/// the connection open when `None`). Returns its address and the request.
async fn server(
    reply: Option<&'static [u8]>,
) -> std::io::Result<(SocketAddr, tokio::sync::oneshot::Receiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (seen, request) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = vec![0_u8; 1_024];
        let read = stream.read(&mut buffer).await.unwrap_or(0);
        let _ = seen.send(String::from_utf8_lossy(&buffer[..read]).into_owned());
        match reply {
            Some(bytes) => {
                let _ = stream.write_all(bytes).await;
                let _ = stream.shutdown().await;
            }
            None => tokio::time::sleep(Duration::from_secs(5)).await,
        }
    });
    Ok((address, request))
}

#[tokio::test]
async fn the_status_code_of_the_response_is_returned() -> TestResult {
    let (address, request) = server(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")).await?;
    let status = http_status(address, "/readyz", Duration::from_secs(2)).await?;
    assert_eq!(status, 200);
    let sent = request.await?;
    assert!(sent.starts_with("GET /readyz HTTP/1.1\r\n"), "{sent}");
    assert!(sent.contains("Connection: close"), "{sent}");

    let (address, _) = server(Some(b"HTTP/1.0 503 Service Unavailable\r\n\r\n")).await?;
    assert_eq!(
        http_status(address, "/readyz", Duration::from_secs(2)).await?,
        503
    );
    Ok(())
}

#[tokio::test]
async fn anything_but_an_http_status_line_is_invalid() -> TestResult {
    for reply in [
        &b"SSH-2.0-OpenSSH_9.6\r\n"[..],
        b"HTTP/1.1 OK\r\n\r\n",
        b"",
        b"HTTP/2 200\r\n",
    ] {
        let (address, _) = server(Some(reply)).await?;
        let error = http_status(address, "/readyz", Duration::from_secs(2))
            .await
            .err()
            .map(|error| error.kind());
        assert_eq!(
            error,
            Some(std::io::ErrorKind::InvalidData),
            "{:?}",
            String::from_utf8_lossy(reply)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_silent_server_times_out() -> TestResult {
    let (address, _) = server(None).await?;
    let started = tokio::time::Instant::now();
    let error = http_status(address, "/readyz", Duration::from_millis(200))
        .await
        .err()
        .map(|error| error.kind());
    assert_eq!(error, Some(std::io::ErrorKind::TimedOut));
    assert!(started.elapsed() < Duration::from_secs(4));
    Ok(())
}

#[tokio::test]
async fn nothing_listening_is_an_error() -> TestResult {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    drop(listener);
    assert!(
        http_status(address, "/readyz", Duration::from_secs(2))
            .await
            .is_err()
    );
    Ok(())
}
