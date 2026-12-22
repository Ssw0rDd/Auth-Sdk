//! A loopback HTTP server for the unit tests of the adapters that call out.
//! Plain `http://` on 127.0.0.1 only; it exists only in test builds.

use std::io::{BufRead as _, Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, PoisonError};

use sdk_auth_error::{AuthError, ErrorCode};

/// One canned HTTP answer.
pub(crate) struct Canned {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
    /// Whether to announce the body length; without it the body ends with
    /// the connection.
    pub(crate) announce_length: bool,
}

impl Canned {
    pub(crate) fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body,
            announce_length: true,
        }
    }
}

/// A request the server received.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    /// For example `GET /user HTTP/1.1`.
    pub(crate) request_line: String,
    /// Header names in lower case.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Every request the server has received, in order.
pub(crate) type Requests = Arc<Mutex<Vec<Seen>>>;

pub(crate) fn seen(requests: &Requests) -> Vec<Seen> {
    requests
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

fn broken(what: &'static str) -> impl FnOnce(std::io::Error) -> AuthError {
    move |_| AuthError::new(ErrorCode::Internal, what, false)
}

/// Binds a loopback port and returns it with its `http://` base.
pub(crate) fn bind_loopback() -> Result<(TcpListener, String), AuthError> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(broken("bind"))?;
    let base = format!(
        "http://{}",
        listener.local_addr().map_err(broken("address"))?
    );
    Ok((listener, base))
}

/// Answers every request on `listener` from `routes`, by path, with a 404
/// for the rest, and records what it received. The thread ends with the
/// test process.
pub(crate) fn serve(listener: TcpListener, routes: Vec<(&'static str, Canned)>) -> Requests {
    let requests: Requests = Arc::default();
    let log = Arc::clone(&requests);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = std::io::BufReader::new(&stream);
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            let mut headers = Vec::new();
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
                if let Some((name, value)) = line.split_once(':') {
                    headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
                }
                line.clear();
            }
            let length = headers
                .iter()
                .find(|(name, _)| name == "content-length")
                .and_then(|(_, value)| value.parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0; length];
            let body_read = reader.read_exact(&mut body);
            let request_line = request_line.trim().to_owned();
            let path = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_owned();
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Seen {
                    request_line,
                    headers,
                    body: if body_read.is_ok() {
                        String::from_utf8_lossy(&body).into_owned()
                    } else {
                        String::new()
                    },
                });
            let canned = routes
                .iter()
                .find(|(route, _)| *route == path)
                .map(|(_, canned)| canned);
            let (status, headers, body, announce) =
                canned.map_or((404, Vec::new(), Vec::new(), true), |canned| {
                    (
                        canned.status,
                        canned.headers.clone(),
                        canned.body.clone(),
                        canned.announce_length,
                    )
                });
            let mut head = format!("HTTP/1.1 {status} Canned\r\nConnection: close\r\n");
            if announce {
                head.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            for (name, value) in headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            // The client may hang up early on an oversized body.
            let _written = stream
                .write_all(head.as_bytes())
                .and_then(|()| stream.write_all(&body));
        }
    });
    requests
}
