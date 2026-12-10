//! Breached-password lookups against HIBP Pwned Passwords (feature
//! `breach-check`).
//!
//! [`HibpBreachChecker`] implements the core's [`PasswordBreachChecker`]
//! with the k-anonymity range API: only the first five hex digits of the
//! password's SHA-1 leave the process, with `Add-Padding: true`, so the size
//! of the answer says nothing about the prefix. The rest of the hash is
//! compared locally.
//!
//! The answer is held to a strict shape: status exactly `200`, at most
//! 256 KiB read as it streams, and every non-empty line a 35-digit uppercase
//! hex suffix, `:` and a count of 1 to 10 digits. Anything else, a redirect,
//! a timeout or an empty answer is [`BreachUnavailable`], and the core's
//! [`BreachCheckMode`](sdk_auth_core::BreachCheckMode) decides what that
//! does. Padding entries (count 0) are ignored.
//!
//! The source may be an operator's mirror (`SDK_AUTH_BREACH_CHECK_URL`), so
//! private addresses are allowed, but every lookup resolves the host again,
//! refuses link-local (cloud metadata), unspecified, multicast and reserved
//! addresses, and pins the connection to the address it checked. Loopback
//! needs [`HibpBreachChecker::with_url`]'s `allow_insecure_localhost`.
//! Redirects are never followed and environment proxies are ignored.
//!
//! The last 64 validated answers are kept for five minutes, by prefix. No
//! full hash and no verdict is ever stored.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::{StatusCode, Url};
use sdk_auth_core::{BreachUnavailable, PasswordBreachChecker};
use sdk_auth_error::{AuthError, ErrorCode};
use zeroize::Zeroizing;

/// The Pwned Passwords range API.
pub const DEFAULT_BREACH_CHECK_URL: &str = "https://api.pwnedpasswords.com/range/";

/// Time one lookup may take, resolution included, by default.
pub const DEFAULT_BREACH_CHECK_TIMEOUT: Duration = Duration::from_millis(1500);

/// The timeouts a deployment may set, in milliseconds.
pub const BREACH_CHECK_TIMEOUT_MS: RangeInclusive<u64> = 500..=5000;

/// The minimum counts a deployment may set: a suffix reported fewer times
/// than the minimum is not a breach.
pub const BREACH_CHECK_MIN_COUNT: RangeInclusive<u32> = 1..=1000;

/// Most bytes read from one answer. A padded answer is about 30 KiB.
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Validated answers kept, one per prefix.
const CACHE_PREFIXES: usize = 64;
/// How long a validated answer is reused.
const CACHE_TTL: Duration = Duration::from_secs(300);

const PREFIX_DIGITS: usize = 5;
const SUFFIX_DIGITS: usize = 35;

/// One validated answer: the suffixes with a count above zero.
type Range = Arc<HashMap<[u8; SUFFIX_DIGITS], u64>>;

struct Cached {
    fetched_at: Instant,
    used_at: Instant,
    range: Range,
}

/// [`PasswordBreachChecker`] over the HIBP range API or a mirror of it.
pub struct HibpBreachChecker {
    base: Url,
    allow_loopback: bool,
    timeout: Duration,
    min_count: u64,
    cache: Mutex<HashMap<[u8; PREFIX_DIGITS], Cached>>,
}

impl std::fmt::Debug for HibpBreachChecker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HibpBreachChecker")
            .field("host", &self.base.host_str())
            .field("timeout", &self.timeout)
            .field("min_count", &self.min_count)
            .finish_non_exhaustive()
    }
}

fn misconfigured(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Misconfigured, message, false)
}

impl HibpBreachChecker {
    /// The Pwned Passwords API, 1.5 s per lookup, any count a breach.
    ///
    /// # Errors
    ///
    /// None in practice: the default URL is valid.
    pub fn new() -> Result<Self, AuthError> {
        Self::with_url(DEFAULT_BREACH_CHECK_URL, false)
    }

    /// Another source that serves the same range API, such as a mirror
    /// without internet access. `GET {url}{PREFIX}` must answer it.
    ///
    /// The URL is `https`, without user, query or fragment, and its path ends
    /// in `/`. `allow_insecure_localhost` accepts `http` and loopback
    /// addresses (a mirror on the same host, or a test stub); never set it
    /// otherwise.
    ///
    /// # Errors
    ///
    /// `MISCONFIGURED` for any other URL. The message never repeats it.
    pub fn with_url(url: &str, allow_insecure_localhost: bool) -> Result<Self, AuthError> {
        let refused = || {
            misconfigured(
                "SDK_AUTH_BREACH_CHECK_URL must be an https URL without user, query or fragment, ending in /",
            )
        };
        let base = Url::parse(url).map_err(|_| refused())?;
        let secure = base.scheme() == "https";
        let insecure_loopback = allow_insecure_localhost && base.scheme() == "http";
        if !(secure || insecure_loopback)
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.path().ends_with('/')
        {
            return Err(refused());
        }
        match base.host() {
            Some(url::Host::Ipv4(ip)) if !allowed(IpAddr::V4(ip), allow_insecure_localhost) => {
                return Err(refused());
            }
            Some(url::Host::Ipv6(ip)) if !allowed(IpAddr::V6(ip), allow_insecure_localhost) => {
                return Err(refused());
            }
            Some(url::Host::Domain(domain))
                if insecure_loopback && !domain.eq_ignore_ascii_case("localhost") =>
            {
                return Err(refused());
            }
            Some(url::Host::Ipv4(ip)) if insecure_loopback && !ip.is_loopback() => {
                return Err(refused());
            }
            Some(url::Host::Ipv6(ip)) if insecure_loopback && !ip.is_loopback() => {
                return Err(refused());
            }
            None => return Err(refused()),
            Some(_) => {}
        }
        Ok(Self {
            base,
            allow_loopback: allow_insecure_localhost,
            timeout: DEFAULT_BREACH_CHECK_TIMEOUT,
            min_count: 1,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Time one lookup may take, resolution included: 500 ms to 5 s. One
    /// attempt, no retry.
    ///
    /// # Errors
    ///
    /// `MISCONFIGURED` outside the range.
    pub fn timeout(mut self, timeout: Duration) -> Result<Self, AuthError> {
        let millis = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        if !BREACH_CHECK_TIMEOUT_MS.contains(&millis) {
            return Err(misconfigured(
                "SDK_AUTH_BREACH_CHECK_TIMEOUT_MS must be 500 to 5000",
            ));
        }
        self.timeout = timeout;
        Ok(self)
    }

    /// Fewest times a password must be reported to count as breached: 1 to
    /// 1000.
    ///
    /// # Errors
    ///
    /// `MISCONFIGURED` outside the range.
    pub fn min_count(mut self, count: u32) -> Result<Self, AuthError> {
        if !BREACH_CHECK_MIN_COUNT.contains(&count) {
            return Err(misconfigured(
                "SDK_AUTH_BREACH_CHECK_MIN_COUNT must be 1 to 1000",
            ));
        }
        self.min_count = u64::from(count);
        Ok(self)
    }

    fn cached(&self, prefix: &[u8; PREFIX_DIGITS], now: Instant) -> Option<Range> {
        let mut cache = self.cache.lock().ok()?;
        let entry = cache.get_mut(prefix)?;
        if now.duration_since(entry.fetched_at) >= CACHE_TTL {
            cache.remove(prefix);
            return None;
        }
        entry.used_at = now;
        Some(Arc::clone(&entry.range))
    }

    fn remember(&self, prefix: [u8; PREFIX_DIGITS], range: &Range, now: Instant) {
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        cache.retain(|_, entry| now.duration_since(entry.fetched_at) < CACHE_TTL);
        if cache.len() >= CACHE_PREFIXES
            && !cache.contains_key(&prefix)
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.used_at)
                .map(|(key, _)| *key)
        {
            cache.remove(&oldest);
        }
        cache.insert(
            prefix,
            Cached {
                fetched_at: now,
                used_at: now,
                range: Arc::clone(range),
            },
        );
    }

    /// One `GET` for `prefix`, validated.
    async fn fetch(&self, prefix: &str) -> Result<Range, BreachUnavailable> {
        let url = self.base.join(prefix).map_err(|_| BreachUnavailable)?;
        let address = resolve(&url, self.allow_loopback).await?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(self.timeout)
            .connect_timeout(self.timeout)
            .https_only(url.scheme() == "https")
            .user_agent(concat!("sdk-auth/", env!("CARGO_PKG_VERSION")));
        if let Some(domain) = url.domain() {
            builder = builder.resolve(domain, address);
        }
        let client = builder.build().map_err(|_| BreachUnavailable)?;
        let mut response = client
            .get(url)
            .header("Add-Padding", "true")
            .send()
            .await
            .map_err(|_| BreachUnavailable)?;
        if response.status() != StatusCode::OK {
            return Err(BreachUnavailable);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| BreachUnavailable)? {
            if body.len().saturating_add(chunk.len()) > MAX_BODY_BYTES {
                return Err(BreachUnavailable);
            }
            body.extend_from_slice(&chunk);
        }
        parse_range(&body).map(Arc::new)
    }
}

#[async_trait]
impl PasswordBreachChecker for HibpBreachChecker {
    async fn check(&self, sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        let hex = upper_hex(sha1);
        let mut prefix = [0_u8; PREFIX_DIGITS];
        let mut suffix = [0_u8; SUFFIX_DIGITS];
        prefix.copy_from_slice(hex.get(..PREFIX_DIGITS).ok_or(BreachUnavailable)?);
        suffix.copy_from_slice(hex.get(PREFIX_DIGITS..).ok_or(BreachUnavailable)?);
        let suffix = Zeroizing::new(suffix);
        let range = match self.cached(&prefix, Instant::now()) {
            Some(range) => range,
            None => {
                let text = std::str::from_utf8(&prefix).map_err(|_| BreachUnavailable)?;
                let range = tokio::time::timeout(self.timeout, self.fetch(text))
                    .await
                    .map_err(|_| BreachUnavailable)??;
                self.remember(prefix, &range, Instant::now());
                range
            }
        };
        Ok(range
            .get(&*suffix)
            .is_some_and(|count| *count >= self.min_count))
    }

    fn source_host(&self) -> Option<&str> {
        self.base.host_str()
    }
}

/// The 40 uppercase hex digits of a SHA-1, zeroized on drop.
fn upper_hex(digest: &[u8; 20]) -> Zeroizing<[u8; 40]> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut hex = Zeroizing::new([0_u8; 40]);
    for (pair, byte) in hex.chunks_exact_mut(2).zip(digest) {
        if let [high, low] = pair {
            *high = DIGITS[usize::from(byte >> 4)];
            *low = DIGITS[usize::from(byte & 0x0f)];
        }
    }
    hex
}

/// The suffixes and counts of one answer. Each non-empty line, without a
/// trailing CR, must be 35 uppercase hex digits, `:` and 1 to 10 decimal
/// digits; an answer without lines is refused too.
fn parse_range(body: &[u8]) -> Result<HashMap<[u8; SUFFIX_DIGITS], u64>, BreachUnavailable> {
    let mut range = HashMap::new();
    let mut lines = 0_usize;
    for line in body.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        lines += 1;
        let (suffix, rest) = line
            .split_at_checked(SUFFIX_DIGITS)
            .ok_or(BreachUnavailable)?;
        let digits = rest.strip_prefix(b":").ok_or(BreachUnavailable)?;
        if !suffix
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(byte))
            || digits.is_empty()
            || digits.len() > 10
            || !digits.iter().all(u8::is_ascii_digit)
        {
            return Err(BreachUnavailable);
        }
        let count = digits
            .iter()
            .fold(0_u64, |total, digit| total * 10 + u64::from(digit - b'0'));
        if count > 0 {
            let mut key = [0_u8; SUFFIX_DIGITS];
            key.copy_from_slice(suffix);
            range.insert(key, count);
        }
    }
    if lines == 0 {
        return Err(BreachUnavailable);
    }
    Ok(range)
}

/// Resolves the source's host and returns the address to pin. Every address
/// the name resolves to must be allowed, or the lookup is refused.
async fn resolve(url: &Url, allow_loopback: bool) -> Result<SocketAddr, BreachUnavailable> {
    let port = url.port_or_known_default().ok_or(BreachUnavailable)?;
    let addresses: Vec<SocketAddr> = match url.host() {
        Some(url::Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(url::Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(url::Host::Domain(domain)) => tokio::net::lookup_host((domain, port))
            .await
            .map_err(|_| BreachUnavailable)?
            .take(32)
            .collect(),
        None => return Err(BreachUnavailable),
    };
    if addresses
        .iter()
        .any(|address| !allowed(address.ip(), allow_loopback))
    {
        return Err(BreachUnavailable);
    }
    addresses.first().copied().ok_or(BreachUnavailable)
}

/// Cloud metadata services outside the link-local ranges: AWS over IPv6
/// (`fd00:ec2::254`), Google Cloud over IPv6 (`fd20:ce::254`) and Alibaba
/// Cloud (`100.100.100.200`). They sit in ranges a mirror may use, so they
/// are refused by address.
const METADATA_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
];
const METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// Whether a breach source may live at `ip`. Private ranges are allowed (an
/// operator's mirror); link-local (169.254.169.254 among them), cloud
/// metadata, unspecified, multicast, broadcast and reserved never are, and
/// loopback only when allowed.
fn allowed(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(ip) => allowed_v4(ip, allow_loopback),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => allowed_v4(mapped, allow_loopback),
            None => allowed_v6(ip, allow_loopback),
        },
    }
}

fn allowed_v4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let [first, ..] = ip.octets();
    if ip.is_loopback() {
        return allow_loopback;
    }
    // 0.0.0.0/8, link-local, 224.0.0.0/4 multicast and 240.0.0.0/4 reserved
    // with the broadcast address.
    !(first == 0 || ip.is_link_local() || first >= 224 || ip == METADATA_V4)
}

fn allowed_v6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return allow_loopback;
    }
    if METADATA_V6.contains(&ip) {
        return false;
    }
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    match ip.segments() {
        // NAT64 (64:ff9b::/32) and 6to4 (2002::/16) reach the IPv4 address
        // they carry, so that address must be allowed as well.
        [0x0064, 0xff9b, .., high, low] => allowed_v4(embedded(high, low), false),
        [0x2002, high, low, ..] => allowed_v4(embedded(high, low), false),
        // Unspecified, multicast (ff00::/8) and link-local (fe80::/10).
        [first, ..] => !(ip.is_unspecified() || ip.is_multicast() || first & 0xffc0 == 0xfe80),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    #[test]
    fn the_digest_is_sent_as_five_uppercase_hex_digits() {
        // SHA-1 of "password".
        let digest: [u8; 20] = [
            0x5b, 0xaa, 0x61, 0xe4, 0xc9, 0xb9, 0x3f, 0x3f, 0x06, 0x82, 0x25, 0x0b, 0x6c, 0xf8,
            0x33, 0x1b, 0x7e, 0xe6, 0x8f, 0xd8,
        ];
        let hex = upper_hex(&digest);
        assert_eq!(hex.get(..5), Some(b"5BAA6".as_slice()));
        assert_eq!(hex.get(5..), Some(SUFFIX.as_bytes()));
    }

    #[test]
    fn an_answer_is_held_to_the_range_shape() {
        let valid = format!("{SUFFIX}:3\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\n\n");
        let range = parse_range(valid.as_bytes());
        let mut key = [0_u8; SUFFIX_DIGITS];
        key.copy_from_slice(SUFFIX.as_bytes());
        assert_eq!(
            range.as_ref().ok().and_then(|range| range.get(&key)),
            Some(&3)
        );
        // Padding (count 0) is dropped.
        assert_eq!(range.map(|range| range.len()), Ok(1));
        for refused in [
            String::new(),
            "\r\n\n".to_owned(),
            "<html>not a range</html>".to_owned(),
            format!("{}:3", SUFFIX.to_ascii_lowercase()),
            format!("{SUFFIX}3"),
            format!("{SUFFIX}:"),
            format!("{SUFFIX}:12345678901"),
            format!("{SUFFIX}:-1"),
            format!("{SUFFIX}F:1"),
            format!("{SUFFIX}:1 "),
            format!("{SUFFIX}:1\n{}:2", SUFFIX.get(1..).unwrap_or_default()),
        ] {
            assert_eq!(
                parse_range(refused.as_bytes()),
                Err(BreachUnavailable),
                "{refused:?}"
            );
        }
        assert_eq!(
            parse_range(format!("{SUFFIX}:9999999999").as_bytes()).map(|range| range.len()),
            Ok(1)
        );
    }

    #[test]
    fn only_https_mirrors_without_extras_are_accepted() {
        for accepted in [
            DEFAULT_BREACH_CHECK_URL,
            "https://mirror.internal.example/range/",
            "https://10.0.0.7:8443/pwned/range/",
            "https://[fd00::7]/range/",
        ] {
            assert!(
                HibpBreachChecker::with_url(accepted, false).is_ok(),
                "{accepted}"
            );
        }
        for refused in [
            "http://mirror.internal.example/range/",
            "https://mirror.internal.example/range",
            "https://user:secret@mirror.internal.example/range/",
            "https://mirror.internal.example/range/?key=1",
            "https://mirror.internal.example/range/#top",
            "https://169.254.169.254/range/",
            "https://[fd00:ec2::254]/range/",
            "https://[fd20:ce::254]/range/",
            "https://100.100.100.200/range/",
            "https://[fe80::1]/range/",
            "https://0.0.0.0/range/",
            "https://224.0.0.1/range/",
            "https://127.0.0.1/range/",
            "https://[::1]/range/",
            "ftp://mirror.internal.example/range/",
            "not a url",
        ] {
            let error = HibpBreachChecker::with_url(refused, false).err();
            assert_eq!(
                error.as_ref().map(AuthError::code),
                Some(ErrorCode::Misconfigured),
                "{refused}"
            );
            let message = error
                .map(|error| error.message().to_owned())
                .unwrap_or_default();
            assert!(
                !message.contains("secret") && !message.contains("internal"),
                "{message}"
            );
        }
        // Loopback, over http or https, only when allowed.
        for loopback in [
            "http://127.0.0.1:8080/range/",
            "http://localhost:8080/range/",
            "http://[::1]:8080/range/",
            "https://127.0.0.1/range/",
        ] {
            assert!(
                HibpBreachChecker::with_url(loopback, true).is_ok(),
                "{loopback}"
            );
        }
        for refused in [
            "http://10.0.0.7/range/",
            "http://mirror.internal.example/range/",
        ] {
            assert!(
                HibpBreachChecker::with_url(refused, true).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn link_local_unspecified_and_multicast_are_never_a_source() {
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        for private in [
            v4(10, 0, 0, 1),
            v4(172, 16, 0, 1),
            v4(192, 168, 1, 1),
            v4(8, 8, 8, 8),
        ] {
            assert!(allowed(private, false), "{private}");
        }
        for forbidden in [
            v4(169, 254, 169, 254),
            v4(0, 0, 0, 0),
            v4(0, 1, 2, 3),
            v4(224, 0, 0, 1),
            v4(239, 255, 255, 250),
            v4(255, 255, 255, 255),
            v4(240, 0, 0, 1),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfebf, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0xa9fe, 0xa9fe)),
            IpAddr::V6(Ipv6Addr::new(0x2002, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x7f00, 1)),
            // Cloud metadata outside link-local: AWS and Google over IPv6,
            // Alibaba over IPv4, and AWS's IPv4 one through NAT64.
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
            IpAddr::V6(Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)),
            v4(100, 100, 100, 200),
            IpAddr::V6(Ipv4Addr::new(100, 100, 100, 200).to_ipv6_mapped()),
        ] {
            assert!(!allowed(forbidden, true), "{forbidden}");
        }
        for loopback in [v4(127, 0, 0, 1), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            assert!(!allowed(loopback, false), "{loopback}");
            assert!(allowed(loopback, true), "{loopback}");
        }
        assert!(allowed(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 7)),
            false
        ));
    }

    #[test]
    fn timeouts_and_minimum_counts_are_bounded() -> Result<(), AuthError> {
        let checker = HibpBreachChecker::new()?;
        let checker = checker.timeout(Duration::from_millis(500))?;
        let checker = checker.timeout(Duration::from_millis(5000))?;
        let checker = checker.min_count(1)?.min_count(1000)?;
        for millis in [0, 499, 5001] {
            assert!(
                HibpBreachChecker::new()?
                    .timeout(Duration::from_millis(millis))
                    .is_err()
            );
        }
        for count in [0, 1001] {
            assert!(HibpBreachChecker::new()?.min_count(count).is_err());
        }
        assert!(!format!("{checker:?}").contains("range/"));
        Ok(())
    }

    #[test]
    fn the_cache_keeps_64_prefixes_for_five_minutes() -> Result<(), AuthError> {
        let checker = HibpBreachChecker::new()?;
        let start = Instant::now();
        let range: Range = Arc::new(HashMap::new());
        let prefix = |index: usize| {
            let mut prefix = *b"00000";
            let digits = format!("{index:05X}");
            prefix.copy_from_slice(digits.as_bytes());
            prefix
        };
        for (index, millis) in (0..CACHE_PREFIXES).zip(0_u64..) {
            checker.remember(prefix(index), &range, start + Duration::from_millis(millis));
        }
        // The first prefix is used again, so the second is the oldest.
        assert!(
            checker
                .cached(&prefix(0), start + Duration::from_secs(1))
                .is_some()
        );
        checker.remember(
            prefix(CACHE_PREFIXES),
            &range,
            start + Duration::from_secs(2),
        );
        assert!(
            checker
                .cached(&prefix(1), start + Duration::from_secs(3))
                .is_none()
        );
        assert!(
            checker
                .cached(&prefix(0), start + Duration::from_secs(3))
                .is_some()
        );
        assert!(
            checker
                .cached(&prefix(CACHE_PREFIXES), start + Duration::from_secs(3))
                .is_some()
        );
        // Five minutes after it was fetched, an answer is fetched again, even
        // one in use.
        assert!(checker.cached(&prefix(0), start + CACHE_TTL).is_none());
        Ok(())
    }
}
