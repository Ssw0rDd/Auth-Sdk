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
//! a timeout or an empty answer is [`BreachUnavailable`], with the reason,
//! and the core's [`BreachCheckMode`](sdk_auth_core::BreachCheckMode)
//! decides what that does. Padding entries (count 0) are ignored.
//!
//! The source may be an operator's mirror (`SDK_AUTH_BREACH_CHECK_URL`), so
//! private addresses are allowed. One client serves every lookup, and its
//! resolver checks every address the name resolves to: link-local (cloud
//! metadata), unspecified, multicast, reserved and tunnelled addresses are
//! refused, and the connection gets only the addresses it checked.
//! Loopback needs [`HibpBreachChecker::with_url`]'s
//! `allow_insecure_localhost` and a URL that names it. Redirects are never
//! followed and environment proxies are ignored.
//!
//! Nothing is kept between lookups: every lookup asks the source, so the
//! time one takes says nothing about the ones before it.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{StatusCode, Url};
use sdk_auth_core::{BREACH_LOOKUPS_IN_FLIGHT, BreachUnavailable, PasswordBreachChecker};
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

const PREFIX_DIGITS: usize = 5;
const SUFFIX_DIGITS: usize = 35;

/// One validated answer: the suffixes with a count above zero.
type Range = HashMap<[u8; SUFFIX_DIGITS], u64>;

/// [`PasswordBreachChecker`] over the HIBP range API or a mirror of it.
pub struct HibpBreachChecker {
    base: Url,
    client: reqwest::Client,
    timeout: Duration,
    min_count: u64,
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
        // Loopback is reachable only with the flag and only when the URL
        // names it: `localhost` or a loopback address, never another name
        // that happens to resolve there.
        let names_loopback = match base.host() {
            Some(url::Host::Domain(domain)) => is_localhost(domain),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        let allow_loopback = allow_insecure_localhost && names_loopback;
        let secure = base.scheme() == "https";
        let insecure_loopback = allow_loopback && base.scheme() == "http";
        if !(secure || insecure_loopback)
            || (names_loopback && !allow_loopback)
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.path().ends_with('/')
        {
            return Err(refused());
        }
        match base.host() {
            Some(url::Host::Ipv4(ip)) if !allowed(IpAddr::V4(ip), allow_loopback) => {
                return Err(refused());
            }
            Some(url::Host::Ipv6(ip)) if !allowed(IpAddr::V6(ip), allow_loopback) => {
                return Err(refused());
            }
            None => return Err(refused()),
            Some(_) => {}
        }
        Self::build(base, allow_loopback)
    }

    /// The one client every lookup goes through. Its resolver is the only
    /// way a name becomes an address; an address in the URL was checked
    /// above.
    fn build(base: Url, allow_loopback: bool) -> Result<Self, AuthError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(base.scheme() == "https")
            .user_agent(concat!("sdk-auth/", env!("CARGO_PKG_VERSION")))
            .dns_resolver(Arc::new(GuardedResolver {
                allow_loopback,
                lookups: Arc::new(tokio::sync::Semaphore::new(BREACH_LOOKUPS_IN_FLIGHT)),
            }))
            .build()
            .map_err(|_| misconfigured("the breach source client could not be built"))?;
        Ok(Self {
            base,
            client,
            timeout: DEFAULT_BREACH_CHECK_TIMEOUT,
            min_count: 1,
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

    /// One `GET` for `prefix`, validated.
    async fn fetch(&self, prefix: &str) -> Result<Range, BreachUnavailable> {
        let url = self
            .base
            .join(prefix)
            .map_err(|_| BreachUnavailable::Shape)?;
        let mut response = self
            .client
            .get(url)
            .header("Add-Padding", "true")
            .send()
            .await
            .map_err(|error| reason(&error))?;
        if response.status() != StatusCode::OK {
            return Err(BreachUnavailable::Status);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| reason(&error))? {
            if body.len().saturating_add(chunk.len()) > MAX_BODY_BYTES {
                return Err(BreachUnavailable::Shape);
            }
            body.extend_from_slice(&chunk);
        }
        parse_range(&body)
    }
}

#[async_trait]
impl PasswordBreachChecker for HibpBreachChecker {
    async fn check(&self, sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
        let hex = upper_hex(sha1);
        let prefix = std::str::from_utf8(hex.get(..PREFIX_DIGITS).ok_or(BreachUnavailable::Shape)?)
            .map_err(|_| BreachUnavailable::Shape)?;
        // Filled in place: no copy of the suffix is left behind.
        let mut suffix = Zeroizing::new([0_u8; SUFFIX_DIGITS]);
        suffix.copy_from_slice(hex.get(PREFIX_DIGITS..).ok_or(BreachUnavailable::Shape)?);
        let range = tokio::time::timeout(self.timeout, self.fetch(prefix))
            .await
            .map_err(|_| BreachUnavailable::Timeout)??;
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
fn parse_range(body: &[u8]) -> Result<Range, BreachUnavailable> {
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
            .ok_or(BreachUnavailable::Shape)?;
        let digits = rest.strip_prefix(b":").ok_or(BreachUnavailable::Shape)?;
        if !suffix
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(byte))
            || digits.is_empty()
            || digits.len() > 10
            || !digits.iter().all(u8::is_ascii_digit)
        {
            return Err(BreachUnavailable::Shape);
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
        return Err(BreachUnavailable::Shape);
    }
    Ok(range)
}

/// `localhost`, with or without the final dot, and the names under it
/// (RFC 6761): names that always mean this host.
fn is_localhost(domain: &str) -> bool {
    let name = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    name == "localhost" || name.ends_with(".localhost")
}

/// Why the resolver refused a name, carried through the client's error.
#[derive(Debug)]
struct Refusal(BreachUnavailable);

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0.as_str())
    }
}

impl std::error::Error for Refusal {}

/// The client's only resolver. Every address the name resolves to (up to
/// 32) must be allowed, or the name is refused. The connection gets exactly
/// the addresses this resolution checked, so no later answer can swap in
/// another; with more than one (`localhost` as `::1` and `127.0.0.1`), it
/// tries them in order.
struct GuardedResolver {
    allow_loopback: bool,
    /// System lookups still running. A lookup its caller gave up on keeps
    /// its thread until the system resolver returns, so the thread holds the
    /// place: a resolver that hangs fills these, and the next lookups fail
    /// at once as `dns` instead of piling threads on the blocking pool that
    /// also runs Argon2.
    lookups: Arc<tokio::sync::Semaphore>,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_loopback = self.allow_loopback;
        let place = Arc::clone(&self.lookups).try_acquire_owned();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let place = place.map_err(|_| Refusal(BreachUnavailable::Dns))?;
            let addresses: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
                let _place = place;
                std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 0))
                    .map(|found| found.take(32).collect())
            })
            .await
            .map_err(|_| Refusal(BreachUnavailable::Dns))?
            .map_err(|_| Refusal(BreachUnavailable::Dns))?;
            if addresses
                .iter()
                .any(|address| !allowed(address.ip(), allow_loopback))
            {
                return Err(Refusal(BreachUnavailable::AddressRefused).into());
            }
            if addresses.is_empty() {
                return Err(Refusal(BreachUnavailable::Dns).into());
            }
            let pinned: Addrs = Box::new(addresses.into_iter());
            Ok(pinned)
        })
    }
}

/// The reason behind a client error: the resolver's refusal when it is in
/// the chain, else a timeout or a connection that failed. Never the error
/// itself, which may name the host.
fn reason(error: &reqwest::Error) -> BreachUnavailable {
    let mut cause = std::error::Error::source(error);
    while let Some(current) = cause {
        if let Some(Refusal(reason)) = current.downcast_ref::<Refusal>() {
            return *reason;
        }
        cause = current.source();
    }
    if error.is_timeout() {
        BreachUnavailable::Timeout
    } else {
        BreachUnavailable::Connect
    }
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
    // 0.0.0.0/8, link-local, 192.0.0.0/24 (IETF protocol assignments, with
    // a metadata address at 192.0.0.192), 224.0.0.0/4 multicast and
    // 240.0.0.0/4 reserved with the broadcast address.
    let [_, second, third, _] = ip.octets();
    !(first == 0
        || ip.is_link_local()
        || (first, second, third) == (192, 0, 0)
        || first >= 224
        || ip == METADATA_V4)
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
        // The local-use NAT64 prefix (64:ff9b:1::/48, RFC 8215): where it
        // carries the IPv4 address depends on the operator's prefix length,
        // so none of it is trusted.
        [0x0064, 0xff9b, 0x0001, ..] => false,
        // NAT64 (64:ff9b::/32), 6to4 (2002::/16) and SIIT (::ffff:0:0/96)
        // reach the IPv4 address they carry, so that address must be allowed
        // as well.
        [0x0064, 0xff9b, .., high, low]
        | [0x2002, high, low, ..]
        | [0, 0, 0, 0, 0xffff, 0, high, low] => allowed_v4(embedded(high, low), false),
        // IPv4-compatible (::/96, deprecated), `::` among them; discard-only
        // (100::/64); Teredo (2001::/32), which tunnels to an IPv4 address it
        // hides; and AWS's IPv6 metadata block (fd00:ec2::/32), not only its
        // one address.
        [0, 0, 0, 0, 0, 0, _, _]
        | [0x0100, 0, 0, 0, ..]
        | [0x2001, 0, ..]
        | [0xfd00, 0x0ec2, ..] => false,
        // Multicast (ff00::/8), link-local (fe80::/10) and the deprecated
        // site-local (fec0::/10).
        [first, ..] => !(ip.is_multicast() || matches!(first & 0xffc0, 0xfe80 | 0xfec0)),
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
                Err(BreachUnavailable::Shape),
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
            // A name for this host needs the flag too, at build time rather
            // than at every lookup.
            "https://localhost/range/",
            "https://LOCALHOST./range/",
            "https://api.localhost/range/",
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
            "http://localhost.:8080/range/",
            "http://[::1]:8080/range/",
            "https://127.0.0.1/range/",
            "https://localhost/range/",
        ] {
            assert!(
                HibpBreachChecker::with_url(loopback, true).is_ok(),
                "{loopback}"
            );
        }
        // The flag frees loopback only for a URL that names it.
        for refused in [
            "http://10.0.0.7/range/",
            "http://mirror.internal.example/range/",
            "https://[::ffff:127.0.0.1]/range/",
            "https://[::7f00:1]/range/",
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
            // The whole fd00:ec2::/32 block (EKS Pod Identity among them).
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x23)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0123)),
            // IPv4-compatible (::/96), SIIT (::ffff:0:0/96) with a refused
            // IPv4 address, Teredo and site-local.
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x7f00, 1)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0a00, 1)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0xa9fe, 0xa9fe)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0x7f00, 1)),
            IpAddr::V6(Ipv6Addr::new(
                0x2001, 0, 0x4136, 0xe378, 0x8000, 0x63bf, 0x3fff, 0xfdd2,
            )),
            IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfeff, 0, 0, 0, 0, 0, 0, 1)),
            // Discard-only, and the IETF block with Oracle's metadata.
            IpAddr::V6(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 1)),
            v4(192, 0, 0, 192),
            // The local-use NAT64 prefix, whatever it carries: 10.0.0.1 at
            // the end, and 169.254.169.254 where a /48 prefix puts it.
            IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0x0a00, 1)),
            IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 1, 0xa9fe, 0xa9, 0xfe00, 0, 0)),
        ] {
            assert!(!allowed(forbidden, true), "{forbidden}");
        }
        for mirror in [
            // SIIT to a private IPv4 address, and global IPv6 next to
            // Teredo.
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0x0a00, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec3, 0, 0, 0, 0, 0, 1)),
            // Next to the refused blocks, and shared address space (a mirror
            // on an overlay network). The well-known NAT64 prefix still
            // reaches a private IPv4 address.
            IpAddr::V6(Ipv6Addr::new(0x0100, 0, 0, 1, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 1)),
            IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 2, 0, 0, 0, 0x0a00, 1)),
            v4(192, 0, 1, 1),
            v4(100, 64, 0, 1),
        ] {
            assert!(allowed(mirror, false), "{mirror}");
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

    /// A name the resolver refuses never gets a connection, and the reason
    /// comes back through the client's error.
    #[tokio::test]
    async fn the_resolver_refuses_a_name_for_a_refused_address() -> Result<(), AuthError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| misconfigured("no listener"))?;
        let port = listener
            .local_addr()
            .map_err(|_| misconfigured("no listener"))?
            .port();
        let base = Url::parse(&format!("http://localhost:{port}/range/"))
            .map_err(|_| misconfigured("bad url"))?;
        let checker = HibpBreachChecker::build(base, false)?;
        let digest = Zeroizing::new([0x20_u8; 20]);
        assert_eq!(
            checker.check(&digest).await,
            Err(BreachUnavailable::AddressRefused)
        );
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "a refused name was connected to");
        Ok(())
    }

    /// With every lookup place held by a thread still waiting on the system
    /// resolver, the next name fails at once instead of adding a thread.
    #[tokio::test]
    async fn a_resolver_with_every_place_taken_fails_at_once() -> Result<(), AuthError> {
        let resolver = GuardedResolver {
            allow_loopback: true,
            lookups: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let name: Name = "localhost".parse().map_err(|_| misconfigured("bad name"))?;
        let refused = resolver.resolve(name).await.err();
        assert!(matches!(
            refused
                .as_deref()
                .and_then(|error| error.downcast_ref::<Refusal>()),
            Some(Refusal(BreachUnavailable::Dns))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn a_name_that_does_not_resolve_is_a_dns_outage() -> Result<(), AuthError> {
        let base = Url::parse("https://breach-source.invalid/range/")
            .map_err(|_| misconfigured("bad url"))?;
        let checker = HibpBreachChecker::build(base, false)?.timeout(Duration::from_secs(5))?;
        let digest = Zeroizing::new([0x20_u8; 20]);
        assert_eq!(checker.check(&digest).await, Err(BreachUnavailable::Dns));
        Ok(())
    }
}
