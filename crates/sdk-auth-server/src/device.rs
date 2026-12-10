//! Request metadata handed to the core: a keyed fingerprint of the client
//! network and a bounded user agent.
//!
//! The fingerprint lets the password lock tell networks apart without storing
//! an address. It is `base64url(HMAC-SHA256(key, address))`, the same as
//! `networkHash` of `@sdk-auth/bff`, over the address written as:
//!
//! - IPv4: dotted decimal (`203.0.113.7`), also for IPv4-mapped IPv6;
//! - IPv6: its `/64` network (`2001:db8:1:2::/64`), because one subscriber
//!   usually holds a whole `/64` and could otherwise rotate past the lock.
//!
//! The address is the TCP peer, or with `SDK_AUTH_TRUSTED_PROXY_HOPS=n` the
//! n-th `X-Forwarded-For` entry from the right: the one the outermost of your
//! `n` proxies appended. Entries further left are typed by the client and
//! never used. When the header is missing, malformed or too short, no
//! fingerprint is sent and the lock covers the whole account (fails closed).

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::ConnectInfo;
use axum::http::HeaderMap;
use axum::http::header::USER_AGENT;
use axum::http::request::Parts;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sdk_auth::AuthError;
use sdk_auth::types::{DeviceContext, SecretBytes};
use sdk_auth_axum::DeviceHook;
use sha2::Sha256;

/// Longest user agent kept, in bytes; longer ones are cut.
pub const MAX_USER_AGENT_BYTES: usize = 256;
/// Most `X-Forwarded-For` entries read; a longer chain is ignored.
const MAX_FORWARDED_ENTRIES: usize = 64;

/// Computes the network fingerprint of a request.
pub struct NetworkFingerprint {
    key: SecretBytes,
    proxy_hops: u8,
}

impl NetworkFingerprint {
    /// `key` must hold at least 32 bytes.
    pub fn new(key: SecretBytes, proxy_hops: u8) -> Result<Self, AuthError> {
        if key.len() < 32 {
            return Err(AuthError::invalid_input());
        }
        Ok(Self { key, proxy_hops })
    }

    /// The client address, or `None` when it cannot be trusted.
    #[must_use]
    pub fn client_address(&self, parts: &Parts) -> Option<IpAddr> {
        if self.proxy_hops == 0 {
            return parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(peer)| peer.ip());
        }
        forwarded_address(&parts.headers, usize::from(self.proxy_hops))
    }

    /// The fingerprint of `address`.
    #[must_use]
    pub fn fingerprint(&self, address: IpAddr) -> Option<String> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.expose_secret()).ok()?;
        mac.update(normalized(address).as_bytes());
        Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }
}

/// The address as the fingerprint sees it (see the module documentation).
#[must_use]
pub fn normalized(address: IpAddr) -> String {
    match address {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let [a, b, c, d, ..] = ip.segments();
                format!("{}/64", Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            }
        },
    }
}

/// The n-th entry from the right of every `X-Forwarded-For` header, read as
/// one list. Any unreadable entry voids the whole header.
fn forwarded_address(headers: &HeaderMap, hops: usize) -> Option<IpAddr> {
    let mut entries = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        for entry in value.to_str().ok()?.split(',') {
            entries.push(entry.trim());
            if entries.len() > MAX_FORWARDED_ENTRIES {
                return None;
            }
        }
    }
    let entry = *entries.get(entries.len().checked_sub(hops)?)?;
    entry
        .parse::<IpAddr>()
        .ok()
        .or_else(|| entry.parse::<SocketAddr>().ok().map(|address| address.ip()))
}

/// A visible-ASCII `User-Agent` sent once, cut to [`MAX_USER_AGENT_BYTES`].
fn user_agent(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(USER_AGENT).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?.trim();
    if text.is_empty() {
        return None;
    }
    // `to_str` admits only visible ASCII and spaces, so any byte is a boundary.
    Some(text[..text.len().min(MAX_USER_AGENT_BYTES)].to_owned())
}

/// The hook the browser routes call for every request.
#[must_use]
pub fn hook(network: Option<Arc<NetworkFingerprint>>) -> DeviceHook {
    Arc::new(move |parts: &Parts| DeviceContext {
        name: None,
        network_hash: network.as_ref().and_then(|network| {
            network
                .client_address(parts)
                .and_then(|address| network.fingerprint(address))
        }),
        user_agent: user_agent(&parts.headers),
    })
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderValue, Request};

    use super::*;

    fn parts(headers: &[(&str, &str)], peer: Option<&str>) -> Result<Parts, AuthError> {
        let mut request = Request::builder().uri("/auth/password");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let (mut parts, ()) = request
            .body(())
            .map_err(|_| AuthError::invalid_input())?
            .into_parts();
        if let Some(peer) = peer {
            let peer: SocketAddr = peer.parse().map_err(|_| AuthError::invalid_input())?;
            parts.extensions.insert(ConnectInfo(peer));
        }
        Ok(parts)
    }

    fn fingerprint(hops: u8) -> Result<NetworkFingerprint, AuthError> {
        NetworkFingerprint::new(SecretBytes::new(vec![7_u8; 32]), hops)
    }

    #[test]
    fn addresses_are_normalized_before_hashing() -> Result<(), AuthError> {
        let parse = |text: &str| {
            text.parse::<IpAddr>()
                .map_err(|_| AuthError::invalid_input())
        };
        assert_eq!(normalized(parse("203.0.113.7")?), "203.0.113.7");
        assert_eq!(normalized(parse("::ffff:203.0.113.7")?), "203.0.113.7");
        assert_eq!(
            normalized(parse("2001:db8:1:2:aaaa:bbbb:cccc:dddd")?),
            "2001:db8:1:2::/64"
        );
        let network = fingerprint(0)?;
        // One /64 is one network; the next /64 is another.
        assert_eq!(
            network.fingerprint(parse("2001:db8:1:2::1")?),
            network.fingerprint(parse("2001:db8:1:2:ffff::9")?)
        );
        assert_ne!(
            network.fingerprint(parse("2001:db8:1:2::1")?),
            network.fingerprint(parse("2001:db8:1:3::1")?)
        );
        assert!(NetworkFingerprint::new(SecretBytes::new(vec![7_u8; 31]), 0).is_err());
        Ok(())
    }

    #[test]
    fn the_fingerprint_matches_the_typescript_network_hash() -> Result<(), AuthError> {
        // Computed by networkHash(address, new Uint8Array(32).fill(7)) of
        // @sdk-auth/bff, so both servers lock the same networks.
        let network = fingerprint(0)?;
        for (address, expected) in [
            ("203.0.113.7", "49JACwsG-s6h6xkIHrXaAdH1SJviQTA7EwB7PDT_iH0"),
            (
                "2001:db8:1:2:aaaa:bbbb:cccc:dddd",
                "Q27QTtnJQm2iDPhW6nRHvbPAmHr08pMLr5WvS_MMyCk",
            ),
        ] {
            let address = address
                .parse::<IpAddr>()
                .map_err(|_| AuthError::invalid_input())?;
            assert_eq!(network.fingerprint(address).as_deref(), Some(expected));
        }
        Ok(())
    }

    #[test]
    fn without_proxies_the_peer_is_used_and_forwarded_headers_are_ignored() -> Result<(), AuthError>
    {
        let network = fingerprint(0)?;
        let request = parts(
            &[("x-forwarded-for", "198.51.100.1")],
            Some("203.0.113.7:51000"),
        )?;
        assert_eq!(network.client_address(&request), "203.0.113.7".parse().ok());
        assert_eq!(network.client_address(&parts(&[], None)?), None);
        Ok(())
    }

    #[test]
    fn behind_proxies_only_the_entry_they_appended_counts() -> Result<(), AuthError> {
        let one = fingerprint(1)?;
        let two = fingerprint(2)?;
        // The client typed the first entry; proxy 1 appended the second.
        let request = parts(
            &[("x-forwarded-for", "10.9.9.9, 203.0.113.7")],
            Some("192.0.2.10:443"),
        )?;
        assert_eq!(one.client_address(&request), "203.0.113.7".parse().ok());
        assert_eq!(two.client_address(&request), "10.9.9.9".parse().ok());
        // Several headers are one list, read in order.
        let split = parts(
            &[
                ("x-forwarded-for", "10.9.9.9"),
                ("x-forwarded-for", "203.0.113.7:4711"),
            ],
            None,
        )?;
        assert_eq!(one.client_address(&split), "203.0.113.7".parse().ok());
        // Too short, missing or malformed: no address, never the peer.
        assert_eq!(
            two.client_address(&parts(
                &[("x-forwarded-for", "203.0.113.7")],
                Some("192.0.2.10:1")
            )?),
            None
        );
        assert_eq!(one.client_address(&parts(&[], Some("192.0.2.10:1"))?), None);
        assert_eq!(
            one.client_address(&parts(&[("x-forwarded-for", "unknown")], None)?),
            None
        );
        let long = vec!["198.51.100.1"; MAX_FORWARDED_ENTRIES + 1].join(",");
        assert_eq!(
            one.client_address(&parts(&[("x-forwarded-for", &long)], None)?),
            None
        );
        Ok(())
    }

    #[test]
    fn the_user_agent_is_bounded_and_sent_once() -> Result<(), AuthError> {
        let long = "a".repeat(MAX_USER_AGENT_BYTES * 3);
        let device = hook(None)(&parts(&[("user-agent", &long)], None)?);
        assert_eq!(
            device.user_agent.map(|agent| agent.len()),
            Some(MAX_USER_AGENT_BYTES)
        );
        assert_eq!(device.network_hash, None);
        let twice = parts(&[("user-agent", "a"), ("user-agent", "b")], None)?;
        assert_eq!(hook(None)(&twice).user_agent, None);
        let mut binary = parts(&[], None)?;
        binary.headers.insert(
            USER_AGENT,
            HeaderValue::from_bytes(b"caf\xc3\xa9").map_err(|_| AuthError::invalid_input())?,
        );
        assert_eq!(hook(None)(&binary).user_agent, None);
        Ok(())
    }

    #[test]
    fn the_hook_fingerprints_the_trusted_address() -> Result<(), AuthError> {
        let network = Arc::new(fingerprint(0)?);
        let device = hook(Some(Arc::clone(&network)))(&parts(&[], Some("203.0.113.7:1"))?);
        let address = "203.0.113.7"
            .parse::<IpAddr>()
            .map_err(|_| AuthError::invalid_input())?;
        assert_eq!(device.network_hash, network.fingerprint(address));
        assert!(device.network_hash.is_some());
        Ok(())
    }
}
