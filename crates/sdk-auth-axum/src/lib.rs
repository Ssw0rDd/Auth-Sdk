//! axum integration for SDK-Auth.
//!
//! - [`api`]: protect your own routes with bearer access tokens
//!   ([`AuthUser`], [`AuthUser::require`]).
//! - [`browser`]: the token-blind browser routes of `docs/openapi/bff.yaml`,
//!   so a browser app signs in without ever holding a token.
//! - [`store`]: where the browser routes keep their sealed state.
//! - [`response`]: the security headers and `{"error": code}` bodies, for
//!   routes you add next to these (health checks, your own JSON API).
//!
//! Design and parity rules: `docs/adr/0020-rust-server-and-axum.md`.
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod api;
pub mod browser;
mod delivery;
#[cfg(feature = "redis")]
mod redis_store;
pub mod response;
mod sealed;
pub mod store;

pub use api::{ApiAuth, AuthUser};
#[cfg(feature = "oauth")]
pub use browser::OAuthPaths;
pub use browser::{BrowserConfig, ClearSiteData, DeviceHook, FlowPlan};
pub use delivery::{Delivery, DeliveryKind, OutboundMessage};
#[cfg(feature = "redis")]
pub use redis_store::{RedisBlobStore, RedisBlobStoreConfig};
pub use sealed::BffKeys;
pub use store::{AtomicBlobStore, Lease, MemoryBlobStore};
