//! Standalone SDK-Auth server.
//!
//! `sdk-auth-server serve` reads its whole configuration from the
//! environment (`docs/config/env.schema.json`) and serves the token-blind
//! browser routes of `docs/openapi/bff.yaml`, the same contract as the
//! TypeScript `@sdk-auth/bff`, so any stack can put SDK-Auth behind a reverse
//! proxy without writing Rust. See the crate README for the commands and
//! `docs/adr/0020-rust-server-and-axum.md` for the design.
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod app;
pub mod config;
pub mod delivery;
pub mod device;
pub mod keygen;
pub mod probe;
