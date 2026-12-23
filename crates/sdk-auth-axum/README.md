# sdk-auth-axum

[axum](https://github.com/tokio-rs/axum) integration for SDK-Auth.

- **`AuthUser`** protects your own API routes with SDK-Auth access tokens
  (`Authorization: Bearer`), and `AuthUser::require` checks one IAM permission.
- **`browser::router`** serves the token-blind browser routes of
  [`docs/openapi/bff.yaml`](../../docs/openapi/bff.yaml), the same contract as
  the TypeScript `@sdk-auth/bff`. The browser holds only opaque `HttpOnly`
  cookies, and the tokens stay server-side, sealed.

```toml
[dependencies]
sdk-auth = { git = "https://github.com/Ssw0rDd/Auth-Sdk", default-features = false, features = ["postgres", "tokio"] }
sdk-auth-axum = { git = "https://github.com/Ssw0rDd/Auth-Sdk" }
```

The crates are not on crates.io yet, so depend on the Git repository and pin a
`rev` or `tag` in production.

## Protecting API routes

```rust,ignore
use axum::{Router, response::Response, routing::get};
use sdk_auth_axum::{ApiAuth, AuthUser};

async fn invoices(user: AuthUser) -> Result<String, Response> {
    user.require("billing:read").await?;
    Ok(format!("invoices of {}", user.user().id))
}

let app = Router::new()
    .route("/invoices", get(invoices))
    .with_state(ApiAuth::new(kit, realm_id));
```

Rejections are JSON (`{"error": code}`) with the security headers below:

| Case | Answer |
|---|---|
| missing, repeated or malformed `Authorization` | `401 authentication_required`, `WWW-Authenticate: Bearer` |
| token expired, revoked or unknown | `401`, `WWW-Authenticate: Bearer error="invalid_token"` |
| permission missing | `403 request_rejected` |
| rate limited | `429 rate_limited` with `Retry-After` |
| store or database unavailable | `503 temporarily_unavailable`; adds `Retry-After: 1` when the hashing queue or the connection pool is full (`POOL_EXHAUSTED`) |

## Browser routes

```rust,ignore
use std::sync::Arc;
use sdk_auth_axum::{BffKeys, BrowserConfig, MemoryBlobStore, browser};

let config = BrowserConfig::new("https://app.example", realm_id)?
    .delivery(Arc::new(my_mailer)); // enables sign-up, verification and reset
let keys = BffKeys::new(active_key, retired_keys, index_key)?;
let app = browser::router(kit, config, Arc::new(MemoryBlobStore::new(100_000)), keys);
```

Served today, under `/auth` by default:

| Route | Notes |
|---|---|
| `GET /csrf`, `GET /capabilities`, `GET /session` | `/capabilities` lists only what this server answers |
| `POST /password`, `POST /mfa/complete`, `POST /logout` | TOTP and recovery codes; trusted devices |
| `POST /register`, `/email/verification/request`, `/email/verify` | need a `Delivery` |
| `POST /password/reset/request`, `/password/reset/complete` | need a `Delivery` |
| `GET /account/security` | verified email, local password, TOTP: read from the store |
| `GET /sessions`, `POST /sessions/revoke`, `/sessions/revoke-others` | active sessions, newest first, 32 a page; revoking the current one signs this browser out |
| `POST /logout/all` | every session of the account, this one included |
| `POST /password/change`, `/password/set` | current password and, with MFA on, a second factor; a change signs this browser out |
| `POST /mfa/totp/enrollment/start`, `/mfa/totp/confirm`, `/mfa/totp/replacement/start` | TOTP secret named after `BrowserConfig::totp_issuer`; recovery codes returned once |
| `POST /mfa/recovery-codes/regenerate`, `/mfa/disable` | password and a second factor; disabling signs this browser out |
| `GET /mfa/trusted-devices`, `POST /mfa/trusted-devices/revoke` | revoking this browser's own device drops its cookie |

Every other route of the contract answers `404 not_found` until it is ported
(ADR 0020). Point the `@sdk-auth/browser` client at this server exactly as at
the TypeScript BFF.

What the routes enforce, identically to the TypeScript BFF:

- **Mutations:** the exact public `Origin`, `Sec-Fetch-Site` absent or
  `same-origin`, and a double-submit CSRF token compared in constant time.
  A cookie or header sent twice counts as absent.
- **Bodies:** `application/json` objects only, 16 KiB by default, unknown keys
  rejected, lengths counted like JavaScript does.
- **Account enumeration:** sign-up, verification resend and reset request
  answer `204` whether or not the account exists, after the same minimum
  time (250 ms by default). Links are delivered in the background.
- **Every response:** `Cache-Control: no-store`, a `default-src 'none'` CSP,
  `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, same-origin CORP.
- **Cookies:** `__Host-` prefix, `Secure`, `HttpOnly` (except the CSRF
  token), `SameSite` per cookie, `Priority=High`.

### State and keys

The routes keep browser sessions, pending second-factor challenges and
trusted-device tokens in an `AtomicBlobStore`:

- **`MemoryBlobStore`** is bounded for each kind of record and refuses new
  entries when a kind is full instead of growing. With seven kinds, it can hold
  up to seven times `max_entries`. It serves a single process.
- **`RedisBlobStore`** (feature `redis`) is shared by every replica. It
  requires `rediss://` (plain `redis://` only on loopback, opt-in), uses single
  atomic commands (`SET NX`, `GETDEL`), and its leases hold a random token,
  are renewed while held and are released by compare-and-delete. Any Redis
  error answers `503`; a failed read is never taken as "signed out".

Every record is sealed with XChaCha20-Poly1305 and bound to its storage key.
Storage keys are keyed BLAKE3 fingerprints of the cookie value, so whoever
reads the store learns neither cookies nor tokens. With a
[root key](../../docs/CONFIGURATION.md#root-key) the server derives all of
these. By hand, `BffKeys` takes:

| Key | Purpose | Variable in the servers |
|---|---|---|
| active record key | seals records | `SDK_AUTH_BFF_KEY_B64`, `SDK_AUTH_BFF_KEY_ID` |
| retired record keys | open records sealed before a rotation | |
| index key | turns cookie values into storage keys; rotating it signs every browser out once | `SDK_AUTH_BFF_INDEX_KEY_B64` |

A refresh rotates the single-use refresh token under a per-session lease, so
concurrent tabs never present the same token twice (which the core would
treat as theft and revoke).

### Request metadata

Without a `DeviceHook` the SDK cannot tell networks apart, and the password
lock covers the whole account. Derive the network fingerprint from the client
address your trusted proxy reports, hashed with a key
(`SDK_AUTH_NETWORK_HASH_KEY_B64`). Never take it from a header the client
controls.

## License

Apache-2.0 OR MIT.
