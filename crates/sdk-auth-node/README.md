# @sdk-auth/node

Native Node.js binding of the SDK-Auth core: password and passkey sign-in,
sessions, MFA, email OTP, account management, IAM and API keys, over SQLite
or PostgreSQL. It runs on a trusted server, usually behind
[`@sdk-auth/bff`](https://github.com/Ssw0rDd/Auth-Sdk/tree/main/packages/bff), which keeps tokens away from the
browser.

**Status:** 0.9, not published to npm yet. Build it from a clone of the
repository (below). Node 22 or later.

## Build

From the repository root, with Rust installed:

```bash
npm ci
npm run build --workspace @sdk-auth/node                                    # needs OpenSSL (passkeys)
npm run build --workspace @sdk-auth/node -- --features vendored-openssl    # compiles OpenSSL in: needs Perl and a C compiler
npm run build --workspace @sdk-auth/node -- --no-default-features          # no OpenSSL, no passkeys
npm run test --workspace @sdk-auth/node
```

`napi build --platform` writes `sdk-auth-node.<platform>.node` next to the
`index.js` loader, which picks the binary for the running OS. To load a binary
built elsewhere, set `NAPI_RS_NATIVE_LIBRARY_PATH` to its `.node` file.

## Use

- `new NodeAuthService(options)` opens a migrated SQLite database;
  `NodeAuthService.connectPostgres(options)` connects to a migrated
  PostgreSQL database.
- `migrateSqlite(path)` and `migratePostgres(url)` apply the schema; run them
  before opening the service, as a deploy step.
- The vault key comes from the host (a secret manager or environment), never
  from the database.

Every method and option is typed in
[`index.d.ts`](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/crates/sdk-auth-node/index.d.ts).
The recommended composition with the BFF, the browser client and the UI is in
[docs/integrations/node-typescript.md](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/docs/integrations/node-typescript.md),
and the variables in
[docs/CONFIGURATION.md](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/docs/CONFIGURATION.md).

## License

MIT OR Apache-2.0.
