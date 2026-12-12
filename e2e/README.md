# Browser end-to-end tests

Playwright and axe against the real UI (`@sdk-auth/ui`), the real browser
client (`@sdk-auth/browser`) and a real backend, all on one `localhost`
origin. Kept out of the root workspaces, like `tools/openapi-lint`.

Three projects run the same page:

| Project | Backend | Origin | Specs |
|---|---|---|---|
| `ts` | the BFF (`createAuthBff`) over the native binding, SQLite in a temp dir | `http://localhost:4317` | journey, password policy, axe |
| `rust` | the `sdk-auth-server` binary, SQLite in a temp dir, e-mail by signed webhook, behind a reverse proxy in the host | `http://localhost:4318` | journey, password policy, axe |
| `ts-https` | as `ts`, with a throwaway self-signed certificate | `https://localhost:4319` | passkey (virtual authenticator over CDP) |

WebAuthn accepts https origins only, which is why the passkey test has its own
project. `E2E_TARGETS=ts,rust` narrows the run.

```sh
npm run build                      # root: the host page bundles the packages' dist
cargo build -p sdk-auth-server     # the `rust` project
npm run build --workspace @sdk-auth/node
npm ci --prefix e2e
npx --prefix e2e playwright install chromium
SDK_AUTH_E2E_SERVER_BIN=target/debug/sdk-auth-server npm --prefix e2e test
```

On Windows, put OpenSSL's `bin` folder on `PATH` (the binding loads it, and the
https project calls `openssl` for its certificate), and use `sdk-auth-server.exe`.
`SDK_AUTH_E2E_NODE_BINDING` points at another `index.js` of the binding (default
`crates/sdk-auth-node/index.js`).

`npm run test:quickstart` (`quickstart.config.ts`) runs the three quickstarts of
`examples/quickstart-*`: for each, the spec packs `@sdk-auth/bff`,
`@sdk-auth/browser` and `@sdk-auth/node`, copies the example to a temp folder,
installs the tarballs and its own dependencies there (as a user does before the
packages are published), starts it and drives the page. The binding must be built
(`npm run build --workspace @sdk-auth/node`). `QUICKSTARTS=express,hono` narrows the
run; the Next.js install is about 400 MB, so allow minutes. When the server does not
answer, the error carries its output.

`host/server.mjs` serves the page and `/auth/*`, and a development-only
`/__mail/take?email=` that hands the test the verification token a real app
would mail. Nothing here is a deployment example.

The host also stands in for the proxy in front of a real deployment: a test says
which network a request comes from with the `x-e2e-client` header (`reset-budget`
uses it for the per-network limit). Only this host honours it, and on the `rust`
target it writes `X-Forwarded-For` itself, replacing what the client sent. The
backends never see the header as a trusted input.
