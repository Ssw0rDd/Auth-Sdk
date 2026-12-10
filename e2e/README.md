# Browser end-to-end tests

Playwright and axe against the real UI (`@sdk-auth/ui`), the real browser
client (`@sdk-auth/browser`) and the real BFF over the native binding, on one
`http://localhost` origin. Kept out of the root workspaces, like
`tools/openapi-lint`.

```sh
npm run build                      # root: the host page bundles the packages' dist
npm ci --prefix e2e
npx --prefix e2e playwright install chromium
npm --prefix e2e test
```

On Windows, put OpenSSL's `bin` folder on `PATH` first (the binding loads it).
`SDK_AUTH_E2E_NODE_BINDING` points at another `index.js` of the binding (the
default is `crates/sdk-auth-node/index.js`); `E2E_PORT` changes the port (4317).

`host/server.mjs` serves the page and `/auth/*`, and a development-only
`/__mail/take?email=` that hands the test the verification token a real app
would mail. Nothing here is a deployment example.
