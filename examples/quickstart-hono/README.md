# Quickstart: Hono

Sign up, verify the email, sign in and sign out, in three files and about 58
lines: `server.mjs` (Hono, the backend and the static files), `public/index.html` (the
page, with `@sdk-auth/browser` served as built, no bundler) and `.env`.

Before the packages are published, install them from tarballs
([Your own login page](../../docs/guides/your-own-login-page.md)
has the build). Inside this repository they come from the root workspace
(`npm ci --ignore-scripts && npm run build` at the root).

```bash
npm install --ignore-scripts
cat > .env <<EOT
SDK_AUTH_SQLITE_PATH=./auth.db
SDK_AUTH_VAULT_KEY_B64=$(openssl rand -base64 32)
SDK_AUTH_REALM_ID=$(node -e "console.log(crypto.randomUUID())")
SDK_AUTH_NETWORK_HASH_KEY_B64=$(openssl rand -base64 32)
SDK_AUTH_PUBLIC_ORIGIN=http://localhost:4401
SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1
EOT
npm start      # Node 22 or later; open http://localhost:4401
```

Sign up, copy the `verify` link from the terminal into the browser, then sign
in. A real app emails that link and never logs it. The end-to-end test is
`npm run test:quickstart` in `e2e/`.
