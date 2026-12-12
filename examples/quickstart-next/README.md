# Quickstart: Next.js (App Router)

Sign up, verify the email, sign in and sign out, in three files (57 lines): the
route `app/auth/[...sdk]/route.ts` (the backend, on `/auth`), `app/page.tsx` (a
client component with `@sdk-auth/browser`) and `app/layout.tsx`, plus the `.env`.

Before the packages are published, install them from tarballs
([Your own login page](../../docs/guides/your-own-login-page.md) has the build).
`next.config.mjs` keeps the native binding out of the bundle.

```bash
npm install --ignore-scripts
cat > .env <<EOT
SDK_AUTH_SQLITE_PATH=./auth.db
SDK_AUTH_VAULT_KEY_B64=$(openssl rand -base64 32)
SDK_AUTH_REALM_ID=$(node -e "console.log(crypto.randomUUID())")
SDK_AUTH_NETWORK_HASH_KEY_B64=$(openssl rand -base64 32)
SDK_AUTH_PUBLIC_ORIGIN=http://localhost:4402
SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1
EOT
npm run dev      # open http://localhost:4402
```

Sign up, copy the `verify` link from the terminal into the browser, then sign
in. A real app emails that link and never logs it. The end-to-end test is
`npm run test:quickstart` in `e2e/`. Without `fetchClientAddress` the lock after
repeated failures covers the whole account, so one attacker can lock out its
owner: in production pass what your platform reports.
