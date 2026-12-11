# Headless login page

A sign-in, sign-up, email-verification, second-factor, passkey and
password-reset page in plain HTML and TypeScript, with no UI library. It is the
runnable version of [Your own login page](../../docs/guides/your-own-login-page.md):
`src/page.ts`, `src/auth-client.ts` and `src/auth-fetch.ts` are the guide's
code, unchanged.

| File | What it is |
|---|---|
| `index.html` | the forms (the guide's markup), one per screen |
| `src/main.ts` | picks the screen, and wires each form with `page.ts` |
| `src/page.ts` | form logic and the text for every error (the guide) |
| `src/auth.ts` | re-exports one of the two next files; page.ts does not care which |
| `src/auth-client.ts` | the calls through `@sdk-auth/browser` |
| `src/auth-fetch.ts` | the same calls over plain `fetch`, no dependency |
| `src/reset-code.ts` | reset by an eight-digit code (needs `auth-fetch.ts`) |

Run it with Vite, which serves the page on <http://localhost:5173> and sends
`/auth` to a backend on `127.0.0.1:8080` (see `vite.config.mjs`), so both share
one origin:

```bash
cd examples/headless-login
npm install          # Vite only; this folder is outside the repository's workspaces
npm run dev
```

Start the backend with `SDK_AUTH_PUBLIC_ORIGIN=http://localhost:5173` and
`SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1`; the guide has the whole
`.env`. The page imports `@sdk-auth/browser`: inside this repository it comes from
the workspace (run `npm ci --ignore-scripts` and `npm run build` at the root); in
your own project, install it from a tarball until it is published. For the
fetch-only version, change `src/auth.ts` to re-export `./auth-fetch.js` and
drop the `@sdk-auth/browser` dependency. With another bundler, point it at
`src/main.ts`.

The end-to-end suite under `e2e/` builds this page against the repository's
packages and drives it in Chromium against both backends, with both flavors.
