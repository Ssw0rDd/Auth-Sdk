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

Bundle `src/main.ts` into `main.js` next to `index.html` with any bundler, for
example `npx esbuild src/main.ts --bundle --format=esm --outfile=main.js`, and
serve the page on the same origin as the backend's `/auth` routes. For the
fetch-only version, change `src/auth.ts` to re-export `./auth-fetch.js` and
drop the `@sdk-auth/browser` dependency.

The end-to-end suite under `e2e/` builds this page against the repository's
packages and drives it in Chromium against both backends, with both flavors.
