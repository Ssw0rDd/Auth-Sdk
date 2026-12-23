// Bundles the host page against the workspace's built packages (their dist).
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const here = fileURLToPath(new URL('.', import.meta.url))
const root = resolve(here, '../..')
const out = resolve(here, '../.build')
const dist = (pkg, file) => join(root, 'packages', pkg, 'dist', file)

for (const file of [dist('browser', 'index.js'), dist('ui', 'login.js'), dist('ui', 'register.js'), dist('ui', 'account-passkeys.js'), dist('ui', 'theme.css')]) {
  if (!existsSync(file)) throw new Error(`${file} is missing: run "npm run build" at the repository root first`)
}
mkdirSync(out, { recursive: true })
await build({
  entryPoints: [join(here, 'app.js')],
  outfile: join(out, 'app.js'),
  bundle: true,
  format: 'esm',
  target: 'es2022',
  alias: {
    '@sdk-auth/browser': dist('browser', 'index.js'),
    '@sdk-auth/ui/login': dist('ui', 'login.js'),
    '@sdk-auth/ui/register': dist('ui', 'register.js'),
    '@sdk-auth/ui/account/passkeys': dist('ui', 'account-passkeys.js'),
  },
  logLevel: 'warning',
})
copyFileSync(dist('ui', 'theme.css'), join(out, 'theme.css'))

// The headless example, once with each flavor of its auth file: src/auth.ts
// re-exports './auth-client.js', and the fetch flavor swaps that one file.
const example = join(root, 'examples', 'headless-login')
for (const flavor of ['headless', 'headless-fetch']) {
  mkdirSync(join(out, flavor), { recursive: true })
  await build({
    entryPoints: [join(example, 'src', 'main.ts')],
    outfile: join(out, flavor, 'main.js'),
    bundle: true,
    format: 'esm',
    target: 'es2022',
    alias: { '@sdk-auth/browser': dist('browser', 'index.js') },
    plugins:
      flavor === 'headless-fetch'
        ? [{ name: 'fetch-flavor', setup: (b) => b.onResolve({ filter: /^[.][/]auth-client[.]js$/ }, () => ({ path: join(example, 'src', 'auth-fetch.ts') })) }]
        : [],
    logLevel: 'warning',
  })
  // The page loads ./src/main.ts (for Vite); the bundle above is its main.js.
  const page = readFileSync(join(example, 'index.html'), 'utf8').replace('./src/main.ts', './main.js')
  writeFileSync(join(out, flavor, 'index.html'), page)
}
