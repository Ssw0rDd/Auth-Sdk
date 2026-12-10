// Bundles the host page against the workspace's built packages (their dist).
import { copyFileSync, existsSync, mkdirSync } from 'node:fs'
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
