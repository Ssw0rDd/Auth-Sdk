#!/usr/bin/env node
// Checks the BUILT @sdk-auth/bff (dist/), which no other test imports: the
// vitest suites, the conformance run and the pentest all load packages/bff/src,
// where `instanceof` across chunks is trivially true and nothing can go
// missing from the package.
//
//   node scripts/verify-bff-dist.mjs [package-dir]      (default packages/bff)
//
// Run after `npm run bff:build`. It fails unless:
//   1. every error class (`this.name = "XError"`) is defined exactly once
//      across dist/*.js, and the shared ones live in an `errors-*.js` chunk;
//   2. every relative import of dist/*.js exists on disk and is listed by
//      `npm pack --dry-run --json --ignore-scripts` (no `prepack`, so build first);
//   3. one request per lazily loaded route group is answered by the dist, and a
//      RateLimitedError thrown by the host through dist/index.js still maps to
//      429 inside a route chunk (so the class is shared, not duplicated);
//   4. with a route chunk deleted from a COPY of the dist, every route of that
//      group answers 503 temporarily_unavailable with the security headers and
//      without an unhandled rejection.
import { spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const packageDir = resolve(process.argv[2] ?? 'packages/bff')
const distDir = join(packageDir, 'dist')
if (!existsSync(join(distDir, 'index.js'))) {
  console.error(`${distDir}/index.js is missing; run npm run bff:build first`)
  process.exit(2)
}

const failures = []
const fail = (message) => failures.push(message)
const jsFiles = readdirSync(distDir).filter((f) => f.endsWith('.js'))
const source = new Map(jsFiles.map((f) => [f, readFileSync(join(distDir, f), 'utf8')]))

// 1. Each error class is defined once; the shared ones live in errors-*.js.
const definitions = new Map()
for (const [file, text] of source) {
  for (const match of text.matchAll(/this\.name\s*=\s*"(\w+Error)"/g)) {
    const files = definitions.get(match[1]) ?? []
    files.push(file)
    definitions.set(match[1], files)
  }
}
for (const [name, files] of definitions) {
  if (files.length !== 1) fail(`${name} is defined ${files.length} times (${files.join(', ')}); instanceof breaks across chunks`)
}
for (const name of ['RateLimitedError', 'ServiceBusyError', 'InvalidInputError', 'AuthenticationRejectedError']) {
  const files = definitions.get(name) ?? []
  if (!files.some((f) => /^errors-.*\.js$/.test(f))) fail(`${name} is not defined in an errors-*.js chunk (found in: ${files.join(', ') || 'nowhere'})`)
}

// 2. Every relative import exists and ships in the tarball.
const packed = spawnSync('npm pack --dry-run --json --ignore-scripts', { cwd: packageDir, encoding: 'utf8', shell: true })
if (packed.status !== 0) {
  fail(`npm pack --dry-run failed: ${packed.stderr.trim().slice(0, 300)}`)
}
const shipped = new Set()
try {
  for (const entry of JSON.parse(packed.stdout)[0].files) shipped.add(posix.normalize(entry.path))
} catch {
  fail('could not read the file list of npm pack --dry-run --json --ignore-scripts')
}
const imports = new Set()
for (const text of source.values()) {
  for (const match of text.matchAll(/(?:from\s*|import\s*\(\s*)"(\.[^"]+)"/g)) imports.add(posix.normalize(match[1]))
}
for (const target of [...imports].sort()) {
  if (!existsSync(join(distDir, target))) fail(`dist imports ./${target}, which is not in dist/`)
  if (!shipped.has(`dist/${target}`)) fail(`dist imports ./${target}, which npm pack would not ship`)
}

// 3 and 4 run against copies of the dist, loaded as ESM from a temp directory.
const origin = 'https://app.example.com'
const sel = 'sel_0123456789abcdefghijklmnopqrstuvwxyzABCDE'
const groups = [
  { chunk: 'routes-account-', label: 'account', ok: 401, request: (h) => h.get('/auth/sessions') },
  { chunk: 'routes-flow-', label: 'flow', ok: 404, request: (h) => h.get('/auth/flow') },
  { chunk: 'routes-recovery-', label: 'recovery', ok: 204, request: (h) => h.post('/auth/password/reset/code/complete', { code: '12345678', newPassword: 'strong-password-1' }, `__Host-ska-reset-code=${sel}`) },
  { chunk: 'routes-passkeys-', label: 'passkeys', ok: 404, request: (h) => h.post('/auth/passkey/login/start', {}) },
  { chunk: 'routes-oauth-', label: 'oauth', ok: 404, request: (h) => h.post('/auth/oauth/none/start', {}) },
]

async function load(dir, behaviour) {
  const mod = await import(`${pathToFileURL(join(dir, 'index.js')).href}?${Math.random()}`)
  const { createAuthBff, MemoryBrowserSessionStore, MemoryOAuthTransactionStore, MemoryPendingFlowStore } = mod
  const refuse = async () => {
    throw new Error('backend not expected')
  }
  const handle = createAuthBff({
    publicOrigin: origin,
    providers: {},
    allowInMemoryStoresInProduction: true,
    genericResponseFloorMs: 0,
    backend: { password: refuse, completeSecondFactor: refuse, federated: refuse, completeFederatedLink: async () => {}, inspect: async () => null, revoke: async () => {}, authorize: async () => false },
    transactions: new MemoryOAuthTransactionStore(),
    sessions: new MemoryBrowserSessionStore(),
    pendingFlows: new MemoryPendingFlowStore(),
    passwordResetCode: { request: async () => {}, complete: async () => { await behaviour?.reset?.(mod); return true } },
    registration: { register: async () => {}, requestEmailVerification: async () => {}, verifyEmail: async () => {} },
    management: { accountSecurity: async () => ({}), listSessions: async () => ({ sessions: [] }) },
  })
  const csrf = await handle(new Request(`${origin}/auth/csrf`))
  const token = csrf.headers.get('set-cookie').match(/__Host-ska-csrf=([^;,]+)/)[1]
  return {
    mod,
    get: (path) => handle(new Request(`${origin}${path}`)),
    post: (path, body, extra = '') =>
      handle(new Request(`${origin}${path}`, {
        method: 'POST',
        body: JSON.stringify(body),
        headers: { 'content-type': 'application/json', origin, 'sec-fetch-site': 'same-origin', 'x-csrf-token': token, cookie: `__Host-ska-csrf=${token}${extra ? `; ${extra}` : ''}` },
      })),
  }
}

function copyDist() {
  const dir = mkdtempSync(join(tmpdir(), 'verify-bff-dist-'))
  cpSync(distDir, dir, { recursive: true })
  writeFileSync(join(dir, 'package.json'), '{"type":"module"}\n')
  return dir
}

const unhandled = []
process.on('unhandledRejection', (error) => unhandled.push(String(error)))

const copies = []
try {
  // 3a. One request per group, answered by the dist.
  const intact = copyDist()
  copies.push(intact)
  const host = await load(intact)
  for (const group of groups) {
    const response = await group.request(host)
    if (response.status !== group.ok) fail(`${group.label}: expected ${group.ok} from the dist, got ${response.status} ${await response.text()}`)
  }
  // 3b. A RateLimitedError from dist/index.js, thrown inside a route chunk, is a 429.
  const limited = await load(intact, {
    reset: async (mod) => {
      throw new mod.RateLimitedError(7)
    },
  })
  const rate = await limited.post('/auth/password/reset/code/complete', { code: '12345678', newPassword: 'strong-password-1' }, `__Host-ska-reset-code=${sel}`)
  if (rate.status !== 429) fail(`RateLimitedError from dist/index.js gave ${rate.status}, expected 429 (class duplicated across chunks?)`)

  // 4. A missing route chunk is a 503 with the security headers.
  for (const group of groups) {
    const dir = copyDist()
    copies.push(dir)
    const chunk = readdirSync(dir).find((f) => f.startsWith(group.chunk) && f.endsWith('.js'))
    if (!chunk) {
      fail(`${group.label}: no ${group.chunk}*.js chunk in dist/`)
      continue
    }
    rmSync(join(dir, chunk))
    const broken = await load(dir)
    const response = await group.request(broken)
    const body = await response.text()
    if (response.status !== 503 || body !== '{"error":"temporarily_unavailable"}') fail(`${group.label}: chunk missing gave ${response.status} ${body}, expected 503 temporarily_unavailable`)
    if (!response.headers.get('content-security-policy')) fail(`${group.label}: 503 for a missing chunk lacks content-security-policy`)
    if (response.headers.get('x-content-type-options') !== 'nosniff') fail(`${group.label}: 503 for a missing chunk lacks x-content-type-options: nosniff`)
    if (!(response.headers.get('cache-control') ?? '').includes('no-store')) fail(`${group.label}: 503 for a missing chunk lacks cache-control: no-store`)
  }
  await new Promise((done) => setTimeout(done, 50))
  if (unhandled.length > 0) fail(`unhandled rejections: ${unhandled.join(' | ')}`)
} finally {
  for (const dir of copies) rmSync(dir, { recursive: true, force: true })
}

if (failures.length > 0) {
  console.error(`verify-bff-dist: ${failures.length} problem(s)`)
  for (const message of failures) console.error(`  - ${message}`)
  process.exit(1)
}
console.log(`verify-bff-dist: ok (${definitions.size} error classes defined once, ${imports.size} imports shipped, ${groups.length} route groups answer and degrade to 503)`)
