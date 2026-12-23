/**
 * The implementations under test. Each starts a real HTTP listener on
 * loopback and is reached only through it, as a reverse proxy would.
 *
 * - `typescript`: `createAuthBff` + `toNodeHandler` over the native binding
 *   (`SDK_AUTH_CONFORMANCE_NODE_BINDING`, default the workspace package).
 * - `rust`: the `sdk-auth-server` binary (`SDK_AUTH_CONFORMANCE_SERVER_BIN`,
 *   default `target/debug/sdk-auth-server`).
 *
 * `SDK_AUTH_CONFORMANCE_TARGETS` (default `typescript,rust`) picks them. A
 * selected target that cannot start fails the run; nothing is skipped.
 */
import { spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { toNodeHandler } from '../../packages/bff/src/adapters'
import {
  MemoryBrowserSessionStore,
  MemoryOAuthTransactionStore,
  MemoryPendingFlowStore,
  MemoryTrustedDeviceStore,
  createAuthBff,
  createPasswordResetCode,
  hibpBreachChecker,
} from '../../packages/bff/src/index'
import {
  createNodeAccountManagementBackend,
  createNodeAuthBackend,
  createNodePasswordResetBackend,
  createNodeRegistrationBackend,
} from '../../packages/bff/src/node'
import { WEBHOOK_SECRET, type Mailbox } from './mailbox'

export const ORIGIN = 'https://app.example'
/** Name both targets put in TOTP provisioning URIs. */
export const TOTP_ISSUER = 'SDK-Auth Conformance'
const REALM = '0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e'
const ROOT = resolve(fileURLToPath(new URL('.', import.meta.url)), '../..')

export interface Target {
  name: string
  base: URL
  /** Mount point of the browser routes. */
  path: string
  close(): Promise<void>
  /** Breach lookups made so far, when the target can count them. */
  breachLookups?: () => number
  /**
   * Present when the target serves the reset by code (`/password/reset/code/*`).
   * The Rust server does not until Phase 4, so those cases skip there. `advance`
   * moves the target's clock, to expire a code without waiting ten minutes.
   */
  resetByCode?: { advance(ms: number): void }
  /**
   * Present when the target checks passwords against a breach source: an
   * in-process checker on the TypeScript target, a loopback stand-in for the
   * Pwned Passwords range API on the Rust server.
   */
  breachSource?: true
  /**
   * Present when the target checks the password at sign-in (the Rust server in
   * 0.10): `serve` makes the stand-in range API answer for that password from now on.
   * The answer comes `LATE_ANSWER_MS` late, so the sign-in that queues the lookup has
   * committed its session before the finding can end it: the case checks the sessions the
   * finding ends, not the race with the one that found it.
   */
  signInBreach?: { serve(password: string): void }
}

export type TargetName = 'typescript' | 'rust'

export function selectedTargets(): TargetName[] {
  const names = (process.env.SDK_AUTH_CONFORMANCE_TARGETS ?? 'typescript,rust')
    .split(',')
    .map((name) => name.trim())
    .filter(Boolean)
  for (const name of names) {
    if (name !== 'typescript' && name !== 'rust') throw new Error(`unknown target ${name}`)
  }
  return names as TargetName[]
}

const key = () => randomBytes(32).toString('base64')

/** One vector of `password-rejected.json`, shared with the Rust suite. */
export interface PasswordVector {
  name: string
  password: string
  email: string
  context_words: string[]
  expected_reason: 'too_short' | 'too_long' | 'pattern' | 'too_common' | 'context' | 'compromised' | null
}

export const PASSWORD_VECTORS: PasswordVector[] = JSON.parse(
  readFileSync(new URL('./password-rejected.json', import.meta.url), 'utf8'),
)

/**
 * The words the host configures (`SDK_AUTH_PASSWORD_CONTEXT_WORDS` on the
 * Rust server) and the passwords the breach source reports: both are fixed per
 * run, so the vectors name what each target has to be given.
 */
const HOST_CONTEXT_WORDS = [...new Set(PASSWORD_VECTORS.flatMap((vector) => vector.context_words))]
const BREACHED = new Set(
  PASSWORD_VECTORS.filter((vector) => vector.expected_reason === 'compromised').map((vector) => vector.password),
)

/** How late the stand-in answers for a password served after the start (see `Target.signInBreach`). */
const LATE_ANSWER_MS = 300

/** What a target is started with. */
export interface StartOptions {
  /**
   * The breach source is down and the policy is strict: the target is pointed
   * at a loopback port nothing listens on, with a refusing (not a fail-open) policy.
   */
  breachOutage?: true
  /** The policy for a password found breached at sign-in; the server's default is `require_change`. */
  compromisedPassword?: 'flag'
  /** The session preset (`SDK_AUTH_SESSION_PRESET`, `sessionPreset`); the default is aal1. */
  sessionPreset?: 'aal2'
}

/** A loopback URL of the range API shape on a port nothing listens on. */
async function closedRangeUrl(): Promise<string> {
  const stub = await rangeStub(new Set())
  await stub.close()
  return stub.url
}

async function typescript(mailbox: Mailbox, options: StartOptions): Promise<Target> {
  const outageUrl = options.breachOutage === true ? await closedRangeUrl() : undefined
  const require = createRequire(import.meta.url)
  const binding = resolve(ROOT, process.env.SDK_AUTH_CONFORMANCE_NODE_BINDING ?? 'crates/sdk-auth-node/index.js')
  const native = require(binding) as {
    migrateSqlite(path: string): unknown
    NodeAuthService: new (options: unknown) => any
  }
  const directory = mkdtempSync(join(tmpdir(), 'sdk-auth-conformance-'))
  const sqlitePath = join(directory, 'auth.db')
  native.migrateSqlite(sqlitePath)
  const service = new native.NodeAuthService({
    sqlitePath,
    activeKeyId: 'conformance',
    vaultKeys: [{ keyId: 'conformance', material: randomBytes(32) }],
    passwordContextWords: HOST_CONTEXT_WORDS,
    ...(options.sessionPreset === undefined ? {} : { sessionPreset: options.sessionPreset }),
  })
  let breachLookups = 0
  let skew = 0
  const resetBackend = createNodePasswordResetBackend({ realmId: REALM, service, deliverReset: async () => {} })
  const handle = createAuthBff({
    publicOrigin: ORIGIN,
    providers: {},
    backend: createNodeAuthBackend({ realmId: REALM, service }),
    registration: createNodeRegistrationBackend({
      realmId: REALM,
      service,
      deliverVerification: async ({ email, token }) =>
        mailbox.deliver({ type: 'email_verification', recipient: email, token }),
    }),
    passwordReset: createNodePasswordResetBackend({
      realmId: REALM,
      service,
      deliverReset: async ({ email, token }) =>
        mailbox.deliver({ type: 'password_reset', recipient: email, token }),
    }),
    management: createNodeAccountManagementBackend({ realmId: REALM, service, totpIssuer: TOTP_ISSUER }),
    passwordResetCode: createPasswordResetCode({
      store: new MemoryPendingFlowStore(1024),
      allowUnsealedStore: true,
      indexKey: randomBytes(32),
      issue: async (email) => {
        const challenge = await service.requestPasswordResetDelivery(REALM, email)
        return challenge === null || challenge === undefined
          ? null
          : { email: challenge.recipientEmail, token: challenge.token, expiresAt: challenge.expiresAt }
      },
      deliver: async ({ email, code }) => mailbox.deliver({ type: 'password_reset_code', recipient: email, token: code }),
      complete: (token, newPassword, device) =>
        resetBackend.complete({ token, newPassword, ...(device === undefined ? {} : { device }) }),
      // The native policy pre-check, through the same adapter a host uses.
      checkPassword: (request) => resetBackend.checkPassword!(request),
      now: () => Date.now() + skew,
    }),
    passwordBreach: outageUrl === undefined
      ? { checker: { isBreached: async (password: string) => (breachLookups += 1, BREACHED.has(password)) } }
      : { checker: hibpBreachChecker({ endpoint: outageUrl, timeoutMs: 2_000 }), onUnavailable: 'reject' },
    transactions: new MemoryOAuthTransactionStore(1024),
    sessions: new MemoryBrowserSessionStore(1024),
    pendingFlows: new MemoryPendingFlowStore(1024),
    trustedDevices: new MemoryTrustedDeviceStore(1024),
  })
  const server = createServer(toNodeHandler(handle, { publicOrigin: ORIGIN }))
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done))
  const { port } = server.address() as AddressInfo
  return {
    name: 'typescript',
    base: new URL(`http://127.0.0.1:${port}`),
    path: '/auth',
    breachLookups: () => breachLookups,
    breachSource: true,
    resetByCode: { advance: (ms) => { skew += ms } },
    async close() {
      server.closeAllConnections()
      await new Promise<void>((done) => server.close(() => done()))
      await service.close?.()
      try {
        rmSync(directory, { recursive: true, force: true })
      } catch {
        // Windows keeps the SQLite file locked while the native service is
        // alive; the folder stays in the OS temp directory.
      }
    },
  }
}

/**
 * A loopback stand-in for the Pwned Passwords range API. `GET /range/<PREFIX>`
 * with `Add-Padding: true` answers the suffixes of `passwords` under that
 * prefix (count 3) and one padding line (count 0); anything else is a 400.
 * `lookups` counts the answered requests; the Rust client caches a prefix for
 * five minutes, so a repeated prefix may not count again.
 */
async function rangeStub(passwords: Set<string>) {
  const sha1 = (password: string) => createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase()
  const hashes = [...passwords].map(sha1)
  let lookups = 0
  // The prefixes of the passwords served after the start answer late (see `serve`).
  const late = new Set<string>()
  const server = createServer((request, response) => {
    const prefix = /^\/range\/([0-9A-F]{5})$/.exec(request.url ?? '')?.[1]
    if (request.method !== 'GET' || prefix === undefined || request.headers['add-padding'] !== 'true') {
      response.writeHead(400).end()
      return
    }
    lookups += 1
    const lines = hashes.filter((hash) => hash.startsWith(prefix)).map((hash) => `${hash.slice(5)}:3`)
    lines.push('0018A45C4D1DEF81644B54AB7F969B88D65:0')
    const answer = () => response.writeHead(200, { 'content-type': 'text/plain' }).end(lines.join('\r\n'))
    if (late.has(prefix)) setTimeout(answer, LATE_ANSWER_MS)
    else answer()
  })
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', () => done()))
  const { port } = server.address() as AddressInfo
  return {
    url: `http://127.0.0.1:${port}/range/`,
    lookups: () => lookups,
    serve: (password: string) => {
      const hash = sha1(password)
      hashes.push(hash)
      late.add(hash.slice(0, 5))
    },
    close: () =>
      new Promise<void>((done) => {
        server.closeAllConnections()
        server.close(() => done())
      }),
  }
}

async function rust(mailbox: Mailbox, options: StartOptions): Promise<Target> {
  const executable = process.platform === 'win32' ? 'sdk-auth-server.exe' : 'sdk-auth-server'
  const binary = resolve(ROOT, process.env.SDK_AUTH_CONFORMANCE_SERVER_BIN ?? join('target', 'debug', executable))
  const webhook = await mailbox.listen()
  const breach = await rangeStub(BREACHED)
  const outageUrl = options.breachOutage === true ? await closedRangeUrl() : undefined
  const env: Record<string, string> = {}
  for (const [name, value] of Object.entries(process.env)) {
    if (value !== undefined && !name.startsWith('SDK_AUTH_')) env[name] = value
  }
  Object.assign(env, {
    SDK_AUTH_STORE: 'memory',
    SDK_AUTH_VAULT_KEY_B64: key(),
    SDK_AUTH_PUBLIC_ORIGIN: ORIGIN,
    SDK_AUTH_REALM_ID: REALM,
    SDK_AUTH_BFF_KEY_B64: key(),
    SDK_AUTH_BFF_INDEX_KEY_B64: key(),
    SDK_AUTH_NETWORK_HASH_KEY_B64: key(),
    SDK_AUTH_LISTEN_ADDR: '127.0.0.1:0',
    SDK_AUTH_ADMIN_ADDR: 'off',
    SDK_AUTH_DELIVERY_WEBHOOK_URL: webhook,
    SDK_AUTH_DELIVERY_WEBHOOK_SECRET: WEBHOOK_SECRET,
    SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST: '1',
    SDK_AUTH_TOTP_ISSUER: TOTP_ISSUER,
    SDK_AUTH_PASSWORD_CONTEXT_WORDS: HOST_CONTEXT_WORDS.join(','),
    SDK_AUTH_BREACH_CHECK: outageUrl === undefined ? 'api' : 'strict',
    SDK_AUTH_BREACH_CHECK_URL: outageUrl ?? breach.url,
    SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST: '1',
    SDK_AUTH_LOG: 'info',
    SDK_AUTH_LOG_JSON: '1',
    ...(options.compromisedPassword === undefined ? {} : { SDK_AUTH_COMPROMISED_PASSWORD: options.compromisedPassword }),
    ...(options.sessionPreset === undefined ? {} : { SDK_AUTH_SESSION_PRESET: options.sessionPreset }),
  })
  const child = spawn(binary, ['serve'], { env, stdio: ['ignore', 'ignore', 'pipe'] })
  const listen = await new Promise<string>((done, fail) => {
    let pending = ''
    let log = ''
    const timer = setTimeout(() => fail(new Error(`sdk-auth-server did not start:\n${log}`)), 60_000)
    child.on('error', (error) => fail(error))
    child.on('exit', (code) => fail(new Error(`sdk-auth-server exited with ${code}:\n${log}`)))
    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (chunk: string) => {
      log += chunk
      pending += chunk
      const lines = pending.split('\n')
      pending = lines.pop() ?? ''
      for (const line of lines) {
        try {
          const fields = JSON.parse(line).fields
          if (fields?.message === 'sdk-auth-server ready') {
            clearTimeout(timer)
            done(String(fields.listen))
          }
        } catch {
          // Not a JSON line.
        }
      }
    })
  }).catch(async (error: unknown) => {
    await breach.close()
    throw error
  })
  return {
    name: 'rust',
    base: new URL(`http://${listen}`),
    path: '/auth',
    breachLookups: breach.lookups,
    breachSource: true,
    signInBreach: { serve: breach.serve },
    async close() {
      child.kill()
      await breach.close()
      await mailbox.close()
    },
  }
}

export function start(name: TargetName, mailbox: Mailbox, options: StartOptions = {}): Promise<Target> {
  return name === 'typescript' ? typescript(mailbox, options) : rust(mailbox, options)
}
