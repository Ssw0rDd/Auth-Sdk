import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs'
import { isIP } from 'node:net'

import { CLIENT_ADDRESS_HEADER, originalRequest, toNodeHandler } from './adapters.js'
import {
  MemoryBrowserSessionStore,
  MemoryOAuthTransactionStore,
  MemoryPendingFlowStore,
  MemoryTrustedDeviceStore,
  createAuthBff,
  networkHash,
  type AuthBffConfig,
} from './core.js'
import { MisconfiguredError } from './errors.js'
import {
  ENV_VARIABLES,
  SERVER_ONLY_VARIABLES,
  TEST_VARIABLES,
  type Env,
  type FullService,
  type Name,
  type NativeModule,
  type NativeService,
  type SdkAuthFromEnv,
  type SdkAuthFromEnvOptions,
} from './env.js'
import { hibpBreachChecker } from './guards.js'
import { deriveBffKeys, type BffKeys } from './keyring.js'
import { deriveSubkey } from './subkeys.js'
import {
  createNodeAuthBackend,
  createNodeEmailOtpBackend,
  createNodePasswordResetBackend,
  createNodeRegistrationBackend,
  type NodeAuthServiceLike,
  type NodeEmailOtpServiceLike,
  type NodePasswordResetServiceLike,
  type NodeRegistrationServiceLike,
} from './node.js'
import { createEncryptedBffStores, type AtomicBlobStore } from './stores.js'

const fail = (name: string, reason: string): never => {
  throw new MisconfiguredError(name, reason)
}

// The white space Rust's `str::trim` removes. JavaScript's `trim` also strips
// U+FEFF, so a byte-order mark would vanish here and stay a refusal there.
const SPACE = '\\t-\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000'
const EDGES = new RegExp(`^[${SPACE}]+|[${SPACE}]+$`, 'gu')
const trimmed = (value: string): string => value.replace(EDGES, '')

function plain(env: Env, name: Name): string | undefined {
  const value = env[name]
  const text = value === undefined ? '' : trimmed(value)
  return text === '' ? undefined : text
}

/** Most a `_FILE` secret may hold: far above any key or URL, far below a device file's endless stream. */
const MAX_SECRET_FILE_BYTES = 64 * 1024

/** The variables every other key comes from. */
const ROOTS: readonly Name[] = ['SDK_AUTH_ROOT_KEY_B64', 'SDK_AUTH_KEYRING']

function readSecretFile(path: string, fileName: string, root: boolean): string {
  const buffer = Buffer.alloc(MAX_SECRET_FILE_BYTES + 1)
  let descriptor: number | undefined
  try {
    // O_NONBLOCK: opening a FIFO with no writer must not hang the start.
    descriptor = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0))
    const info = fstatSync(descriptor)
    if (!info.isFile()) return fail(fileName, 'must be a regular file')
    if (info.size > MAX_SECRET_FILE_BYTES) return fail(fileName, 'is larger than 64 KiB')
    // Windows reports no such mode; there the folder's ACL decides.
    if (root && process.platform !== 'win32' && (info.mode & 0o007) !== 0) {
      return fail(fileName, 'the key file is readable by other users; use mode 0400 (or defaultMode 0440)')
    }
    const read = readSync(descriptor, buffer, 0, buffer.length, 0)
    if (read > MAX_SECRET_FILE_BYTES) return fail(fileName, 'is larger than 64 KiB')
    // ignoreBOM keeps a byte-order mark in the text, where the format check refuses it.
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buffer.subarray(0, read))
  } catch (error) {
    if (error instanceof MisconfiguredError) throw error
    return fail(fileName, 'the file cannot be read')
  } finally {
    buffer.fill(0)
    if (descriptor !== undefined) closeSync(descriptor)
  }
}

function secret(env: Env, name: Name): string | undefined {
  if (!ENV_VARIABLES[name][1]) throw new TypeError('not a secret variable')
  const direct = plain(env, name)
  const fileName = `${name}_FILE`
  const path = env[fileName] === undefined ? '' : trimmed(env[fileName] as string)
  if (direct !== undefined && path !== '') {
    return fail(name, `set both directly and through ${fileName}`)
  }
  if (direct !== undefined) return direct
  if (path === '') return undefined
  const content = trimmed(readSecretFile(path, fileName, ROOTS.includes(name)))
  return content === '' ? fail(fileName, 'the file is empty') : content
}

function flag(env: Env, name: Name): boolean {
  const value = plain(env, name)
  if (value === undefined || value === '0' || value === 'false') return false
  return value === '1' || value === 'true' ? true : fail(name, 'must be 0, 1, true or false')
}

function integer(env: Env, name: Name, min: number, max: number): number | undefined {
  const value = plain(env, name)
  if (value === undefined) return undefined
  const parsed = /^[0-9]{1,10}$/u.test(value) ? Number(value) : Number.NaN
  return parsed >= min && parsed <= max ? parsed : fail(name, `must be ${min} to ${max}`)
}

function keyId(env: Env, name: Name, pattern: RegExp): string | undefined {
  const value = plain(env, name)
  return value === undefined || pattern.test(value) ? value : fail(name, 'is not a valid key identifier')
}

/**
 * 32 bytes in one of the three forms Rust reads: standard with padding,
 * URL-safe with padding, or URL-safe without. Canonical, one alphabet.
 */
function key(env: Env, name: Name): Uint8Array | undefined {
  const value = secret(env, name)
  if (value === undefined) return undefined
  const form = /^[A-Za-z0-9+/]{43}=$/u.test(value)
    ? 'standard'
    : /^[A-Za-z0-9_-]{43}=$/u.test(value)
      ? 'padded'
      : /^[A-Za-z0-9_-]{43}$/u.test(value)
        ? 'bare'
        : undefined
  const bytes = form === undefined ? undefined : Buffer.from(value, 'base64')
  const canonical = bytes === undefined
    ? undefined
    : form === 'standard'
      ? bytes.toString('base64')
      : form === 'padded'
        ? `${bytes.toString('base64url')}=`
        : bytes.toString('base64url')
  if (bytes === undefined || bytes.byteLength !== 32 || canonical !== value) {
    bytes?.fill(0)
    return fail(name, 'must be base64 of 32 random bytes')
  }
  const material = new Uint8Array(bytes)
  bytes.fill(0)
  return material
}

/** The root key of each generation. `active` is 0 on standby: the per-purpose keys stay in charge. */
interface Roots {
  active: number
  lookup: number
  keys: Array<{ generation: number; material: Uint8Array }>
}

/** Reads the root key once, with the rules of `keyring_from_env` in Rust. */
async function rootKeys(env: Env, loadModule: () => Promise<NativeModule>, wipe: Uint8Array[]): Promise<Roots | undefined> {
  const root = key(env, 'SDK_AUTH_ROOT_KEY_B64')
  if (root !== undefined) wipe.push(root)
  const document = secret(env, 'SDK_AUTH_KEYRING')
  const generation = integer(env, 'SDK_AUTH_ROOT_KEY_GENERATION', 1, 32_767)
  const state = plain(env, 'SDK_AUTH_ROOT_KEY_STATE')
  if (root === undefined && (generation !== undefined || state !== undefined)) {
    return fail(generation === undefined ? 'SDK_AUTH_ROOT_KEY_STATE' : 'SDK_AUTH_ROOT_KEY_GENERATION', 'needs SDK_AUTH_ROOT_KEY_B64')
  }
  if (root !== undefined && document !== undefined) return fail('SDK_AUTH_KEYRING', 'is set together with SDK_AUTH_ROOT_KEY_B64')
  if (root === undefined && document === undefined) return undefined
  if (root !== undefined && generation === undefined) {
    return fail('SDK_AUTH_ROOT_KEY_GENERATION', 'is required with SDK_AUTH_ROOT_KEY_B64')
  }
  if (state !== undefined && state !== 'active' && state !== 'standby') {
    return fail('SDK_AUTH_ROOT_KEY_STATE', 'must be active or standby')
  }
  // An older binding ignores the options it does not know, so on standby the
  // root would be missing from it without a word.
  const { parseKeyring } = await loadModule()
  if (parseKeyring === undefined) return fail('@sdk-auth/node', 'has no root key support; install the version of @sdk-auth/bff')
  if (root !== undefined) {
    const active = state === 'standby' ? 0 : (generation as number)
    return { active, lookup: active, keys: [{ generation: generation as number, material: root }] }
  }
  try {
    const roots = parseKeyring(document as string)
    wipe.push(...roots.keys.map(({ material }) => material))
    return roots
  } catch (error) {
    // The binding's refusals are fixed texts that quote nothing of the document.
    const text = /^MISCONFIGURED:([\x20-\x7e]{1,200})$/u.exec(error instanceof Error ? error.message : '')?.[1]
    return fail('SDK_AUTH_KEYRING', text ?? 'is not a valid keyring document')
  }
}

/** The key of one purpose. At module level, so no closure of a running host keeps `env` and its secrets reachable. */
function purposeKey(env: Env, name: Name, roots: Roots | undefined): Uint8Array | undefined {
  const material = key(env, name)
  // It would undo the separation the root exists for.
  if (material !== undefined && roots?.keys.some((root) => Buffer.compare(root.material, material) === 0)) {
    material.fill(0)
    fail(name, 'must differ from every root key')
  }
  return material
}

/** The refusal for a missing key. On standby it never hints at activating the root: that would leave behind what the lost key sealed. */
const keyRequired = (name: Name, roots: Roots | undefined, why = ''): never =>
  fail(name, roots === undefined
    ? `is required unless a root key is active (SDK_AUTH_ROOT_KEY_B64)${why}`
    : 'is required while the root key is on standby; restore the key in use')

function url(env: Env, name: Name, schemes: readonly string[]): string | undefined {
  const value = secret(env, name)
  if (value === undefined) return undefined
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//iu.exec(value)?.[1]?.toLowerCase()
  return scheme !== undefined && schemes.includes(scheme)
    ? value
    : fail(name, `must be a ${schemes.join(' or ')} URL`)
}

function text(env: Env, name: Name, max: number): string | undefined {
  const value = plain(env, name)
  if (value === undefined) return undefined
  // eslint-disable-next-line no-control-regex
  return /[\u0000-\u001f\u007f-\u009f]/u.test(value) || [...value].length > max
    ? fail(name, `must be printable text of at most ${max} characters`)
    : value
}

function origin(env: Env): { origin: string; loopbackHttp: boolean; insecure: boolean } {
  const name = 'SDK_AUTH_PUBLIC_ORIGIN'
  const value = plain(env, name)
  if (value === undefined) return fail(name, 'is required')
  let parsed: URL
  try {
    parsed = new URL(value)
  } catch {
    return fail(name, 'must be an origin such as https://app.example.com')
  }
  // Like Rust: one trailing slash and an upper-case host are accepted and normalized.
  if (
    (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
    parsed.pathname !== '/' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    /[?#]/u.test(value) ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    value.replace(/\/$/u, '').toLowerCase() !== parsed.origin.toLowerCase()
  ) {
    return fail(name, 'must be an origin such as https://app.example.com')
  }
  const insecure = flag(env, 'SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST')
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)
  if (parsed.protocol === 'http:' && !(insecure && loopback)) {
    return fail(name, 'http is accepted only on a loopback host with SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1')
  }
  return { origin: parsed.origin, loopbackHttp: parsed.protocol === 'http:', insecure }
}

const KEY_ID = /^[A-Za-z0-9_.-]{1,64}$/u
const BFF_KEY_ID = /^[A-Za-z0-9_-]{1,64}$/u
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/u

/** Milliseconds since the epoch of a real RFC 3339 instant (a leap second counts as :59), else NaN. */
function rfc3339Time(value: string): number {
  const parts = RFC3339.exec(value)
  if (parts === null) return Number.NaN
  const [year, month, day, hour, minute, second] = parts.slice(1, 7).map(Number) as [number, number, number, number, number, number]
  const offset = parts[7] === undefined ? 0 : (parts[7] === '-' ? -1 : 1) * (Number(parts[8]) * 60 + Number(parts[9]))
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute, Math.min(second, 59)))
  if (
    date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day ||
    hour > 23 || minute > 59 || second > 60 || Number(parts[8] ?? 0) > 23 || Number(parts[9] ?? 0) > 59
  ) return Number.NaN
  return date.getTime() - offset * 60_000
}

type StoreKind = 'postgres' | 'sqlite'

function storeKind(env: Env): StoreKind {
  const postgres = secret(env, 'SDK_AUTH_POSTGRES_URL') !== undefined
  const sqlite = plain(env, 'SDK_AUTH_SQLITE_PATH') !== undefined
  const named = plain(env, 'SDK_AUTH_STORE')?.toLowerCase()
  if (named === 'memory') {
    return fail('SDK_AUTH_STORE', 'the Node binding has no memory store; use sqlite (a temporary file) for development')
  }
  if (named !== undefined && named !== 'postgres' && named !== 'sqlite') {
    return fail('SDK_AUTH_STORE', 'must be postgres, sqlite or memory')
  }
  if (postgres && sqlite) return fail('SDK_AUTH_STORE', 'both SDK_AUTH_POSTGRES_URL and SDK_AUTH_SQLITE_PATH are set')
  if (named === 'postgres' && !postgres) return fail('SDK_AUTH_STORE', 'postgres needs SDK_AUTH_POSTGRES_URL')
  if (named === 'sqlite' && !sqlite) return fail('SDK_AUTH_STORE', 'sqlite needs SDK_AUTH_SQLITE_PATH')
  if (!postgres && !sqlite) return fail('SDK_AUTH_STORE', 'set SDK_AUTH_POSTGRES_URL or SDK_AUTH_SQLITE_PATH')
  return postgres ? 'postgres' : 'sqlite'
}

/** Words the policy refuses: at most 100, each 3 to 64 code points. */
function contextWords(env: Env): string[] | undefined {
  const name = 'SDK_AUTH_PASSWORD_CONTEXT_WORDS'
  const value = plain(env, name)
  if (value === undefined) return undefined
  const words = value.split(',').map((word) => word.trim()).filter((word) => word !== '')
  if (words.length > 100 || words.some((word) => [...word].length < 3 || [...word].length > 64)) {
    return fail(name, 'takes at most 100 comma-separated words of 3 to 64 characters')
  }
  return words
}

/** `storage`, `cookies` and `cache` separated by commas, or `off`; as the Rust server reads it. */
function clearSiteData(env: Env): Array<'storage' | 'cookies' | 'cache'> | false | undefined {
  const name = 'SDK_AUTH_CLEAR_SITE_DATA'
  const value = plain(env, name)
  if (value === undefined) return undefined
  if (value === 'off') return false
  const kinds = value.split(',').map((item) => trimmed(item))
  if (!kinds.every((kind): kind is 'storage' | 'cookies' | 'cache' => ['storage', 'cookies', 'cache'].includes(kind))) {
    return fail(name, 'must be storage, cookies and cache separated by commas, or off')
  }
  return [...new Set(kinds)]
}

/**
 * `off` or absent. The sign-in check needs a breach source the Node binding does not have, so
 * `require_change` and `flag` stop the start: a policy that would silently never run is worse.
 */
function compromisedPassword(env: Env): string | undefined {
  const name = 'SDK_AUTH_COMPROMISED_PASSWORD'
  const value = plain(env, name)
  if (value === undefined || value === 'off') return value
  return ['require_change', 'flag'].includes(value)
    ? fail(name, 'the Node binding has no breach source in 0.10; the sign-in check runs in the Rust server (sdk-auth-server)')
    : fail(name, 'must be require_change, flag or off')
}

/** The native service checks the same; it is said here because its refusal carries no reason. */
function passwordSeal(env: Env, active: boolean, warn: (message: string) => void): { passwordSeal?: string; passwordSealUntil?: string } {
  const MODE = 'SDK_AUTH_PASSWORD_SEAL'
  const UNTIL = 'SDK_AUTH_PASSWORD_SEAL_UNTIL'
  const mode = plain(env, MODE)
  const until = plain(env, UNTIL)
  if (mode !== undefined && mode !== 'accept-legacy' && mode !== 'require') fail(MODE, 'must be accept-legacy or require')
  if (until !== undefined && mode !== 'accept-legacy') fail(UNTIL, `goes only with ${MODE}=accept-legacy`)
  if (mode === undefined) return {}
  if (!active) fail(MODE, 'needs an active root key (SDK_AUTH_ROOT_KEY_B64)')
  if (mode === 'require') return { passwordSeal: mode }
  if (until === undefined) return fail(UNTIL, `is required with ${MODE}=accept-legacy`)
  const left = rfc3339Time(until) - Date.now()
  if (Number.isNaN(left)) fail(UNTIL, 'must be an RFC 3339 time with an offset (Z or +hh:mm)')
  if (left <= 0) fail(UNTIL, `is over: move the date, seal the remaining passwords, then set ${MODE}=require`)
  if (left > 90 * 86_400_000) fail(UNTIL, 'can be at most 90 days from now')
  warn(`sdk-auth: passwords without a seal are accepted until ${until}; from then on the service does not start with ${MODE}=accept-legacy`)
  return { passwordSeal: mode, passwordSealUntil: until }
}

/** `aal1` (the default), `aal2`, `aal3` or `custom`; the limits per preset are the native service's. */
function sessionPreset(env: Env): string | undefined {
  const value = plain(env, 'SDK_AUTH_SESSION_PRESET')
  return value === undefined || ['aal1', 'aal2', 'aal3', 'custom'].includes(value)
    ? value
    : fail('SDK_AUTH_SESSION_PRESET', 'must be aal1, aal2, aal3 or custom')
}

function sessionFloor(env: Env): string | undefined {
  const name = 'SDK_AUTH_SESSION_ISSUED_AFTER'
  const value = plain(env, name)
  if (value === undefined) return undefined
  const at = rfc3339Time(value)
  if (Number.isNaN(at)) return fail(name, 'must be an RFC 3339 time with an offset (Z or +hh:mm)')
  return at > Date.now() + 5 * 60_000 ? fail(name, 'is more than 5 minutes in the future') : value
}

/** The n-th entry from the right of `X-Forwarded-For`, read as one list; any unreadable entry voids it. */
function forwarded(header: string | string[] | undefined, hops: number): string | undefined {
  const entries = (Array.isArray(header) ? header : [header ?? '']).flatMap((line) => line.split(',')).map((entry) => entry.trim())
  if (entries.length > 64) return undefined
  const entry = entries[entries.length - hops]
  if (entry === undefined || entry === '') return undefined
  if (isIP(entry) !== 0) return entry
  const bracketed = /^\[([^\]]+)\]:\d{1,5}$/u.exec(entry)?.[1]
  if (bracketed !== undefined && isIP(bracketed) === 6) return bracketed
  const v4 = /^([0-9.]+):\d{1,5}$/u.exec(entry)?.[1]
  return v4 !== undefined && isIP(v4) === 4 ? v4 : undefined
}

async function loadNative(): Promise<NativeModule> {
  const name = '@sdk-auth/node'
  try {
    return (await import(name)) as NativeModule
  } catch {
    return fail(name, 'the native binding cannot be loaded; install @sdk-auth/node')
  }
}

/**
 * A native error is reported by its code only. The binding puts the code in
 * front of the message (`STORAGE_UNAVAILABLE:...`); the rest never leaves.
 */
function native<T>(operation: () => T | Promise<T>): Promise<T> {
  return Promise.resolve()
    .then(operation)
    .catch((error: unknown) => {
      const message = typeof error === 'object' && error !== null ? (error as { message?: unknown }).message : undefined
      const prefix = typeof message === 'string' ? /^([A-Z][A-Z_]*):/u.exec(message)?.[1] : undefined
      const code = typeof error === 'object' && error !== null ? (error as { code?: unknown }).code : undefined
      throw new MisconfiguredError(
        typeof message === 'string' ? variableNamed(message) : 'SDK_AUTH_*',
        `the native service refused its configuration (${prefix ?? (typeof code === 'string' ? code : 'error')})`,
      )
    })
}

/** The variable a native refusal is about: it names one of them, or an option that has one. Never a value. */
function variableNamed(message: string): string {
  const variable = /\bSDK_AUTH_[A-Z0-9_]+\b/u.exec(message)?.[0]
  if (variable !== undefined) return variable
  if (/argon2/iu.test(message)) return 'SDK_AUTH_ARGON2_*'
  if (/rootKeys|Generation/u.test(message)) return 'SDK_AUTH_ROOT_KEY_*'
  if (/compromisedPassword/u.test(message)) return 'SDK_AUTH_COMPROMISED_PASSWORD'
  if (/breachRecheckDays/u.test(message)) return 'SDK_AUTH_BREACH_RECHECK_DAYS'
  if (/sessionPreset/u.test(message)) return 'SDK_AUTH_SESSION_PRESET'
  return 'SDK_AUTH_*'
}

/** What the environment decides; `options.bff` may not say it again. */
const OWNED_BY_ENV = [
  'publicOrigin',
  'allowInsecureLoopback',
  'basePath',
  'backend',
  'transactions',
  'sessions',
  'pendingFlows',
  'trustedDevices',
  'device',
] as const

/** An `SDK_AUTH_*` variable this host does not read is a typo or a setting that would be lost: refuse it. */
function refuseUnknownVariables(env: Env): void {
  const serverOnly: readonly string[] = SERVER_ONLY_VARIABLES
  for (const [name, value] of Object.entries(env)) {
    if (!name.startsWith('SDK_AUTH_') || value === undefined || trimmed(value) === '') continue
    if (name in ENV_VARIABLES || serverOnly.includes(name) || TEST_VARIABLES.includes(name)) continue
    if (name.endsWith('_FILE')) {
      const base = name.slice(0, -5)
      if (base in ENV_VARIABLES) {
        if (!ENV_VARIABLES[base as Name][1]) fail(name, 'cannot be read from a file')
        continue
      }
      if (serverOnly.includes(base) && /^SDK_AUTH_DELIVERY_WEBHOOK_(URL|SECRET)$/u.test(base)) continue
    }
    fail(name, 'is not a variable this host reads')
  }
}

/** Visible ASCII, once, cut to 256 bytes: what the Rust server sends as the user agent. */
function userAgent(request: Request): string | undefined {
  const value = request.headers.get('user-agent')
  const text = value === null ? '' : trimmed(value)
  return /^[\x20-\x7e]+$/u.test(text) ? text.slice(0, 256) : undefined
}

/**
 * The password breach check the environment asks for. `api` and `strict` use
 * Pwned Passwords through the BFF; a custom source has no equivalent here
 * (the Rust one pins the resolved address), so it is refused, not ignored.
 */
function breachCheck(env: Env, host: AuthBffConfig['passwordBreach']): AuthBffConfig['passwordBreach'] {
  const names = [
    'SDK_AUTH_BREACH_CHECK',
    'SDK_AUTH_BREACH_CHECK_URL',
    'SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST',
    'SDK_AUTH_BREACH_CHECK_TIMEOUT_MS',
    'SDK_AUTH_BREACH_CHECK_MIN_COUNT',
  ] as const
  const mode = plain(env, 'SDK_AUTH_BREACH_CHECK')
  if (mode !== undefined && mode !== 'api' && mode !== 'strict' && mode !== 'off') {
    fail('SDK_AUTH_BREACH_CHECK', 'must be api, strict or off')
  }
  if (host !== undefined) {
    const set = names.find((name) => plain(env, name) !== undefined)
    return set === undefined ? host : fail(set, 'conflicts with bff.passwordBreach: use one of the two')
  }
  if (mode === 'off') return undefined
  for (const name of ['SDK_AUTH_BREACH_CHECK_URL', 'SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST'] as const) {
    if (plain(env, name) !== undefined) {
      fail(name, 'has no equivalent in the Node host: pass bff.passwordBreach with your own checker')
    }
  }
  return {
    checker: hibpBreachChecker({
      timeoutMs: integer(env, 'SDK_AUTH_BREACH_CHECK_TIMEOUT_MS', 500, 5_000) ?? 1_500,
      minimumCount: integer(env, 'SDK_AUTH_BREACH_CHECK_MIN_COUNT', 1, 1_000) ?? 1,
    }),
    onUnavailable: mode === 'strict' ? 'reject' : 'allow',
  }
}

/** A refusal by `createAuthBff` is a configuration error too. */
function misconfigured(error: unknown): MisconfiguredError {
  if (error instanceof MisconfiguredError) return error
  const message = error instanceof Error ? error.message : 'the BFF configuration is not valid'
  return new MisconfiguredError(/in-memory/u.test(message) ? 'SDK_AUTH_BFF_KEY_B64' : 'SDK_AUTH_*', message)
}

/** The body of `createSdkAuthFromEnv`, see env.ts. */
export async function buildSdkAuthFromEnv(
  env: Env = process.env,
  options: SdkAuthFromEnvOptions = {},
): Promise<SdkAuthFromEnv> {
  // Every key given to the native side, which copies them: wiped also when the start is refused.
  const wipe: Uint8Array[] = []
  try {
    return await build(env, options, wipe)
  } finally {
    for (const material of wipe) material.fill(0)
  }
}

async function build(env: Env, options: SdkAuthFromEnvOptions, wipe: Uint8Array[]): Promise<SdkAuthFromEnv> {
  refuseUnknownVariables(env)
  for (const owned of OWNED_BY_ENV) {
    if (options.bff?.[owned] !== undefined) fail('options.bff', `${owned} comes from the environment and cannot be set here`)
  }
  const store = storeKind(env)
  const publicOrigin = origin(env)
  const realmId = plain(env, 'SDK_AUTH_REALM_ID')
  if (realmId === undefined) fail('SDK_AUTH_REALM_ID', 'is required')
  else if (!UUID.test(realmId) || /^[0-]+$/u.test(realmId.replaceAll('-', ''))) {
    fail('SDK_AUTH_REALM_ID', 'must be a UUID other than the nil one')
  }
  // The same rule as the BFF core, so the refusal comes before the database is touched.
  const basePath = plain(env, 'SDK_AUTH_BASE_PATH')
  if (basePath !== undefined && (!/^\/[a-z0-9/_-]*$/u.test(basePath) || basePath.endsWith('/') || basePath.includes('//'))) {
    fail('SDK_AUTH_BASE_PATH', 'must be a lowercase absolute path without a trailing slash, like /auth')
  }

  let loaded: NativeModule | undefined
  const loadModule = async (): Promise<NativeModule> => (loaded ??= options.native ?? (await loadNative()))
  const roots = await rootKeys(env, loadModule, wipe)
  const active = roots !== undefined && roots.active !== 0
  const derived = new Map<number, BffKeys>()
  if (roots !== undefined) {
    const states: string[] = []
    const checks: string[] = []
    for (const { generation, material } of roots.keys) {
      try {
        derived.set(generation, await deriveBffKeys(material, generation))
      } catch (error) {
        // Fixed texts: a root of zeros, or a published one.
        fail('SDK_AUTH_ROOT_KEY_B64', error instanceof Error ? error.message : 'is not usable')
      }
      states.push(`${generation}:${generation === roots.active ? 'active' : generation > roots.active ? 'standby' : 'retired'}`)
      checks.push(`${generation}:${Buffer.from(await deriveSubkey(material, 'key-check')).toString('hex', 0, 4)}`)
    }
    // As the Rust server logs it: hosts that differ here do not open what the others seal.
    console.info(`sdk-auth: keyring generations=[${states}] lookup=${active ? roots.lookup : 'none'} kcv=[${checks}]`)
  }
  // Of a derived key that finds data by value, on standby none.
  const lookup = active ? derived.get(roots.lookup) : undefined

  // With an active root the vault keys only open what they sealed.
  const vaultKeys: Array<{ keyId: string; material: Uint8Array }> = []
  const vaultKey = purposeKey(env, 'SDK_AUTH_VAULT_KEY_B64', roots)
  if (vaultKey === undefined && !active) keyRequired('SDK_AUTH_VAULT_KEY_B64', roots)
  const vaultKeyId = keyId(env, 'SDK_AUTH_VAULT_KEY_ID', KEY_ID) ?? 'auth-v1'
  if (vaultKey !== undefined) {
    wipe.push(vaultKey)
    vaultKeys.push({ keyId: vaultKeyId, material: vaultKey })
  }
  const retired = purposeKey(env, 'SDK_AUTH_RETIRED_VAULT_KEY_B64', roots)
  if (retired !== undefined) {
    wipe.push(retired)
    const retiredId = keyId(env, 'SDK_AUTH_RETIRED_VAULT_KEY_ID', KEY_ID)
    if (retiredId === undefined) fail('SDK_AUTH_RETIRED_VAULT_KEY_ID', 'is required with SDK_AUTH_RETIRED_VAULT_KEY_B64')
    else if (vaultKey !== undefined && retiredId === vaultKeyId) fail('SDK_AUTH_RETIRED_VAULT_KEY_ID', 'must differ from SDK_AUTH_VAULT_KEY_ID')
    vaultKeys.push({ keyId: retiredId as string, material: retired })
  }

  const totpIssuer = text(env, 'SDK_AUTH_TOTP_ISSUER', 80)
  const appName = text(env, 'SDK_AUTH_APP_NAME', 256) ?? totpIssuer
  const emailOtpKey = purposeKey(env, 'SDK_AUTH_EMAIL_OTP_KEY_B64', roots)
  if (emailOtpKey !== undefined) wipe.push(emailOtpKey)
  if (emailOtpKey !== undefined && options.deliverEmailOtp === undefined) {
    fail('SDK_AUTH_EMAIL_OTP_KEY_B64', 'needs the deliverEmailOtp option: without it no code can be sent')
  }
  if (emailOtpKey === undefined && options.deliverEmailOtp !== undefined && !active) {
    keyRequired('SDK_AUTH_EMAIL_OTP_KEY_B64', roots, ' with the deliverEmailOtp option')
  }
  // All three or none: a cost judged from one or two of them would hide a typo.
  const memoryKib = integer(env, 'SDK_AUTH_ARGON2_MEMORY_KIB', 7_168, 1_048_576)
  const iterations = integer(env, 'SDK_AUTH_ARGON2_ITERATIONS', 1, 10)
  const parallelism = integer(env, 'SDK_AUTH_ARGON2_PARALLELISM', 1, 8)
  const given = [memoryKib, iterations, parallelism].filter((value) => value !== undefined).length
  if (given > 0 && given < 3) fail('SDK_AUTH_ARGON2_*', 'needs all three SDK_AUTH_ARGON2_* or none')
  const argon2 = given === 3 ? { memoryKib, iterations, parallelism } : undefined
  // As in sdk-auth-server: a limit only where the owner has a way around it, a
  // signed device cookie, and a way out of it, a reset link.
  const limited = active && options.deliverReset !== undefined
  const LIMIT = 'SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES'
  const failureLimit = integer(env, LIMIT, 0, 100)
  if (failureLimit !== undefined && failureLimit > 0) {
    if (failureLimit < 10) fail(LIMIT, 'must be 10 to 100, or 0 for no limit')
    if (!limited) fail(LIMIT, 'needs an active root key (SDK_AUTH_ROOT_KEY_B64) and the deliverReset option')
  }
  if (failureLimit === undefined && !limited) {
    (options.onWarn ?? console.warn)(`sdk-auth: wrong passwords in a row have no limit: it needs an active root key (SDK_AUTH_ROOT_KEY_B64) and the deliverReset option; ${LIMIT}=0 accepts that`)
  }
  const nativeOptions: Record<string, unknown> = {
    ...(active ? {} : { activeKeyId: vaultKeyId }),
    vaultKeys,
    ...(roots === undefined
      ? {}
      : {
        rootKeys: roots.keys.map(({ generation, material }) => ({ generation, material })),
        activeGeneration: roots.active,
        ...(active ? { lookupGeneration: roots.lookup } : {}),
      }),
    sessionIssuedAfter: sessionFloor(env),
    sessionPreset: sessionPreset(env),
    compromisedPassword: compromisedPassword(env),
    breachRecheckDays: integer(env, 'SDK_AUTH_BREACH_RECHECK_DAYS', 1, 90),
    accessTtlSeconds: integer(env, 'SDK_AUTH_SESSION_ACCESS_TTL_SECONDS', 1, 31_536_000),
    sessionTtlSeconds: integer(env, 'SDK_AUTH_SESSION_TTL_SECONDS', 1, 31_536_000),
    rememberMeTtlSeconds: integer(env, 'SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS', 1, 31_536_000),
    idleTimeoutSeconds: integer(env, 'SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS', 0, 31_536_000),
    touchIntervalSeconds: integer(env, 'SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS', 1, 900),
    maxConcurrentHashes: integer(env, 'SDK_AUTH_MAX_CONCURRENT_HASHES', 1, 256),
    hashQueueTimeoutMs: integer(env, 'SDK_AUTH_HASH_QUEUE_TIMEOUT_MS', 100, 30_000),
    loginFailureFloorMs: integer(env, 'SDK_AUTH_LOGIN_FAILURE_FLOOR_MS', 0, 5_000),
    loginMaxConsecutiveFailures: failureLimit ?? (limited ? 100 : 0),
    ...passwordSeal(env, active, options.onWarn ?? console.warn),
    passwordMinLength: integer(env, 'SDK_AUTH_PASSWORD_MIN_LENGTH', 8, 64),
    passwordContextWords: contextWords(env),
    appName,
    ...(argon2 === undefined ? {} : { argon2 }),
    ...(options.deliverEmailOtp === undefined
      ? {}
      : { emailOtp: { mode: 'existing_users_only', ...(emailOtpKey === undefined ? {} : { pepper: emailOtpKey }) } }),
  }
  const redisUrl = url(env, 'SDK_AUTH_REDIS_URL', ['redis', 'rediss'])
  const redisKey = purposeKey(env, 'SDK_AUTH_REDIS_PRIVACY_KEY_B64', roots)
  if (redisKey !== undefined) wipe.push(redisKey)
  if (redisUrl === undefined && redisKey !== undefined) fail('SDK_AUTH_REDIS_PRIVACY_KEY_B64', 'needs SDK_AUTH_REDIS_URL')
  if (redisUrl !== undefined) {
    if (redisKey === undefined && !active) keyRequired('SDK_AUTH_REDIS_PRIVACY_KEY_B64', roots, ' with SDK_AUTH_REDIS_URL')
    if (store !== 'postgres') fail('SDK_AUTH_REDIS_URL', 'the Node binding shares rate limits through Redis only with postgres')
    nativeOptions.redisRateLimit = {
      redisUrl,
      ...(redisKey === undefined ? {} : { privacyKey: redisKey }),
      allowInsecureLocalhost: flag(env, 'SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST'),
    }
  }
  const postgresUrl = url(env, 'SDK_AUTH_POSTGRES_URL', ['postgres', 'postgresql'])
  const postgresInsecure = flag(env, 'SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST')
  if (plain(env, 'SDK_AUTH_POSTGRES_MAX_CONNECTIONS') !== undefined) {
    fail('SDK_AUTH_POSTGRES_MAX_CONNECTIONS', 'has no equivalent in the Node host: the native pool size is fixed')
  }
  const sqlitePath = plain(env, 'SDK_AUTH_SQLITE_PATH')

  const networkKey = purposeKey(env, 'SDK_AUTH_NETWORK_HASH_KEY_B64', roots) ?? lookup?.networkHashKey
  const hops = integer(env, 'SDK_AUTH_TRUSTED_PROXY_HOPS', 0, 8) ?? 0
  if (networkKey === undefined && hops > 0) {
    fail('SDK_AUTH_TRUSTED_PROXY_HOPS', 'needs SDK_AUTH_NETWORK_HASH_KEY_B64')
  }
  if (networkKey === undefined && !(publicOrigin.loopbackHttp && publicOrigin.insecure)) {
    keyRequired('SDK_AUTH_NETWORK_HASH_KEY_B64', roots, ': without it lockouts cannot tell networks apart')
  }
  if (networkKey === undefined) {
    (options.onWarn ?? console.warn)('sdk-auth: SDK_AUTH_NETWORK_HASH_KEY_B64 is not set, so the per-network limits are off and the lockout covers the whole account; set it before production')
  }

  const bffKey = purposeKey(env, 'SDK_AUTH_BFF_KEY_B64', roots)
  const bffKeyId = keyId(env, 'SDK_AUTH_BFF_KEY_ID', BFF_KEY_ID) ?? 'bff-v1'
  const bffIndex = purposeKey(env, 'SDK_AUTH_BFF_INDEX_KEY_B64', roots) ?? lookup?.indexKey
  const retiredBff = purposeKey(env, 'SDK_AUTH_RETIRED_BFF_KEY_B64', roots)
  const retiredBffId = keyId(env, 'SDK_AUTH_RETIRED_BFF_KEY_ID', BFF_KEY_ID)
  if (retiredBff !== undefined && retiredBffId === undefined) {
    fail('SDK_AUTH_RETIRED_BFF_KEY_ID', 'is required with SDK_AUTH_RETIRED_BFF_KEY_B64')
  }
  if (retiredBffId === bffKeyId && retiredBff !== undefined && bffKey !== undefined) {
    fail('SDK_AUTH_RETIRED_BFF_KEY_ID', 'must differ from SDK_AUTH_BFF_KEY_ID')
  }
  const hstsMaxAge = integer(env, 'SDK_AUTH_HSTS_MAX_AGE_SECONDS', 0, 63_072_000)
  const hstsSubdomains = flag(env, 'SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS')
  const passwordBreach = breachCheck(env, options.bff?.passwordBreach)
  const clearData = clearSiteData(env)

  let stores: Pick<AuthBffConfig, 'transactions' | 'sessions' | 'pendingFlows' | 'trustedDevices'>
  if (options.blobs === undefined) {
    stores = {
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      trustedDevices: new MemoryTrustedDeviceStore(),
    }
  } else {
    if (bffKey === undefined && !active) keyRequired('SDK_AUTH_BFF_KEY_B64', roots, ' with encrypted browser stores')
    if (bffIndex === undefined) keyRequired('SDK_AUTH_BFF_INDEX_KEY_B64', roots, ' with encrypted browser stores')
    const keys: Record<string, Uint8Array> = Object.assign({}, ...[...derived.values()].map(({ recordKeys }) => recordKeys))
    if (bffKey !== undefined) keys[bffKeyId] = bffKey
    if (retiredBff !== undefined) keys[retiredBffId as string] = retiredBff
    try {
      stores = createEncryptedBffStores({
        blobs: options.blobs,
        prefix: 'sdk-auth',
        activeKeyId: active ? `root:${roots.active}` : bffKeyId,
        keys,
        indexKey: bffIndex as Uint8Array,
      })
    } catch {
      return fail('SDK_AUTH_BFF_INDEX_KEY_B64', 'must differ from every SDK_AUTH_BFF_KEY_B64 and be 32 bytes')
    }
  }

  // Only the Node path knows the TCP peer. The Fetch path trusts no header: a
  // client could write it, so the address comes from `fetchClientAddress` or is unknown.
  const addresses = new WeakMap<Request, string>()
  let warned = false
  const device = async (request: Request) => {
    let reported = addresses.get(request)
    if (reported === undefined && options.fetchClientAddress !== undefined) {
      try {
        reported = (await options.fetchClientAddress(originalRequest(request))) ?? undefined
      } catch {
        reported = undefined
      }
    }
    const agent = userAgent(request)
    const network = networkKey !== undefined && reported !== undefined && reported.length <= 64 && isIP(reported) !== 0
      ? { networkHash: await networkHash(reported, networkKey) }
      : {}
    if (passwordBreach !== undefined && networkKey !== undefined && !('networkHash' in network) && !warned) {
      warned = true
      ;(options.onWarn ?? console.warn)('sdk-auth: a request had no client network, so the per-network limits of the breached-password check are off; give fetchClientAddress, or use nodeHandler()')
    }
    return { ...network, ...(agent === undefined ? {} : { userAgent: agent }) }
  }
  const configFor = (service: NodeAuthServiceLike & Partial<FullService>): AuthBffConfig => {
    const full = service as FullService
    return {
      ...options.bff,
      publicOrigin: publicOrigin.origin,
      allowInsecureLoopback: publicOrigin.loopbackHttp,
      providers: options.bff?.providers ?? {},
      backend: createNodeAuthBackend({ realmId: realmId as string, service }),
      ...stores,
      device,
      ...(basePath === undefined ? {} : { basePath }),
      ...(passwordBreach === undefined ? {} : { passwordBreach }),
      ...(clearData === undefined ? {} : { clearSiteData: clearData }),
      ...(options.deliverVerification === undefined
        ? {}
        : {
          registration: createNodeRegistrationBackend({
            realmId: realmId as string,
            service: full,
            deliverVerification: options.deliverVerification,
            ...(options.onDeliveryError === undefined ? {} : { onDeliveryError: options.onDeliveryError }),
          }),
        }),
      ...(options.deliverReset === undefined
        ? {}
        : {
          passwordReset: createNodePasswordResetBackend({
            realmId: realmId as string,
            service: full,
            deliverReset: options.deliverReset,
            ...(options.onDeliveryError === undefined ? {} : { onDeliveryError: options.onDeliveryError }),
          }),
        }),
      ...(options.deliverEmailOtp === undefined
        ? {}
        : {
          emailOtp: createNodeEmailOtpBackend({
            realmId: realmId as string,
            service: service as unknown as NodeEmailOtpServiceLike,
            deliverEmailOtp: options.deliverEmailOtp,
            ...(options.onDeliveryError === undefined ? {} : { onDeliveryError: options.onDeliveryError }),
          }),
        }),
      ...(hstsMaxAge === undefined && !hstsSubdomains
        ? {}
        : { hsts: { maxAgeSeconds: hstsMaxAge ?? 31_536_000, includeSubDomains: hstsSubdomains } }),
    }
  }
  // The BFF refuses a configuration (production guard, base path, providers)
  // before anything is opened; the real one is built over the open service.
  try {
    createAuthBff(configFor({} as NodeAuthServiceLike))
  } catch (error) {
    throw misconfigured(error)
  }

  const module = await loadModule()
  if (options.migrate === true) {
    await native(() => (store === 'postgres'
      ? module.migratePostgres(postgresUrl as string, postgresInsecure)
      : module.migrateSqlite(sqlitePath as string)))
  }
  const service: NodeAuthServiceLike & NativeService = await native(() => (store === 'postgres'
    ? module.NodeAuthService.connectPostgres({
      ...nativeOptions,
      databaseUrl: postgresUrl,
      allowInsecureLocalhost: postgresInsecure,
    })
    : new module.NodeAuthService({ ...nativeOptions, sqlitePath })))

  let handler: (request: Request) => Promise<Response>
  try {
    handler = createAuthBff(configFor(service))
  } catch (error) {
    await Promise.resolve(service.close?.()).catch(() => undefined)
    throw misconfigured(error)
  }
  const clientAddress: SdkAuthFromEnv['clientAddress'] = (request) =>
    hops === 0 ? request.socket.remoteAddress : forwarded(request.headers['x-forwarded-for'], hops)
  return {
    handler,
    nodeHandler: (nodeOptions = {}) =>
      toNodeHandler(
        (request) => {
          const address = request.headers.get(CLIENT_ADDRESS_HEADER)
          if (address !== null) addresses.set(request, address)
          return handler(request)
        },
        {
          publicOrigin: publicOrigin.origin,
          ...(nodeOptions.maxBodyBytes === undefined ? {} : { maxBodyBytes: nodeOptions.maxBodyBytes }),
          clientAddress,
        },
      ),
    service,
    publicOrigin: publicOrigin.origin,
    clientAddress,
    close: async () => { await service.close?.() },
  }
}
