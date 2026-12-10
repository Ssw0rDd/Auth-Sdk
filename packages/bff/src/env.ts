import { readFileSync } from 'node:fs'
import { isIP } from 'node:net'

import { CLIENT_ADDRESS_HEADER } from './adapters.js'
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

export { MisconfiguredError }
import {
  createNodeAuthBackend,
  createNodePasswordResetBackend,
  createNodeRegistrationBackend,
  type NodeAuthServiceLike,
  type NodePasswordResetServiceLike,
  type NodeRegistrationServiceLike,
} from './node.js'
import { createEncryptedBffStores, type AtomicBlobStore } from './stores.js'

type Format =
  | 'base64-32' | 'enum' | 'flag' | 'integer' | 'key-id' | 'origin' | 'path'
  | 'rfc3339' | 'text' | 'url' | 'url-path' | 'uuid'

/**
 * Every variable this file reads: its format and whether `NAME_FILE` may carry
 * it, exactly as docs/config/env.schema.json says. A test compares the two.
 */
export const ENV_VARIABLES = {
  SDK_AUTH_STORE: ['enum', false],
  SDK_AUTH_POSTGRES_URL: ['url', true],
  SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST: ['flag', false],
  SDK_AUTH_SQLITE_PATH: ['path', false],
  SDK_AUTH_REDIS_URL: ['url', true],
  SDK_AUTH_REDIS_PRIVACY_KEY_B64: ['base64-32', true],
  SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST: ['flag', false],
  SDK_AUTH_VAULT_KEY_B64: ['base64-32', true],
  SDK_AUTH_VAULT_KEY_ID: ['key-id', false],
  SDK_AUTH_RETIRED_VAULT_KEY_B64: ['base64-32', true],
  SDK_AUTH_RETIRED_VAULT_KEY_ID: ['key-id', false],
  SDK_AUTH_SESSION_ISSUED_AFTER: ['rfc3339', false],
  SDK_AUTH_MAX_CONCURRENT_HASHES: ['integer', false],
  SDK_AUTH_HASH_QUEUE_TIMEOUT_MS: ['integer', false],
  SDK_AUTH_PASSWORD_MIN_LENGTH: ['integer', false],
  SDK_AUTH_PASSWORD_CONTEXT_WORDS: ['text', false],
  SDK_AUTH_APP_NAME: ['text', false],
  SDK_AUTH_PUBLIC_ORIGIN: ['origin', false],
  SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST: ['flag', false],
  SDK_AUTH_BFF_KEY_B64: ['base64-32', true],
  SDK_AUTH_BFF_KEY_ID: ['key-id', false],
  SDK_AUTH_BFF_INDEX_KEY_B64: ['base64-32', true],
  SDK_AUTH_RETIRED_BFF_KEY_B64: ['base64-32', true],
  SDK_AUTH_RETIRED_BFF_KEY_ID: ['key-id', false],
  SDK_AUTH_NETWORK_HASH_KEY_B64: ['base64-32', true],
  SDK_AUTH_TRUSTED_PROXY_HOPS: ['integer', false],
  SDK_AUTH_REALM_ID: ['uuid', false],
  SDK_AUTH_BASE_PATH: ['url-path', false],
  SDK_AUTH_TOTP_ISSUER: ['text', false],
  SDK_AUTH_HSTS_MAX_AGE_SECONDS: ['integer', false],
  SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS: ['flag', false],
} as const satisfies Record<string, readonly [Format, boolean]>

type Name = keyof typeof ENV_VARIABLES
type Env = Readonly<Record<string, string | undefined>>

/** The part of `@sdk-auth/node` this file uses; tests pass a fake. */
export interface NativeModule {
  NodeAuthService: {
    new (options: Record<string, unknown>): NodeAuthServiceLike & NativeService
    connectPostgres(options: Record<string, unknown>): Promise<NodeAuthServiceLike & NativeService>
  }
  migrateSqlite(path: string): unknown
  migratePostgres(url: string, allowInsecureLocalhost?: boolean): Promise<unknown>
}

interface NativeService {
  close?(): Promise<void>
}

export type FullService = NodeAuthServiceLike &
  NodeRegistrationServiceLike &
  NodePasswordResetServiceLike &
  NativeService

export interface SdkAuthFromEnvOptions {
  /** The native module. Default: `import('@sdk-auth/node')`, which the host installs. */
  native?: NativeModule
  /** Creates or upgrades the database schema before connecting (additive migrations). */
  migrate?: boolean
  /**
   * Shared blob storage (for example `createRedisAtomicBlobStore(client)`) for
   * the encrypted browser-session stores. Needs `SDK_AUTH_BFF_KEY_B64` and
   * `SDK_AUTH_BFF_INDEX_KEY_B64`. Without it the browser state is held in
   * memory, which the BFF refuses in production.
   */
  blobs?: AtomicBlobStore
  /** Sends the verification token (never log it). Without it sign-up and verification are not offered. */
  deliverVerification?: (payload: { email: string; token: string; expiresAt: string }) => Promise<void>
  /** Sends the reset token (never log it). Without it password reset is not offered. */
  deliverReset?: (payload: { email: string; token: string; expiresAt: string }) => Promise<void>
  onDeliveryError?: (error: unknown) => void
  /** Anything else `createAuthBff` takes (providers, management, flows, observe, ...). The environment wins on overlap. */
  bff?: Partial<AuthBffConfig>
}

export interface SdkAuthFromEnv {
  /** The Fetch handler: mount it with `toNodeHandler` or call it with a `Request`. */
  handler: (request: Request) => Promise<Response>
  /** The native service, for the routes and jobs the host adds itself. */
  service: NodeAuthServiceLike & NativeService
  publicOrigin: string
  /** Pass to `toNodeHandler(..., { clientAddress })`: honors `SDK_AUTH_TRUSTED_PROXY_HOPS`. */
  clientAddress: (request: { headers: Record<string, string | string[] | undefined>; socket: { remoteAddress?: string | undefined } }) => string | undefined
  close(): Promise<void>
}

const fail = (name: string, reason: string): never => {
  throw new MisconfiguredError(name, reason)
}

function plain(env: Env, name: Name): string | undefined {
  const value = env[name]?.trim()
  return value === undefined || value === '' ? undefined : value
}

function secret(env: Env, name: Name): string | undefined {
  if (!ENV_VARIABLES[name][1]) throw new TypeError('not a secret variable')
  const direct = env[name]
  const present = direct !== undefined && direct.trim() !== ''
  const fileName = `${name}_FILE`
  const path = env[fileName]?.trim()
  if (present && path !== undefined && path !== '') {
    return fail(name, `set both directly and through ${fileName}`)
  }
  if (present) return direct.trim()
  if (path === undefined || path === '') return undefined
  let content: string
  try {
    content = readFileSync(path, 'utf8').trim()
  } catch {
    return fail(fileName, 'the file cannot be read')
  }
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

/** 32 bytes as standard or URL-safe base64, canonical, with or without padding. */
function key(env: Env, name: Name): Uint8Array | undefined {
  const value = secret(env, name)
  if (value === undefined) return undefined
  const url = value.replaceAll('+', '-').replaceAll('/', '_').replace(/=?$/u, '')
  const bytes = Buffer.from(url, 'base64url')
  if (!/^[A-Za-z0-9_-]{43}$/u.test(url) || bytes.byteLength !== 32 || bytes.toString('base64url') !== url) {
    return fail(name, 'must be base64 of 32 random bytes')
  }
  return new Uint8Array(bytes)
}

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
  if (
    (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
    parsed.origin !== value ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    return fail(name, 'must be an origin such as https://app.example.com')
  }
  const insecure = flag(env, 'SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST')
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)
  if (parsed.protocol === 'http:' && !(insecure && loopback)) {
    return fail(name, 'http is accepted only on a loopback host with SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1')
  }
  return { origin: value, loopbackHttp: parsed.protocol === 'http:', insecure }
}

const KEY_ID = /^[A-Za-z0-9_.-]{1,64}$/u
const BFF_KEY_ID = /^[A-Za-z0-9_-]{1,64}$/u
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu
const RFC3339 = /^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$/u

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

function sessionFloor(env: Env): string | undefined {
  const name = 'SDK_AUTH_SESSION_ISSUED_AFTER'
  const value = plain(env, name)
  if (value === undefined) return undefined
  const at = RFC3339.test(value) ? Date.parse(value.replace(/^(\S+?) /u, '$1T')) : Number.NaN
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

/** A native error that is not already a configuration error is reported by code only. */
function native<T>(operation: () => T | Promise<T>): Promise<T> {
  return Promise.resolve()
    .then(operation)
    .catch((error: unknown) => {
      const code = typeof error === 'object' && error !== null ? (error as { code?: unknown }).code : undefined
      throw new MisconfiguredError(
        'SDK_AUTH_*',
        `the native service refused its configuration (${typeof code === 'string' ? code : 'error'})`,
      )
    })
}

/**
 * Builds the native service and the BFF from the variables of
 * docs/config/env.schema.json, the same names `sdk-auth-server` reads, so one
 * `.env` serves either. Throws `MisconfiguredError` (code `MISCONFIGURED`)
 * naming the variable at fault, never its value.
 */
export async function createSdkAuthFromEnv(
  env: Env = process.env,
  options: SdkAuthFromEnvOptions = {},
): Promise<SdkAuthFromEnv> {
  const store = storeKind(env)
  const publicOrigin = origin(env)
  const realmId = plain(env, 'SDK_AUTH_REALM_ID')
  if (realmId === undefined) fail('SDK_AUTH_REALM_ID', 'is required')
  else if (!UUID.test(realmId) || /^[0-]+$/u.test(realmId.replaceAll('-', ''))) {
    fail('SDK_AUTH_REALM_ID', 'must be a UUID other than the nil one')
  }
  const basePath = plain(env, 'SDK_AUTH_BASE_PATH')
  if (basePath !== undefined && !/^(?:\/[a-z0-9._~-]+)+$/u.test(basePath)) {
    fail('SDK_AUTH_BASE_PATH', 'must be a lowercase absolute path without a trailing slash, like /auth')
  }

  const vaultKey = key(env, 'SDK_AUTH_VAULT_KEY_B64') ?? fail('SDK_AUTH_VAULT_KEY_B64', 'is required')
  const vaultKeyId = keyId(env, 'SDK_AUTH_VAULT_KEY_ID', KEY_ID) ?? 'auth-v1'
  const vaultKeys = [{ keyId: vaultKeyId, material: vaultKey }]
  const retired = key(env, 'SDK_AUTH_RETIRED_VAULT_KEY_B64')
  if (retired !== undefined) {
    const retiredId = keyId(env, 'SDK_AUTH_RETIRED_VAULT_KEY_ID', KEY_ID)
    if (retiredId === undefined) fail('SDK_AUTH_RETIRED_VAULT_KEY_ID', 'is required with SDK_AUTH_RETIRED_VAULT_KEY_B64')
    else if (retiredId === vaultKeyId) fail('SDK_AUTH_RETIRED_VAULT_KEY_ID', 'must differ from SDK_AUTH_VAULT_KEY_ID')
    vaultKeys.push({ keyId: retiredId as string, material: retired })
  }

  const totpIssuer = text(env, 'SDK_AUTH_TOTP_ISSUER', 80)
  const appName = text(env, 'SDK_AUTH_APP_NAME', 256) ?? totpIssuer
  const nativeOptions: Record<string, unknown> = {
    activeKeyId: vaultKeyId,
    vaultKeys,
    sessionIssuedAfter: sessionFloor(env),
    maxConcurrentHashes: integer(env, 'SDK_AUTH_MAX_CONCURRENT_HASHES', 1, 256),
    hashQueueTimeoutMs: integer(env, 'SDK_AUTH_HASH_QUEUE_TIMEOUT_MS', 100, 30_000),
    passwordMinLength: integer(env, 'SDK_AUTH_PASSWORD_MIN_LENGTH', 8, 64),
    passwordContextWords: contextWords(env),
    appName,
  }
  const redisUrl = url(env, 'SDK_AUTH_REDIS_URL', ['redis', 'rediss'])
  const redisKey = key(env, 'SDK_AUTH_REDIS_PRIVACY_KEY_B64')
  if ((redisUrl === undefined) !== (redisKey === undefined)) {
    fail('SDK_AUTH_REDIS_URL', 'goes together with SDK_AUTH_REDIS_PRIVACY_KEY_B64')
  }
  if (redisUrl !== undefined && redisKey !== undefined) {
    if (store !== 'postgres') fail('SDK_AUTH_REDIS_URL', 'the Node binding shares rate limits through Redis only with postgres')
    nativeOptions.redisRateLimit = {
      redisUrl,
      privacyKey: redisKey,
      allowInsecureLocalhost: flag(env, 'SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST'),
    }
  }
  const postgresUrl = url(env, 'SDK_AUTH_POSTGRES_URL', ['postgres', 'postgresql'])
  const postgresInsecure = flag(env, 'SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST')
  const sqlitePath = plain(env, 'SDK_AUTH_SQLITE_PATH')

  const networkKey = key(env, 'SDK_AUTH_NETWORK_HASH_KEY_B64')
  const hops = integer(env, 'SDK_AUTH_TRUSTED_PROXY_HOPS', 0, 8) ?? 0
  if (networkKey === undefined && hops > 0) {
    fail('SDK_AUTH_TRUSTED_PROXY_HOPS', 'needs SDK_AUTH_NETWORK_HASH_KEY_B64')
  }
  if (networkKey === undefined && !(publicOrigin.loopbackHttp && publicOrigin.insecure)) {
    fail('SDK_AUTH_NETWORK_HASH_KEY_B64', 'is required: without it lockouts cannot tell networks apart')
  }

  const bffKey = key(env, 'SDK_AUTH_BFF_KEY_B64')
  const bffKeyId = keyId(env, 'SDK_AUTH_BFF_KEY_ID', BFF_KEY_ID) ?? 'bff-v1'
  const bffIndex = key(env, 'SDK_AUTH_BFF_INDEX_KEY_B64')
  const retiredBff = key(env, 'SDK_AUTH_RETIRED_BFF_KEY_B64')
  const retiredBffId = keyId(env, 'SDK_AUTH_RETIRED_BFF_KEY_ID', BFF_KEY_ID)
  if (retiredBff !== undefined && retiredBffId === undefined) {
    fail('SDK_AUTH_RETIRED_BFF_KEY_ID', 'is required with SDK_AUTH_RETIRED_BFF_KEY_B64')
  }
  if (retiredBffId === bffKeyId && retiredBff !== undefined) {
    fail('SDK_AUTH_RETIRED_BFF_KEY_ID', 'must differ from SDK_AUTH_BFF_KEY_ID')
  }
  const hstsMaxAge = integer(env, 'SDK_AUTH_HSTS_MAX_AGE_SECONDS', 0, 63_072_000)
  const hstsSubdomains = flag(env, 'SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS')

  let stores: Pick<AuthBffConfig, 'transactions' | 'sessions' | 'pendingFlows' | 'trustedDevices'>
  if (options.blobs === undefined) {
    stores = {
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      trustedDevices: new MemoryTrustedDeviceStore(),
    }
  } else {
    if (bffKey === undefined) fail('SDK_AUTH_BFF_KEY_B64', 'is required with encrypted browser stores')
    if (bffIndex === undefined) fail('SDK_AUTH_BFF_INDEX_KEY_B64', 'is required with encrypted browser stores')
    const keys: Record<string, Uint8Array> = { [bffKeyId]: bffKey as Uint8Array }
    if (retiredBff !== undefined) keys[retiredBffId as string] = retiredBff
    try {
      stores = createEncryptedBffStores({
        blobs: options.blobs,
        prefix: 'sdk-auth',
        activeKeyId: bffKeyId,
        keys,
        indexKey: bffIndex as Uint8Array,
      })
    } catch {
      return fail('SDK_AUTH_BFF_INDEX_KEY_B64', 'must differ from every SDK_AUTH_BFF_KEY_B64 and be 32 bytes')
    }
  }

  const module = options.native ?? (await loadNative())
  if (options.migrate === true) {
    await native(() => (store === 'postgres'
      ? module.migratePostgres(postgresUrl as string, postgresInsecure)
      : module.migrateSqlite(sqlitePath as string)))
  }
  const service = await native(() => (store === 'postgres'
    ? module.NodeAuthService.connectPostgres({
      ...nativeOptions,
      databaseUrl: postgresUrl,
      allowInsecureLocalhost: postgresInsecure,
    })
    : new module.NodeAuthService({ ...nativeOptions, sqlitePath })))
  // The native side copied the key bytes; wipe ours.
  for (const { material } of vaultKeys) material.fill(0)
  redisKey?.fill(0)

  const full = service as unknown as FullService
  const config: AuthBffConfig = {
    ...options.bff,
    publicOrigin: publicOrigin.origin,
    allowInsecureLoopback: publicOrigin.loopbackHttp,
    providers: {},
    backend: createNodeAuthBackend({ realmId: realmId as string, service }),
    ...stores,
    ...(basePath === undefined ? {} : { basePath }),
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
    ...(networkKey === undefined
      ? {}
      : {
        device: async (request: Request) => {
          const address = request.headers.get(CLIENT_ADDRESS_HEADER)
          return address === null ? {} : { networkHash: await networkHash(address, networkKey) }
        },
      }),
    ...(hstsMaxAge === undefined && !hstsSubdomains
      ? {}
      : { hsts: { maxAgeSeconds: hstsMaxAge ?? 31_536_000, includeSubDomains: hstsSubdomains } }),
  }
  const handler = createAuthBff(config)
  return {
    handler,
    service,
    publicOrigin: publicOrigin.origin,
    clientAddress: (request) =>
      hops === 0 ? request.socket.remoteAddress : forwarded(request.headers['x-forwarded-for'], hops),
    close: async () => { await service.close?.() },
  }
}
