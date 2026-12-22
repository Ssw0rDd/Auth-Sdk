import type { toNodeHandler } from './adapters.js'
import type { AuthBffConfig } from './core.js'
import { MisconfiguredError } from './errors.js'
import type {
  NodeAuthServiceLike,
  NodePasswordResetServiceLike,
  NodeRegistrationServiceLike,
} from './node.js'
import type { AtomicBlobStore } from './stores.js'

export { MisconfiguredError }

type Format =
  | 'base64-32' | 'enum' | 'flag' | 'integer' | 'key-id' | 'keyring-json' | 'origin' | 'path'
  | 'rfc3339' | 'text' | 'url' | 'url-path' | 'uuid'

/**
 * Every variable this file reads: its format and whether `NAME_FILE` may carry
 * it, exactly as docs/config/env.schema.json says. A test compares the two.
 */
export const ENV_VARIABLES = {
  SDK_AUTH_STORE: ['enum', false],
  SDK_AUTH_POSTGRES_URL: ['url', true],
  SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST: ['flag', false],
  SDK_AUTH_POSTGRES_MAX_CONNECTIONS: ['integer', false],
  SDK_AUTH_SQLITE_PATH: ['path', false],
  SDK_AUTH_REDIS_URL: ['url', true],
  SDK_AUTH_REDIS_PRIVACY_KEY_B64: ['base64-32', true],
  SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST: ['flag', false],
  SDK_AUTH_ROOT_KEY_B64: ['base64-32', true],
  SDK_AUTH_ROOT_KEY_GENERATION: ['integer', false],
  SDK_AUTH_ROOT_KEY_STATE: ['enum', false],
  SDK_AUTH_KEYRING: ['keyring-json', true],
  SDK_AUTH_VAULT_KEY_B64: ['base64-32', true],
  SDK_AUTH_VAULT_KEY_ID: ['key-id', false],
  SDK_AUTH_RETIRED_VAULT_KEY_B64: ['base64-32', true],
  SDK_AUTH_RETIRED_VAULT_KEY_ID: ['key-id', false],
  SDK_AUTH_SESSION_ISSUED_AFTER: ['rfc3339', false],
  SDK_AUTH_SESSION_PRESET: ['enum', false],
  SDK_AUTH_SESSION_ACCESS_TTL_SECONDS: ['integer', false],
  SDK_AUTH_SESSION_TTL_SECONDS: ['integer', false],
  SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS: ['integer', false],
  SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS: ['integer', false],
  SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS: ['integer', false],
  SDK_AUTH_MAX_CONCURRENT_HASHES: ['integer', false],
  SDK_AUTH_HASH_QUEUE_TIMEOUT_MS: ['integer', false],
  SDK_AUTH_LOGIN_FAILURE_FLOOR_MS: ['integer', false],
  SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES: ['integer', false],
  SDK_AUTH_PASSWORD_SEAL: ['enum', false],
  SDK_AUTH_PASSWORD_SEAL_UNTIL: ['rfc3339', false],
  SDK_AUTH_ARGON2_MEMORY_KIB: ['integer', false],
  SDK_AUTH_ARGON2_ITERATIONS: ['integer', false],
  SDK_AUTH_ARGON2_PARALLELISM: ['integer', false],
  SDK_AUTH_PASSWORD_MIN_LENGTH: ['integer', false],
  SDK_AUTH_PASSWORD_CONTEXT_WORDS: ['text', false],
  SDK_AUTH_APP_NAME: ['text', false],
  SDK_AUTH_EMAIL_OTP_KEY_B64: ['base64-32', true],
  SDK_AUTH_BREACH_CHECK: ['enum', false],
  SDK_AUTH_BREACH_CHECK_URL: ['url', false],
  SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST: ['flag', false],
  SDK_AUTH_BREACH_CHECK_TIMEOUT_MS: ['integer', false],
  SDK_AUTH_BREACH_CHECK_MIN_COUNT: ['integer', false],
  SDK_AUTH_COMPROMISED_PASSWORD: ['enum', false],
  SDK_AUTH_BREACH_RECHECK_DAYS: ['integer', false],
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
  SDK_AUTH_CLEAR_SITE_DATA: ['text', false],
} as const satisfies Record<string, readonly [Format, boolean]>

/** Variables of the schema that only `sdk-auth-server` reads; a shared `.env` may carry them. */
export const SERVER_ONLY_VARIABLES = [
  'SDK_AUTH_ADMIN_ADDR',
  'SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST',
  'SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS',
  'SDK_AUTH_DELIVERY_WEBHOOK_SECRET',
  'SDK_AUTH_DELIVERY_WEBHOOK_URL',
  'SDK_AUTH_GITHUB_CLIENT_ID',
  'SDK_AUTH_GITHUB_CLIENT_SECRET',
  'SDK_AUTH_GOOGLE_CLIENT_ID',
  'SDK_AUTH_GOOGLE_CLIENT_SECRET',
  'SDK_AUTH_LISTEN_ADDR',
  'SDK_AUTH_LOG',
  'SDK_AUTH_LOG_JSON',
  'SDK_AUTH_PASSKEY_RP_ID',
] as const

/** Variables of the test suites; they sit in the same CI environment. */
export const TEST_VARIABLES: readonly string[] = [
  'SDK_AUTH_LOAD_INSECURE_LOCALHOST',
  'SDK_AUTH_REQUIRE_SERVICES',
  'SDK_AUTH_TEST_POSTGRES_URL',
  'SDK_AUTH_TEST_REDIS_URL',
]

export type Name = keyof typeof ENV_VARIABLES
export type Env = Readonly<Record<string, string | undefined>>

/** The part of `@sdk-auth/node` this file uses; tests pass a fake. */
export interface NativeModule {
  NodeAuthService: {
    new (options: Record<string, unknown>): NodeAuthServiceLike & NativeService
    connectPostgres(options: Record<string, unknown>): Promise<NodeAuthServiceLike & NativeService>
  }
  migrateSqlite(path: string): unknown
  migratePostgres(url: string, allowInsecureLocalhost?: boolean): Promise<unknown>
  /** Needed with a root key; a binding older than 0.11 has none and is refused then. */
  parseKeyring?(document: string): {
    active: number
    lookup: number
    keys: Array<{ generation: number; material: Uint8Array }>
  }
}

export interface NativeService {
  close?(): Promise<void>
  /** Seals up to `limit` (1 to 1000) second factors again with the key in use. Call it until it returns 0 before removing a key. */
  rewrapMfaSecrets?(realmId: string, limit: number): Promise<number>
  /** Seals every password hash of the realm with the root key in use, under `SDK_AUTH_PASSWORD_SEAL`. Call it before `require` and before removing a root key. `unopened` and `unsealed` hashes stay as they are. */
  resealPasswords?(realmId: string): Promise<{ moved: number; unopened: number; unsealed: number }>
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
   * the encrypted browser-session stores. Needs an active root key, or
   * `SDK_AUTH_BFF_KEY_B64` and `SDK_AUTH_BFF_INDEX_KEY_B64`. Without it the
   * browser state is held in memory, which the BFF refuses in production.
   */
  blobs?: AtomicBlobStore
  /** Sends the verification token (never log it). Without it sign-up and verification are not offered. */
  deliverVerification?: (payload: { email: string; token: string; expiresAt: string }) => Promise<void>
  /** Sends the reset token (never log it). Without it password reset is not offered. */
  deliverReset?: (payload: { email: string; token: string; expiresAt: string }) => Promise<void>
  /** Sends the sign-in code (never log it). Needs `SDK_AUTH_EMAIL_OTP_KEY_B64` or an active root key. */
  deliverEmailOtp?: (payload: { email: string; code: string; expiresAt: string }) => Promise<void>
  onDeliveryError?: (error: unknown) => void
  /**
   * Receives a warning: once at start when there is no network key, set or derived (development only:
   * the per-network limits are off and the lockout covers the whole account), and once when the key is set,
   * the breached-password check is on and a request had no client network. Default: `console.warn`. The
   * text holds no address, network or e-mail.
   */
  onWarn?: (message: string) => void
  /**
   * The client address of a request that reached the Fetch `handler` directly
   * (Next.js, Hono, Bun, Deno, ...): the network fingerprint is built from it.
   * Return what your platform reports (a header only your proxy writes, never
   * one a client can set); an address that is not an IP counts as unknown.
   * Without it the Fetch handler knows no network and a lock covers the whole
   * account. Requests that come through `nodeHandler()` need none.
   */
  fetchClientAddress?: (request: Request) => string | null | undefined | Promise<string | null | undefined>
  /**
   * Anything else `createAuthBff` takes (providers, management, flows, observe, ...).
   * `providers` are kept; what the environment owns (origin, base path, stores,
   * backend, device) is refused here with a `MisconfiguredError`.
   */
  bff?: Partial<AuthBffConfig>
}

export interface SdkAuthFromEnv {
  /**
   * The Fetch handler, for Next.js, Hono, Bun and the like. It trusts no
   * header for the client address: pass `fetchClientAddress` or the network
   * is unknown. For Express, Fastify and `node:http` use `nodeHandler()`.
   */
  handler: (request: Request) => Promise<Response>
  /**
   * The handler for Express, Fastify and `node:http`: `(req, res, next?)`.
   * It takes the address from the TCP peer, or from `X-Forwarded-For` as far
   * as `SDK_AUTH_TRUSTED_PROXY_HOPS` says. Mount it before any body parser.
   */
  nodeHandler(options?: { maxBodyBytes?: number }): ReturnType<typeof toNodeHandler>
  /** The native service, for the routes and jobs the host adds itself. */
  service: NodeAuthServiceLike & NativeService
  publicOrigin: string
  /** What `nodeHandler()` uses: honors `SDK_AUTH_TRUSTED_PROXY_HOPS`. */
  clientAddress: (request: { headers: Record<string, string | string[] | undefined>; socket: { remoteAddress?: string | undefined } }) => string | undefined
  close(): Promise<void>
}


/**
 * Builds the native service and the BFF from the variables of
 * docs/config/env.schema.json, the same names `sdk-auth-server` reads, so one
 * `.env` serves either. Throws `MisconfiguredError` (code `MISCONFIGURED`)
 * naming the variable at fault, never its value. Everything is checked, and
 * the BFF is built once, before the database is opened or migrated.
 *
 * The work is in a chunk that loads on this call: a server runs it once at
 * start, and no other code of the package pays for it.
 */
export async function createSdkAuthFromEnv(
  env: Env = process.env,
  options: SdkAuthFromEnvOptions = {},
): Promise<SdkAuthFromEnv> {
  return (await import('./env-build.js')).buildSdkAuthFromEnv(env, options)
}
