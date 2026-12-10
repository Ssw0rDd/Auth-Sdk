import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { afterEach, describe, expect, it, vi } from 'vitest'

import { ENV_VARIABLES, MisconfiguredError, createSdkAuthFromEnv, type NativeModule } from './env.js'

const key = (byte: number) => Buffer.alloc(32, byte).toString('base64')
const KEYS = { vault: key(1), retired: key(2), bff: key(3), index: key(4), network: key(5), redis: key(6) }
const REALM = '0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e'
const CANARY = 'canary-7f3a91-do-not-print'

interface Call { kind: 'sqlite' | 'postgres'; options: Record<string, unknown>; keys: Array<{ keyId: string; bytes: number[] }> }

function fakeNative(overrides: { fail?: unknown } = {}) {
  const calls: Call[] = []
  const migrations: string[] = []
  const record = (kind: Call['kind'], options: Record<string, unknown>) => {
    if (overrides.fail !== undefined) throw overrides.fail
    const keys = (options.vaultKeys as Array<{ keyId: string; material: Uint8Array }>).map((entry) => ({
      keyId: entry.keyId,
      bytes: [...entry.material],
    }))
    calls.push({ kind, options: { ...options }, keys })
    return { close: vi.fn(async () => undefined) }
  }
  const native = {
    NodeAuthService: class {
      constructor(options: Record<string, unknown>) { return record('sqlite', options) as never }
      static async connectPostgres(options: Record<string, unknown>) { return record('postgres', options) as never }
    },
    migrateSqlite: (path: string) => { migrations.push(`sqlite:${path}`) },
    migratePostgres: async () => { migrations.push('postgres') },
  } as unknown as NativeModule
  return { native, calls, migrations }
}

const base = {
  SDK_AUTH_SQLITE_PATH: './auth.db',
  SDK_AUTH_VAULT_KEY_B64: KEYS.vault,
  SDK_AUTH_PUBLIC_ORIGIN: 'http://localhost:3100',
  SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST: '1',
  SDK_AUTH_REALM_ID: REALM,
}
const production = {
  ...base,
  SDK_AUTH_PUBLIC_ORIGIN: 'https://app.example.com',
  SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST: undefined,
  SDK_AUTH_NETWORK_HASH_KEY_B64: KEYS.network,
}
const postgres = {
  ...production,
  SDK_AUTH_SQLITE_PATH: undefined,
  SDK_AUTH_POSTGRES_URL: `postgres://sdk_auth:${CANARY}@db.example.com/sdk_auth?sslmode=verify-full`,
}

async function reason(env: Record<string, string | undefined>, native = fakeNative().native) {
  try {
    await createSdkAuthFromEnv(env, { native })
  } catch (error) {
    if (error instanceof MisconfiguredError) return error
    throw error
  }
  throw new Error('expected MISCONFIGURED')
}

const dirs: string[] = []
afterEach(() => {
  vi.unstubAllEnvs()
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})
const file = (content: string) => {
  const dir = mkdtempSync(join(tmpdir(), 'ska-env-'))
  dirs.push(dir)
  const path = join(dir, 'secret')
  writeFileSync(path, content)
  return path
}

describe('createSdkAuthFromEnv', () => {
  it('builds a sqlite service and a BFF that answers', async () => {
    const { native, calls, migrations } = fakeNative()
    const auth = await createSdkAuthFromEnv(base, { native, migrate: true })
    expect(calls).toHaveLength(1)
    expect(calls[0]?.kind).toBe('sqlite')
    expect(calls[0]?.options).toMatchObject({ sqlitePath: './auth.db', activeKeyId: 'auth-v1' })
    expect(migrations).toEqual(['sqlite:./auth.db'])
    expect(auth.publicOrigin).toBe('http://localhost:3100')
    const response = await auth.handler(new Request('http://localhost:3100/auth/csrf'))
    expect(response.status).toBe(200)
    await auth.close()
  })

  it('wipes the key bytes it handed over, and passes retired keys and the policy through', async () => {
    const { native, calls } = fakeNative()
    const env = {
      ...base,
      SDK_AUTH_VAULT_KEY_ID: 'vault.2',
      SDK_AUTH_RETIRED_VAULT_KEY_B64: KEYS.retired,
      SDK_AUTH_RETIRED_VAULT_KEY_ID: 'vault.1',
      SDK_AUTH_PASSWORD_MIN_LENGTH: ' 14 ',
      SDK_AUTH_PASSWORD_CONTEXT_WORDS: 'acme, Widgets ,,Corp',
      SDK_AUTH_APP_NAME: 'Acme Auth',
      SDK_AUTH_MAX_CONCURRENT_HASHES: '4',
      SDK_AUTH_HASH_QUEUE_TIMEOUT_MS: '500',
      SDK_AUTH_SESSION_ISSUED_AFTER: '2026-12-08T07:00:00-03:00',
    }
    await createSdkAuthFromEnv(env, { native })
    const call = calls[0]
    expect(call?.keys.map((entry) => entry.keyId)).toEqual(['vault.2', 'vault.1'])
    expect(call?.keys[0]?.bytes.every((byte) => byte === 1)).toBe(true)
    expect(call?.keys[1]?.bytes.every((byte) => byte === 2)).toBe(true)
    expect(call?.options).toMatchObject({
      passwordMinLength: 14,
      passwordContextWords: ['acme', 'Widgets', 'Corp'],
      appName: 'Acme Auth',
      maxConcurrentHashes: 4,
      hashQueueTimeoutMs: 500,
      sessionIssuedAfter: '2026-12-08T07:00:00-03:00',
    })
    const wiped = (call?.options.vaultKeys as Array<{ material: Uint8Array }>).map((entry) => entry.material)
    expect(wiped.every((material) => material.every((byte) => byte === 0))).toBe(true)
  })

  it('connects PostgreSQL, with Redis rate limits, and uses the TOTP issuer as the app name', async () => {
    const { native, calls, migrations } = fakeNative()
    await createSdkAuthFromEnv({
      ...postgres,
      SDK_AUTH_REDIS_URL: 'rediss://cache.example.com:6380',
      SDK_AUTH_REDIS_PRIVACY_KEY_B64: KEYS.redis,
      SDK_AUTH_TOTP_ISSUER: 'Acme',
    }, { native, migrate: true })
    expect(calls[0]?.kind).toBe('postgres')
    expect(calls[0]?.options).toMatchObject({
      allowInsecureLocalhost: false,
      appName: 'Acme',
      redisRateLimit: { redisUrl: 'rediss://cache.example.com:6380', allowInsecureLocalhost: false },
    })
    expect(migrations).toEqual(['postgres'])
  })

  it('reads secrets from NAME_FILE, trims them, and refuses both forms or a bad file', async () => {
    const { native, calls } = fakeNative()
    await createSdkAuthFromEnv(
      { ...base, SDK_AUTH_VAULT_KEY_B64: undefined, SDK_AUTH_VAULT_KEY_B64_FILE: file(`${KEYS.vault}\n`) },
      { native },
    )
    expect(calls[0]?.keys[0]?.bytes.every((byte) => byte === 1)).toBe(true)

    const both = await reason({ ...base, SDK_AUTH_VAULT_KEY_B64_FILE: file(KEYS.vault) })
    expect(both.variable).toBe('SDK_AUTH_VAULT_KEY_B64')
    expect((await reason({ ...base, SDK_AUTH_VAULT_KEY_B64: undefined, SDK_AUTH_VAULT_KEY_B64_FILE: file(' \n') })).variable)
      .toBe('SDK_AUTH_VAULT_KEY_B64_FILE')
    expect((await reason({ ...base, SDK_AUTH_VAULT_KEY_B64: undefined, SDK_AUTH_VAULT_KEY_B64_FILE: join(tmpdir(), 'ska-missing', 'nope') })).variable)
      .toBe('SDK_AUTH_VAULT_KEY_B64_FILE')
    const wrong = await reason({ ...base, SDK_AUTH_VAULT_KEY_B64: undefined, SDK_AUTH_VAULT_KEY_B64_FILE: file(CANARY) })
    expect(wrong.variable).toBe('SDK_AUTH_VAULT_KEY_B64')
    expect(JSON.stringify([wrong.message, wrong.variable, wrong.stack])).not.toContain(CANARY)
    // A path that is not in the schema as a file variable is not read.
    expect(ENV_VARIABLES.SDK_AUTH_VAULT_KEY_ID[1]).toBe(false)
  })

  it('names the variable that is missing', async () => {
    for (const name of ['SDK_AUTH_VAULT_KEY_B64', 'SDK_AUTH_PUBLIC_ORIGIN', 'SDK_AUTH_REALM_ID'] as const) {
      expect((await reason({ ...base, [name]: undefined })).variable).toBe(name)
      expect((await reason({ ...base, [name]: '  ' })).variable).toBe(name)
    }
    expect((await reason({ ...base, SDK_AUTH_SQLITE_PATH: undefined })).variable).toBe('SDK_AUTH_STORE')
    expect((await reason({ ...production, SDK_AUTH_NETWORK_HASH_KEY_B64: undefined })).variable)
      .toBe('SDK_AUTH_NETWORK_HASH_KEY_B64')
  })

  const invalid: Array<[string, string]> = [
    ['SDK_AUTH_VAULT_KEY_B64', 'not-base64'],
    ['SDK_AUTH_VAULT_KEY_B64', Buffer.alloc(31, 1).toString('base64')],
    ['SDK_AUTH_VAULT_KEY_ID', 'bad id'],
    ['SDK_AUTH_VAULT_KEY_ID', 'x'.repeat(65)],
    ['SDK_AUTH_PUBLIC_ORIGIN', 'https://app.example.com/path'],
    ['SDK_AUTH_PUBLIC_ORIGIN', 'ftp://app.example.com'],
    ['SDK_AUTH_PUBLIC_ORIGIN', 'http://app.example.com'],
    ['SDK_AUTH_PUBLIC_ORIGIN', 'nonsense'],
    ['SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST', 'yes'],
    ['SDK_AUTH_REALM_ID', 'not-a-uuid'],
    ['SDK_AUTH_REALM_ID', '00000000-0000-0000-0000-000000000000'],
    ['SDK_AUTH_BASE_PATH', '/Auth'],
    ['SDK_AUTH_BASE_PATH', '/auth/'],
    ['SDK_AUTH_BASE_PATH', 'auth'],
    ['SDK_AUTH_STORE', 'mysql'],
    ['SDK_AUTH_STORE', 'postgres'],
    ['SDK_AUTH_STORE', 'memory'],
    ['SDK_AUTH_PASSWORD_MIN_LENGTH', '7'],
    ['SDK_AUTH_PASSWORD_MIN_LENGTH', '65'],
    ['SDK_AUTH_PASSWORD_MIN_LENGTH', 'twelve'],
    ['SDK_AUTH_PASSWORD_MIN_LENGTH', '-1'],
    ['SDK_AUTH_PASSWORD_CONTEXT_WORDS', 'ab'],
    ['SDK_AUTH_PASSWORD_CONTEXT_WORDS', 'a'.repeat(65)],
    ['SDK_AUTH_PASSWORD_CONTEXT_WORDS', Array.from({ length: 101 }, (_, index) => `word${index}`).join(',')],
    ['SDK_AUTH_APP_NAME', 'bad\u0000name'],
    ['SDK_AUTH_TOTP_ISSUER', 'x'.repeat(81)],
    ['SDK_AUTH_MAX_CONCURRENT_HASHES', '0'],
    ['SDK_AUTH_MAX_CONCURRENT_HASHES', '257'],
    ['SDK_AUTH_HASH_QUEUE_TIMEOUT_MS', '99'],
    ['SDK_AUTH_HASH_QUEUE_TIMEOUT_MS', '30001'],
    ['SDK_AUTH_SESSION_ISSUED_AFTER', '2026-12-08T10:00:00'],
    ['SDK_AUTH_SESSION_ISSUED_AFTER', 'yesterday'],
    ['SDK_AUTH_SESSION_ISSUED_AFTER', '2999-01-01T00:00:00Z'],
    ['SDK_AUTH_TRUSTED_PROXY_HOPS', '9'],
    ['SDK_AUTH_TRUSTED_PROXY_HOPS', '-1'],
    ['SDK_AUTH_HSTS_MAX_AGE_SECONDS', '63072001'],
    ['SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS', 'maybe'],
    ['SDK_AUTH_NETWORK_HASH_KEY_B64', 'short'],
    ['SDK_AUTH_BFF_KEY_B64', 'short'],
    ['SDK_AUTH_BFF_INDEX_KEY_B64', 'short'],
    ['SDK_AUTH_BFF_KEY_ID', 'has space'],
    ['SDK_AUTH_RETIRED_VAULT_KEY_B64', 'short'],
    ['SDK_AUTH_POSTGRES_URL', 'mysql://u:p@h/db'],
    ['SDK_AUTH_REDIS_URL', 'http://cache'],
    ['SDK_AUTH_REDIS_PRIVACY_KEY_B64', 'short'],
    ['SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST', '2'],
    ['SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST', '2'],
  ]
  it.each(invalid)('refuses %s = %j and names it', async (name, value) => {
    const env: Record<string, string | undefined> = { ...production, SDK_AUTH_BFF_KEY_B64: KEYS.bff, SDK_AUTH_BFF_INDEX_KEY_B64: KEYS.index }
    if (name === 'SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST') env.SDK_AUTH_PUBLIC_ORIGIN = 'http://localhost:3100'
    env[name] = value
    // These variables only matter next to their partner.
    if (name.startsWith('SDK_AUTH_REDIS_')) {
      env.SDK_AUTH_REDIS_URL ??= 'rediss://cache.example.com'
      env.SDK_AUTH_REDIS_PRIVACY_KEY_B64 ??= KEYS.redis
      env[name] = value
      env.SDK_AUTH_POSTGRES_URL = postgres.SDK_AUTH_POSTGRES_URL
      env.SDK_AUTH_SQLITE_PATH = undefined
    }
    if (name === 'SDK_AUTH_POSTGRES_URL') env.SDK_AUTH_SQLITE_PATH = undefined
    if (name === 'SDK_AUTH_STORE' && value === 'postgres') env.SDK_AUTH_POSTGRES_URL = undefined
    const error = await reason(env)
    expect(error.code).toBe('MISCONFIGURED')
    expect(error.variable).toBe(name)
  })

  it('does not echo any value: a canary in every variable never reaches an error', async () => {
    const names = Object.keys(ENV_VARIABLES) as Array<keyof typeof ENV_VARIABLES>
    for (const name of names) {
      const env: Record<string, string | undefined> = { ...production, SDK_AUTH_BFF_KEY_B64: KEYS.bff, SDK_AUTH_BFF_INDEX_KEY_B64: KEYS.index }
      env[name] = CANARY
      try {
        await createSdkAuthFromEnv(env, { native: fakeNative().native })
      } catch (error) {
        const shown = JSON.stringify({ message: (error as Error).message, own: Object.entries(error as object), stack: (error as Error).stack })
        expect(shown, name).not.toContain(CANARY)
      }
    }
  })

  it('reports a native failure by code, never by its message', async () => {
    const failing = fakeNative({ fail: Object.assign(new Error(`connect ${CANARY} refused`), { code: 'MISCONFIGURED' }) })
    const error = await reason(base, failing.native)
    expect(error.code).toBe('MISCONFIGURED')
    expect(error.message).toContain('MISCONFIGURED')
    expect(JSON.stringify([error.message, error.stack?.split('\n')[0]])).not.toContain(CANARY)
  })

  it('mixes the two stores, an unset or empty value, and a postgres name without a URL as errors', async () => {
    expect((await reason({ ...postgres, SDK_AUTH_SQLITE_PATH: './a.db' })).variable).toBe('SDK_AUTH_STORE')
    expect((await reason({ ...base, SDK_AUTH_STORE: 'postgres' })).variable).toBe('SDK_AUTH_STORE')
    expect((await reason({ ...postgres, SDK_AUTH_STORE: 'sqlite' })).variable).toBe('SDK_AUTH_STORE')
    const { native, calls } = fakeNative()
    await createSdkAuthFromEnv({ ...postgres, SDK_AUTH_STORE: ' PostgreS ' }, { native })
    expect(calls[0]?.kind).toBe('postgres')
  })

  it('needs both Redis variables, and postgres for them', async () => {
    const lonely = await reason({ ...postgres, SDK_AUTH_REDIS_URL: 'rediss://cache.example.com' })
    expect(lonely.variable).toBe('SDK_AUTH_REDIS_URL')
    const sqlite = await reason({
      ...production,
      SDK_AUTH_REDIS_URL: 'rediss://cache.example.com',
      SDK_AUTH_REDIS_PRIVACY_KEY_B64: KEYS.redis,
    })
    expect(sqlite.variable).toBe('SDK_AUTH_REDIS_URL')
  })

  it('needs a distinct retired key identifier', async () => {
    const withKey = { ...base, SDK_AUTH_RETIRED_VAULT_KEY_B64: KEYS.retired }
    expect((await reason(withKey)).variable).toBe('SDK_AUTH_RETIRED_VAULT_KEY_ID')
    expect((await reason({ ...withKey, SDK_AUTH_RETIRED_VAULT_KEY_ID: 'auth-v1' })).variable)
      .toBe('SDK_AUTH_RETIRED_VAULT_KEY_ID')
  })

  it('needs the network key unless the origin is the http loopback development one', async () => {
    const { native } = fakeNative()
    await expect(createSdkAuthFromEnv(base, { native })).resolves.toBeDefined()
    const hops = await reason({ ...base, SDK_AUTH_TRUSTED_PROXY_HOPS: '1' })
    expect(hops.variable).toBe('SDK_AUTH_TRUSTED_PROXY_HOPS')
    // The flag alone does not excuse an https origin.
    const flagged = await reason({ ...production, SDK_AUTH_NETWORK_HASH_KEY_B64: undefined, SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST: '1' })
    expect(flagged.variable).toBe('SDK_AUTH_NETWORK_HASH_KEY_B64')
  })

  it('takes the client address from the trusted proxy hops', async () => {
    const { native } = fakeNative()
    const request = (forwarded: string | string[] | undefined) =>
      ({ headers: { 'x-forwarded-for': forwarded }, socket: { remoteAddress: '10.0.0.9' } })
    const direct = await createSdkAuthFromEnv(production, { native })
    expect(direct.clientAddress(request('1.2.3.4'))).toBe('10.0.0.9')
    const one = await createSdkAuthFromEnv({ ...production, SDK_AUTH_TRUSTED_PROXY_HOPS: '1' }, { native })
    expect(one.clientAddress(request('9.9.9.9, 203.0.113.5'))).toBe('203.0.113.5')
    expect(one.clientAddress(request(['9.9.9.9', '203.0.113.6']))).toBe('203.0.113.6')
    expect(one.clientAddress(request('203.0.113.5:4433'))).toBe('203.0.113.5')
    expect(one.clientAddress(request('[2001:db8::1]:443'))).toBe('2001:db8::1')
    expect(one.clientAddress(request('not-an-ip'))).toBeUndefined()
    expect(one.clientAddress(request(undefined))).toBeUndefined()
    const two = await createSdkAuthFromEnv({ ...production, SDK_AUTH_TRUSTED_PROXY_HOPS: '2' }, { native })
    expect(two.clientAddress(request('203.0.113.5'))).toBeUndefined()
    expect(two.clientAddress(request('7.7.7.7, 203.0.113.5, 10.1.1.1'))).toBe('203.0.113.5')
    expect(two.clientAddress(request(Array.from({ length: 65 }, () => '1.1.1.1').join(',')))).toBeUndefined()
  })

  it('offers sign-up and reset only when the host supplies the delivery', async () => {
    const { native } = fakeNative()
    const bare = await createSdkAuthFromEnv(base, { native })
    const post = (auth: typeof bare, path: string) => auth.handler(new Request(`http://localhost:3100/auth${path}`, {
      method: 'POST',
      headers: { origin: 'http://localhost:3100', 'content-type': 'application/json' },
      body: '{}',
    }))
    expect([404, 403]).toContain((await post(bare, '/register')).status)
    const wired = await createSdkAuthFromEnv(base, {
      native,
      deliverVerification: async () => undefined,
      deliverReset: async () => undefined,
    })
    expect((await post(wired, '/register')).status).not.toBe(404)
  })

  it('keeps the production guard on the in-memory browser stores', async () => {
    vi.stubEnv('NODE_ENV', 'production')
    const { native } = fakeNative()
    await expect(createSdkAuthFromEnv(production, { native })).rejects.toThrow(/in-memory stores/u)
  })

  it('seals browser state with the BFF keys when blob storage is given', async () => {
    const { native } = fakeNative()
    const blobs = {
      putIfAbsent: vi.fn(async () => true), set: vi.fn(async () => undefined), get: vi.fn(async () => null),
      getAndDelete: vi.fn(async () => null), delete: vi.fn(async () => undefined),
      runExclusive: vi.fn(async (_key: string, operation: () => Promise<unknown>) => operation()),
    }
    const withKeys = { ...production, SDK_AUTH_BFF_KEY_B64: KEYS.bff, SDK_AUTH_BFF_INDEX_KEY_B64: KEYS.index }
    vi.stubEnv('NODE_ENV', 'production')
    const auth = await createSdkAuthFromEnv(withKeys, { native, blobs: blobs as never })
    expect((await auth.handler(new Request('https://app.example.com/auth/csrf'))).status).toBe(200)
    expect((await reason({ ...production }, native).catch(() => null)) === null).toBe(true)
    await expect(createSdkAuthFromEnv({ ...production }, { native, blobs: blobs as never }))
      .rejects.toMatchObject({ variable: 'SDK_AUTH_BFF_KEY_B64' })
    await expect(createSdkAuthFromEnv({ ...withKeys, SDK_AUTH_BFF_INDEX_KEY_B64: KEYS.bff }, { native, blobs: blobs as never }))
      .rejects.toMatchObject({ variable: 'SDK_AUTH_BFF_INDEX_KEY_B64' })
  })
})

describe('the variables env.ts reads match docs/config/env.schema.json', () => {
  const schema = JSON.parse(readFileSync(join(import.meta.dirname, '../../../docs/config/env.schema.json'), 'utf8')) as {
    variables: Array<{ name: string; consumer: string; format: string; file: boolean }>
  }
  const byName = new Map(schema.variables.map((variable) => [variable.name, variable]))

  it('lists every variable in the schema with the same format and _FILE support', () => {
    for (const [name, [format, canBeFile]] of Object.entries(ENV_VARIABLES)) {
      const entry = byName.get(name)
      expect(entry, name).toBeDefined()
      expect(entry?.format, name).toBe(format)
      expect(entry?.file, name).toBe(canBeFile)
      expect(entry?.consumer, name).not.toBe('test')
    }
  })

  it('reads nothing outside that list, with a full environment', async () => {
    const reads = new Set<string>()
    const env: Record<string, string | undefined> = {
      ...postgres,
      SDK_AUTH_REDIS_URL: 'rediss://cache.example.com',
      SDK_AUTH_REDIS_PRIVACY_KEY_B64: KEYS.redis,
      SDK_AUTH_BFF_KEY_B64: KEYS.bff,
      SDK_AUTH_BFF_INDEX_KEY_B64: KEYS.index,
      SDK_AUTH_RETIRED_VAULT_KEY_B64: KEYS.retired,
      SDK_AUTH_RETIRED_VAULT_KEY_ID: 'v0',
      SDK_AUTH_RETIRED_BFF_KEY_B64: key(9),
      SDK_AUTH_RETIRED_BFF_KEY_ID: 'b0',
    }
    const spy = new Proxy(env, {
      get(target, property) {
        if (typeof property === 'string') reads.add(property)
        return Reflect.get(target, property)
      },
    })
    await createSdkAuthFromEnv(spy, { native: fakeNative().native })
    expect(reads.size).toBeGreaterThan(20)
    for (const read of reads) {
      const name = read.endsWith('_FILE') ? read.slice(0, -5) : read
      expect(name in ENV_VARIABLES, read).toBe(true)
      if (read.endsWith('_FILE')) expect(byName.get(name)?.file, read).toBe(true)
    }
  })

  it('leaves out only variables that make no sense for a Node host', () => {
    const left = schema.variables
      .filter((variable) => variable.consumer !== 'test' && !(variable.name in ENV_VARIABLES) && !variable.name.startsWith('SDK_AUTH_BREACH_CHECK'))
      .map((variable) => variable.name)
      .sort()
    expect(left).toEqual([
      'SDK_AUTH_ADMIN_ADDR',
      'SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST',
      'SDK_AUTH_DELIVERY_WEBHOOK_SECRET',
      'SDK_AUTH_DELIVERY_WEBHOOK_URL',
      'SDK_AUTH_EMAIL_OTP_KEY_B64',
      'SDK_AUTH_LISTEN_ADDR',
      'SDK_AUTH_LOG',
      'SDK_AUTH_LOG_JSON',
      'SDK_AUTH_POSTGRES_MAX_CONNECTIONS',
    ])
  })
})
