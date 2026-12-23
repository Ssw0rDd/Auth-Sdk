import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { afterEach, describe, expect, it, vi } from 'vitest'

import { honoHandler, nextRouteHandlers } from './adapters.js'
import { MemoryBrowserSessionStore, networkHash } from './core.js'
import { ENV_VARIABLES, MisconfiguredError, SERVER_ONLY_VARIABLES, createSdkAuthFromEnv, type NativeModule } from './env.js'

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
  SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES: '0',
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
  vi.unstubAllGlobals()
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

  describe('a breach check without a client network', () => {
    const run = async (env: Record<string, string>, fetchClientAddress?: () => string) => {
      const onWarn = vi.fn()
      const auth = await createSdkAuthFromEnv({ ...base, ...env }, { native: fakeNative().native, onWarn, ...(fetchClientAddress === undefined ? {} : { fetchClientAddress }) })
      const csrf = await auth.handler(new Request('http://localhost:3100/auth/csrf'))
      const token = ((await csrf.json()) as { csrfToken: string }).csrfToken
      const cookie = (csrf.headers.get('set-cookie') ?? '').split(';', 1)[0] ?? ''
      for (let attempt = 0; attempt < 2; attempt += 1) {
        await auth.handler(new Request('http://localhost:3100/auth/password', {
          method: 'POST',
          headers: { origin: 'http://localhost:3100', 'content-type': 'application/json', 'x-csrf-token': token, cookie },
          body: JSON.stringify({ email: 'a@example.com', password: 'wrong-password' }),
        }))
      }
      return onWarn
    }

    it('warns once, without any address, when a request has no network', async () => {
      const onWarn = await run({ SDK_AUTH_BREACH_CHECK: 'api', SDK_AUTH_NETWORK_HASH_KEY_B64: KEYS.network })
      expect(onWarn).toHaveBeenCalledOnce()
      expect(String(onWarn.mock.calls[0]?.[0])).toMatch(/per-network limits/u)
    })

    it('stays quiet when the host gives the network, or the check is off', async () => {
      expect(await run({ SDK_AUTH_BREACH_CHECK: 'api', SDK_AUTH_NETWORK_HASH_KEY_B64: KEYS.network }, () => '203.0.113.9')).not.toHaveBeenCalled()
      expect(await run({ SDK_AUTH_BREACH_CHECK: 'off', SDK_AUTH_NETWORK_HASH_KEY_B64: KEYS.network })).not.toHaveBeenCalled()
    })
  })

  describe('Clear-Site-Data', () => {
    const logoutHeader = async (value: string | undefined) => {
      const auth = await createSdkAuthFromEnv({ ...base, ...(value === undefined ? {} : { SDK_AUTH_CLEAR_SITE_DATA: value }) }, { native: fakeNative().native })
      const csrf = await auth.handler(new Request('http://localhost:3100/auth/csrf'))
      const token = ((await csrf.json()) as { csrfToken: string }).csrfToken
      const cookie = (csrf.headers.get('set-cookie') ?? '').split(';', 1)[0] ?? ''
      const response = await auth.handler(new Request('http://localhost:3100/auth/logout', {
        method: 'POST',
        headers: { origin: 'http://localhost:3100', 'content-type': 'application/json', 'x-csrf-token': token, cookie },
        body: '{}',
      }))
      return response.headers.get('clear-site-data')
    }

    it.each([
      [undefined, '"storage"'],
      ['  storage ', '"storage"'],
      ['cookies, cache', '"cookies", "cache"'],
      ['storage,storage,cache', '"storage", "cache"'],
      ['off', null],
    ])('reads %j as %j', async (value, header) => {
      expect(await logoutHeader(value)).toBe(header)
    })

    it.each(['*', 'Storage', 'storage,', 'off,storage', 'executionContexts', 'storage;cache'])('refuses %j', async (value) => {
      await expect(createSdkAuthFromEnv({ ...base, SDK_AUTH_CLEAR_SITE_DATA: value }, { native: fakeNative().native }))
        .rejects.toMatchObject({ name: 'MisconfiguredError', variable: 'SDK_AUTH_CLEAR_SITE_DATA' })
    })
  })

  describe('a breached password at sign-in', () => {
    it('passes off and the recheck days to the native service', async () => {
      const set = fakeNative()
      await createSdkAuthFromEnv({ ...base, SDK_AUTH_COMPROMISED_PASSWORD: 'off', SDK_AUTH_BREACH_RECHECK_DAYS: '7' }, { native: set.native })
      expect(set.calls[0]?.options).toMatchObject({ compromisedPassword: 'off', breachRecheckDays: 7 })
      const none = fakeNative()
      await createSdkAuthFromEnv(base, { native: none.native })
      expect(none.calls[0]?.options.compromisedPassword).toBeUndefined()
    })

    it.each([['1', 1], ['90', 90]])('accepts the ends of the recheck range (%s)', async (value, days) => {
      const { native, calls } = fakeNative()
      await createSdkAuthFromEnv({ ...base, SDK_AUTH_BREACH_RECHECK_DAYS: value }, { native })
      expect(calls[0]?.options).toMatchObject({ breachRecheckDays: days })
    })

    it.each(['require_change', 'flag'])('refuses %s before the native service: the Node binding has no breach source', async (value) => {
      const { native, calls } = fakeNative()
      const error = await createSdkAuthFromEnv({ ...base, SDK_AUTH_COMPROMISED_PASSWORD: value }, { native }).catch((e: unknown) => e)
      expect(error).toMatchObject({ name: 'MisconfiguredError', variable: 'SDK_AUTH_COMPROMISED_PASSWORD' })
      expect(String((error as Error).message)).toMatch(/no breach source.*sdk-auth-server/u)
      expect(calls).toEqual([])
    })

    it.each([
      ['SDK_AUTH_COMPROMISED_PASSWORD', 'Flag'],
      ['SDK_AUTH_COMPROMISED_PASSWORD', 'block'],
      ['SDK_AUTH_BREACH_RECHECK_DAYS', '0'],
      ['SDK_AUTH_BREACH_RECHECK_DAYS', '91'],
      ['SDK_AUTH_BREACH_RECHECK_DAYS', 'thirty'],
    ])('refuses %s=%s', async (name, value) => {
      await expect(createSdkAuthFromEnv({ ...base, [name]: value }, { native: fakeNative().native }))
        .rejects.toMatchObject({ name: 'MisconfiguredError', variable: name })
    })
  })

  describe('session preset', () => {
    const times = {
      SDK_AUTH_SESSION_ACCESS_TTL_SECONDS: '300',
      SDK_AUTH_SESSION_TTL_SECONDS: '28800',
      SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS: '900',
      SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS: '60',
    }

    it('passes the preset and the times to the native service, and nothing when none is set', async () => {
      const set = fakeNative()
      await createSdkAuthFromEnv({ ...base, SDK_AUTH_SESSION_PRESET: 'aal3', ...times }, { native: set.native })
      expect(set.calls[0]?.options).toMatchObject({
        sessionPreset: 'aal3', accessTtlSeconds: 300, sessionTtlSeconds: 28_800, idleTimeoutSeconds: 900, touchIntervalSeconds: 60,
      })
      const none = fakeNative()
      await createSdkAuthFromEnv(base, { native: none.native })
      expect(none.calls[0]?.options.sessionPreset).toBeUndefined()
      const idle = fakeNative()
      await createSdkAuthFromEnv({ ...base, SDK_AUTH_SESSION_PRESET: 'custom', SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS: '0' }, { native: idle.native })
      expect(idle.calls[0]?.options.idleTimeoutSeconds).toBe(0)
    })

    it.each([
      ['SDK_AUTH_SESSION_PRESET', 'aal4'],
      ['SDK_AUTH_SESSION_PRESET', 'AAL2'],
      ['SDK_AUTH_SESSION_ACCESS_TTL_SECONDS', '0'],
      ['SDK_AUTH_SESSION_TTL_SECONDS', '31536001'],
      ['SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS', 'a day'],
      ['SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS', '-1'],
      ['SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS', '901'],
    ])('refuses %s=%s, naming the variable and not echoing the value', async (name, value) => {
      const error = await createSdkAuthFromEnv({ ...base, [name]: value }, { native: fakeNative().native }).catch((e: unknown) => e)
      expect(error).toMatchObject({ name: 'MisconfiguredError', variable: name })
      // The range in the message holds short digits, so only a longer value can show an echo.
      if (value.length > 2) expect(String((error as Error).message)).not.toContain(value)
    })
  })

  describe('without the network key', () => {
    it('warns once at start, naming the variable and saying the lockout covers the account', async () => {
      const onWarn = vi.fn()
      const auth = await createSdkAuthFromEnv(base, { native: fakeNative().native, onWarn })
      await auth.close()
      expect(onWarn).toHaveBeenCalledOnce()
      expect(String(onWarn.mock.calls[0]?.[0])).toMatch(/SDK_AUTH_NETWORK_HASH_KEY_B64.*whole account/u)
    })

    it('stays quiet with the key', async () => {
      const onWarn = vi.fn()
      const auth = await createSdkAuthFromEnv({ ...base, SDK_AUTH_NETWORK_HASH_KEY_B64: KEYS.network }, { native: fakeNative().native, onWarn })
      await auth.close()
      expect(onWarn).not.toHaveBeenCalled()
    })
  })

  describe('Argon2 cost', () => {
    const cost = { SDK_AUTH_ARGON2_MEMORY_KIB: '7168', SDK_AUTH_ARGON2_ITERATIONS: '5', SDK_AUTH_ARGON2_PARALLELISM: '2' }

    it('passes the three together to the native service, and nothing when none is set', async () => {
      const set = fakeNative()
      await createSdkAuthFromEnv({ ...base, ...cost }, { native: set.native })
      expect(set.calls[0]?.options.argon2).toEqual({ memoryKib: 7168, iterations: 5, parallelism: 2 })
      const unset = fakeNative()
      await createSdkAuthFromEnv(base, { native: unset.native })
      expect(unset.calls[0]?.options).not.toHaveProperty('argon2')
    })

    it.each(Object.keys(cost))('refuses %s alone, before it opens a database', async (name) => {
      const { native, calls } = fakeNative()
      const alone = { [name]: (cost as Record<string, string>)[name] }
      await expect(createSdkAuthFromEnv({ ...base, ...alone }, { native })).rejects.toMatchObject({ name: 'MisconfiguredError', variable: 'SDK_AUTH_ARGON2_*' })
      expect(calls).toEqual([])
    })

    it('names the Argon2 variables when the native service refuses a pair outside the OWASP table', async () => {
      const { native } = fakeNative({ fail: new Error('MISCONFIGURED: argon2id parameters are outside the OWASP equivalence table') })
      await expect(createSdkAuthFromEnv({ ...base, SDK_AUTH_ARGON2_MEMORY_KIB: '7168', SDK_AUTH_ARGON2_ITERATIONS: '1', SDK_AUTH_ARGON2_PARALLELISM: '1' }, { native }))
        .rejects.toMatchObject({ name: 'MisconfiguredError', variable: 'SDK_AUTH_ARGON2_*' })
    })
  })

  it.each([
    ['MISCONFIGURED:compromisedPassword is not available without a breach source', 'SDK_AUTH_COMPROMISED_PASSWORD'],
    ['MISCONFIGURED:breachRecheckDays must be 1 to 90', 'SDK_AUTH_BREACH_RECHECK_DAYS'],
    ['MISCONFIGURED:sessionPreset must be aal1, aal2, aal3 or custom', 'SDK_AUTH_SESSION_PRESET'],
    ['MISCONFIGURED:SDK_AUTH_SESSION_TTL_SECONDS is outside the range of the preset', 'SDK_AUTH_SESSION_TTL_SECONDS'],
  ])('names the variable when the native service refuses with "%s"', async (message, variable) => {
    const { native } = fakeNative({ fail: new Error(message) })
    await expect(createSdkAuthFromEnv(base, { native }))
      .rejects.toMatchObject({ name: 'MisconfiguredError', variable })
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
      SDK_AUTH_LOGIN_FAILURE_FLOOR_MS: '0',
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
      loginFailureFloorMs: 0,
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
    ['SDK_AUTH_ARGON2_MEMORY_KIB', '7167'],
    ['SDK_AUTH_ARGON2_MEMORY_KIB', '1048577'],
    ['SDK_AUTH_ARGON2_MEMORY_KIB', '19456.5'],
    ['SDK_AUTH_ARGON2_ITERATIONS', '0'],
    ['SDK_AUTH_ARGON2_ITERATIONS', '11'],
    ['SDK_AUTH_ARGON2_PARALLELISM', '0'],
    ['SDK_AUTH_ARGON2_PARALLELISM', '9'],
    ['SDK_AUTH_MAX_CONCURRENT_HASHES', '0'],
    ['SDK_AUTH_MAX_CONCURRENT_HASHES', '257'],
    ['SDK_AUTH_HASH_QUEUE_TIMEOUT_MS', '99'],
    ['SDK_AUTH_HASH_QUEUE_TIMEOUT_MS', '30001'],
    ['SDK_AUTH_LOGIN_FAILURE_FLOOR_MS', '5001'],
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
    expect(lonely.variable).toBe('SDK_AUTH_REDIS_PRIVACY_KEY_B64')
    expect((await reason({ ...postgres, SDK_AUTH_REDIS_PRIVACY_KEY_B64: KEYS.redis })).message)
      .toBe('SDK_AUTH_REDIS_PRIVACY_KEY_B64: needs SDK_AUTH_REDIS_URL')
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
    expect((await reason({ ...production }, native)).variable).toBe('SDK_AUTH_BFF_KEY_B64')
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

  it('leaves out only the variables of the standalone server', () => {
    const left = schema.variables
      .filter((variable) => variable.consumer !== 'test' && !(variable.name in ENV_VARIABLES))
      .map((variable) => variable.name)
      .sort()
    expect(left).toEqual([...SERVER_ONLY_VARIABLES].sort())
    // `_FILE` is accepted for exactly the server-only secrets the schema marks as files.
    const files = schema.variables.filter((variable) => left.includes(variable.name) && variable.file).map((variable) => variable.name)
    expect(files.sort()).toEqual([
      'SDK_AUTH_DELIVERY_WEBHOOK_SECRET',
      'SDK_AUTH_DELIVERY_WEBHOOK_URL',
      'SDK_AUTH_GITHUB_CLIENT_SECRET',
      'SDK_AUTH_GOOGLE_CLIENT_SECRET',
    ])
  })
})

/** A service that remembers every device the BFF handed to `login`, and which stores it opened. */
function recorder() {
  const devices: unknown[] = []
  const events: string[] = []
  const service = {
    login: async (_realm: string, _email: string, _password: string, _remember: boolean, device: unknown) => {
      devices.push(device)
      throw Object.assign(new Error('INVALID_CREDENTIALS:x'), { code: 'GenericFailure' })
    },
    close: async () => { events.push('closed') },
  }
  const native = {
    NodeAuthService: class {
      constructor() { events.push('opened'); return service as never }
      static async connectPostgres() { events.push('opened'); return service as never }
    },
    migrateSqlite: () => { events.push('migrated') },
    migratePostgres: async () => { events.push('migrated') },
  } as unknown as NativeModule
  return { native, devices, events }
}

type Route = (request: Request) => Promise<Response>

/** A CSRF-valid password sign-in; `extra` rides along as request headers. */
async function signIn(route: Route, extra: Record<string, string> = {}) {
  const csrf = await route(new Request('https://app.example.com/auth/csrf'))
  const token = ((await csrf.json()) as { csrfToken: string }).csrfToken
  const cookie = (csrf.headers.get('set-cookie') ?? '').split(';', 1)[0] ?? ''
  return route(new Request('https://app.example.com/auth/password', {
    method: 'POST',
    headers: { origin: 'https://app.example.com', 'content-type': 'application/json', 'x-csrf-token': token, cookie, ...extra },
    body: JSON.stringify({ email: 'victim@example.com', password: 'wrong-password' }),
  }))
}

const hashOf = (device: unknown) => (device as { networkHash?: string } | undefined)?.networkHash
const FORGED = 'x-sdk-auth-client-address'

describe('the client address', () => {
  it('is never taken from a header on the Fetch path (Next.js, Hono, a bare handler)', async () => {
    const { native, devices } = recorder()
    const auth = await createSdkAuthFromEnv(production, { native })
    const next = nextRouteHandlers(auth.handler)
    const hono = honoHandler(auth.handler)
    await signIn((request) => next.POST(request), { [FORGED]: '198.51.100.7' })
    await signIn((request) => hono({ req: { raw: request } }), { [FORGED]: '198.51.100.8' })
    await signIn(auth.handler, { [FORGED]: '198.51.100.9' })
    expect(devices.map(hashOf)).toEqual([undefined, undefined, undefined])
  })

  it('comes from fetchClientAddress on the Fetch path, and an unreadable answer means unknown', async () => {
    const { native, devices } = recorder()
    const seen: string[] = []
    const answers: Array<string | null | undefined | 'throw'> = ['198.51.100.7', '2001:db8::1', 'not-an-ip', null, 'throw']
    const auth = await createSdkAuthFromEnv(production, {
      native,
      fetchClientAddress: (request) => {
        seen.push(request.headers.get('x-real-ip') ?? '')
        const answer = answers.shift()
        if (answer === 'throw') throw new Error('proxy header missing')
        return answer
      },
    })
    const route = nextRouteHandlers(auth.handler).POST
    for (let attempt = 0; attempt < 5; attempt += 1) await signIn(route, { 'x-real-ip': `h${attempt}`, [FORGED]: '198.51.100.99' })
    const key = Buffer.alloc(32, 5)
    expect(devices.map(hashOf)).toEqual([
      await networkHash('198.51.100.7', key), await networkHash('2001:db8::1', key), undefined, undefined, undefined,
    ])
    expect(seen.filter((value) => value !== '')).toEqual(['h0', 'h1', 'h2', 'h3', 'h4'])
  })

  it('comes from the TCP peer, or the proxy hops, on nodeHandler, whatever the client writes', async () => {
    const key = Buffer.alloc(32, 5)
    const servers: Server[] = []
    const serve = async (env: Record<string, string | undefined>) => {
      const { native, devices } = recorder()
      const auth = await createSdkAuthFromEnv(env, { native })
      const server = createServer((request, response) => { void auth.nodeHandler()(request, response) })
      servers.push(server)
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
      const port = (server.address() as AddressInfo).port
      const route: Route = (request) => fetch(`http://127.0.0.1:${port}${new URL(request.url).pathname}`, {
        method: request.method,
        headers: request.headers,
        ...(request.method === 'POST' ? { body: request.body, duplex: 'half' } as object : {}),
      })
      return { devices, route }
    }
    try {
      const direct = await serve(production)
      await signIn(direct.route, { [FORGED]: '198.51.100.7', 'x-forwarded-for': '198.51.100.8' })
      expect(direct.devices.map(hashOf)).toEqual([await networkHash('127.0.0.1', key)])
      const proxied = await serve({ ...production, SDK_AUTH_TRUSTED_PROXY_HOPS: '1' })
      await signIn(proxied.route, { [FORGED]: '198.51.100.7', 'x-forwarded-for': '198.51.100.8, 203.0.113.5' })
      await signIn(proxied.route, { 'x-forwarded-for': 'garbage' })
      expect(proxied.devices.map(hashOf)).toEqual([await networkHash('203.0.113.5', key), undefined])
    } finally {
      for (const server of servers) await new Promise((resolve) => server.close(resolve))
    }
  })

  it('hands fetchClientAddress the request the host passed in, with or without a forged header', async () => {
    const { native, devices } = recorder()
    const known = new WeakMap<Request, string>()
    const auth = await createSdkAuthFromEnv(production, { native, fetchClientAddress: (request) => known.get(request) })
    const next = nextRouteHandlers(auth.handler)
    const hono = honoHandler(auth.handler)
    const remember = (request: Request) => { known.set(request, '198.51.100.7'); return request }
    await signIn((request) => next.POST(remember(request)))
    await signIn((request) => next.POST(remember(request)), { [FORGED]: '203.0.113.9' })
    await signIn((request) => hono({ req: { raw: remember(request) } }), { [FORGED]: '203.0.113.9' })
    const expected = await networkHash('198.51.100.7', Buffer.alloc(32, 5))
    expect(devices.map(hashOf)).toEqual([expected, expected, expected])
  })

  it('sends a clean user agent, as the Rust server does', async () => {
    const { native, devices } = recorder()
    const auth = await createSdkAuthFromEnv(production, { native })
    await signIn(auth.handler, { 'user-agent': `  Agent/1.0 ${'x'.repeat(400)}  ` })
    await signIn(auth.handler, { 'user-agent': 'caf\u00e9' })
    const first = devices[0] as { userAgent?: string }
    expect(first.userAgent?.startsWith('Agent/1.0 x')).toBe(true)
    expect(first.userAgent?.length).toBe(256)
    expect(devices[1]).toBeUndefined()
  })
})

describe('what is checked before the database opens', () => {
  it('refuses a base path the BFF would refuse, with a variable, and opens nothing', async () => {
    const { native, events } = recorder()
    for (const bad of ['/auth.v2', '/Auth', '/a//b', '/auth/']) {
      const error = await reason({ ...production, SDK_AUTH_BASE_PATH: bad }, native)
      expect(error.variable).toBe('SDK_AUTH_BASE_PATH')
    }
    expect(events).toEqual([])
  })

  it('applies the production guard of the BFF first: a MisconfiguredError, nothing opened or migrated', async () => {
    vi.stubEnv('NODE_ENV', 'production')
    const { native, events } = recorder()
    const error = await reason(production, native).catch((caught: unknown) => caught as Error)
    await expect(createSdkAuthFromEnv(production, { native, migrate: true })).rejects.toBeInstanceOf(MisconfiguredError)
    expect(error).toBeInstanceOf(MisconfiguredError)
    expect(events).toEqual([])
  })

  it('closes the service when the BFF still refuses after it opened', async () => {
    const { native, events } = recorder()
    let calls = 0
    const bff = { get genericResponseFloorMs() { calls += 1; if (calls > 1) throw new Error('late refusal'); return 0 } }
    await expect(createSdkAuthFromEnv(production, { native, bff })).rejects.toBeInstanceOf(MisconfiguredError)
    expect(events).toEqual(['opened', 'closed'])
  })

  it('wipes the vault keys even when the native module refuses them', async () => {
    const { native, calls } = fakeNative({ fail: Object.assign(new Error('STORAGE_UNAVAILABLE:database is down'), { code: 'GenericFailure' }) })
    const material = new Uint8Array(32).fill(7)
    const refusing = {
      ...native,
      NodeAuthService: class { constructor(options: Record<string, unknown>) { const keys = options.vaultKeys as Array<{ material: Uint8Array }>; material.set(keys[0]?.material ?? []); throw new Error('boom') } },
    } as unknown as NativeModule
    const error = await reason(production, refusing)
    expect(error.message).toContain('error')
    expect(material.every((byte) => byte === 1)).toBe(true)
    expect(calls).toEqual([])
  })

  it('reports only the code in front of a native message', async () => {
    const failing = fakeNative({ fail: Object.assign(new Error(`STORAGE_UNAVAILABLE:host ${CANARY} refused`), { code: 'GenericFailure' }) })
    const error = await reason(production, failing.native)
    expect(error.message).toContain('STORAGE_UNAVAILABLE')
    expect(error.message).not.toContain('GenericFailure')
    expect(JSON.stringify([error.message, error.stack])).not.toContain(CANARY)
  })
})

describe('secret files and values', () => {
  const bytes = (content: string | Buffer) => {
    const dir = mkdtempSync(join(tmpdir(), 'ska-env-'))
    dirs.push(dir)
    const path = join(dir, 'secret')
    writeFileSync(path, content)
    return path
  }
  const withVaultFile = (path: string) => ({ ...production, SDK_AUTH_VAULT_KEY_B64: undefined, SDK_AUTH_VAULT_KEY_B64_FILE: path })

  it('refuses a file over 64 KiB, a directory and a byte-order mark', async () => {
    expect((await reason(withVaultFile(bytes(Buffer.alloc(70 * 1024, 0x41))))).message).toContain('64 KiB')
    expect((await reason(withVaultFile(mkdtempSync(join(tmpdir(), 'ska-dir-'))))).variable).toBe('SDK_AUTH_VAULT_KEY_B64_FILE')
    const marked = await reason(withVaultFile(bytes(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(`${KEYS.vault}\r\n`)]))))
    expect(marked.variable).toBe('SDK_AUTH_VAULT_KEY_B64')
    await expect(createSdkAuthFromEnv(withVaultFile(bytes(`${KEYS.vault}\r\n`)), { native: fakeNative().native })).resolves.toBeDefined()
  })

  it.skipIf(process.platform === 'win32')('refuses a device file without waiting on it', async () => {
    expect((await reason(withVaultFile('/dev/zero'))).variable).toBe('SDK_AUTH_VAULT_KEY_B64_FILE')
  })

  it('accepts the three base64 forms of Rust and nothing else', async () => {
    const raw = Buffer.from(Array.from({ length: 32 }, (_, index) => (index * 37 + 251) & 255))
    const standard = raw.toString('base64')
    const urlSafe = raw.toString('base64url')
    expect(/[+/]/u.test(standard)).toBe(true)
    const { native } = fakeNative()
    for (const good of [standard, `${urlSafe}=`, urlSafe]) {
      await expect(createSdkAuthFromEnv({ ...production, SDK_AUTH_VAULT_KEY_B64: good }, { native }), good).resolves.toBeDefined()
    }
    // No padding on the standard alphabet, two alphabets at once, non-canonical trailing bits.
    for (const value of [standard.replace(/=$/u, ''), standard.replace('+', '-'), `${urlSafe.slice(0, 42)}B`]) {
      expect((await reason({ ...production, SDK_AUTH_VAULT_KEY_B64: value })).variable, value).toBe('SDK_AUTH_VAULT_KEY_B64')
    }
  })

  it('normalizes PUBLIC_ORIGIN like Rust: a trailing slash and an upper-case host', async () => {
    const { native } = fakeNative()
    for (const value of ['https://app.example.com/', 'https://App.Example.com', 'https://app.example.com']) {
      const auth = await createSdkAuthFromEnv({ ...production, SDK_AUTH_PUBLIC_ORIGIN: value }, { native })
      expect(auth.publicOrigin, value).toBe('https://app.example.com')
    }
    for (const value of ['https://app.example.com//', 'https://app.example.com/?x=1', 'https://app.example.com/#a', 'https://u@app.example.com']) {
      expect((await reason({ ...production, SDK_AUTH_PUBLIC_ORIGIN: value })).variable, value).toBe('SDK_AUTH_PUBLIC_ORIGIN')
    }
  })

  it('refuses a date that does not exist', async () => {
    const { native } = fakeNative()
    for (const value of ['2026-02-30T00:00:00Z', '2026-13-01T00:00:00Z', '2026-12-31T24:00:00Z', '2026-12-31T23:59:61Z', '2026-12-31T23:59:59+24:00']) {
      expect((await reason({ ...production, SDK_AUTH_SESSION_ISSUED_AFTER: value })).variable, value).toBe('SDK_AUTH_SESSION_ISSUED_AFTER')
    }
    for (const value of ['2026-12-08T07:00:00-03:00', '2024-02-29T00:00:00Z', '2016-12-31T23:59:60Z']) {
      await expect(createSdkAuthFromEnv({ ...production, SDK_AUTH_SESSION_ISSUED_AFTER: value }, { native }), value).resolves.toBeDefined()
    }
  })
})

describe('every SDK_AUTH_* variable is read or refused', () => {
  it('refuses the pool size, which the native pool does not take, and _FILE on anything but a secret', async () => {
    expect((await reason({ ...production, SDK_AUTH_POSTGRES_MAX_CONNECTIONS: '10' })).variable).toBe('SDK_AUTH_POSTGRES_MAX_CONNECTIONS')
    for (const name of ['SDK_AUTH_LOG_FILE', 'SDK_AUTH_LISTEN_ADDR_FILE', 'SDK_AUTH_ADMIN_ADDR_FILE', 'SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST_FILE']) {
      expect((await reason({ ...production, [name]: '/run/secrets/x' })).variable, name).toBe(name)
    }
    await expect(createSdkAuthFromEnv({
      ...production, SDK_AUTH_DELIVERY_WEBHOOK_URL_FILE: '/run/secrets/hook', SDK_AUTH_DELIVERY_WEBHOOK_SECRET_FILE: '/run/secrets/s',
    }, { native: fakeNative().native })).resolves.toBeDefined()
  })

  it('refuses a variable it does not read, and _FILE where it is not allowed', async () => {
    expect((await reason({ ...production, SDK_AUTH_PASSWORD_MIN_LENGHT: '12' })).variable).toBe('SDK_AUTH_PASSWORD_MIN_LENGHT')
    expect((await reason({ ...production, SDK_AUTH_REALM_ID_FILE: '/run/secrets/realm' })).variable).toBe('SDK_AUTH_REALM_ID_FILE')
    // The standalone server's own settings may share the file.
    await expect(createSdkAuthFromEnv({
      ...production,
      SDK_AUTH_LISTEN_ADDR: '0.0.0.0:8080',
      SDK_AUTH_LOG: 'debug',
      SDK_AUTH_DELIVERY_WEBHOOK_URL_FILE: '/run/secrets/hook',
      SDK_AUTH_TEST_POSTGRES_URL: 'postgres://x',
    }, { native: fakeNative().native })).resolves.toBeDefined()
  })

  it('hands the email one-time-code key to the binding, and refuses it without a way to deliver', async () => {
    const { native, calls } = fakeNative()
    const env = { ...production, SDK_AUTH_EMAIL_OTP_KEY_B64: KEYS.index }
    expect((await reason(env, native)).variable).toBe('SDK_AUTH_EMAIL_OTP_KEY_B64')
    await expect(createSdkAuthFromEnv(production, { native, deliverEmailOtp: async () => undefined }))
      .rejects.toMatchObject({ variable: 'SDK_AUTH_EMAIL_OTP_KEY_B64' })
    const auth = await createSdkAuthFromEnv(env, { native, deliverEmailOtp: async () => undefined })
    expect(calls[0]?.options.emailOtp).toMatchObject({ mode: 'existing_users_only' })
    const capabilities = (await (await auth.handler(new Request('https://app.example.com/auth/capabilities'))).json()) as Record<string, unknown>
    expect(JSON.stringify(capabilities)).toContain('emailOtp')
  })

  it('maps the breach check: api and strict look the password up, off does not, a custom source is refused', async () => {
    const { native } = fakeNative()
    const lookups: string[] = []
    vi.stubGlobal('fetch', async (url: string) => { lookups.push(url); throw new Error('network down') })
    const register = async (extra: Record<string, string>, bff: Record<string, unknown> = {}) => {
      const auth = await createSdkAuthFromEnv({ ...production, ...extra }, {
        native,
        deliverVerification: async () => undefined,
        bff: { genericResponseFloorMs: 0, ...bff },
      })
      const csrf = await auth.handler(new Request('https://app.example.com/auth/csrf'))
      const token = ((await csrf.json()) as { csrfToken: string }).csrfToken
      const cookie = (csrf.headers.get('set-cookie') ?? '').split(';', 1)[0] ?? ''
      return auth.handler(new Request('https://app.example.com/auth/register', {
        method: 'POST',
        headers: { origin: 'https://app.example.com', 'content-type': 'application/json', 'x-csrf-token': token, cookie },
        body: JSON.stringify({ email: 'new@example.com', password: 'correct horse battery staple' }),
      })).catch(() => undefined)
    }
    expect((await register({ SDK_AUTH_BREACH_CHECK: 'strict' }))?.status).toBe(503)
    expect(lookups.length).toBe(1)
    expect(lookups[0]).toContain('https://api.pwnedpasswords.com/range/')
    await register({ SDK_AUTH_BREACH_CHECK: 'api', SDK_AUTH_BREACH_CHECK_TIMEOUT_MS: '2000', SDK_AUTH_BREACH_CHECK_MIN_COUNT: '5' })
    expect(lookups.length).toBe(2)
    await register({ SDK_AUTH_BREACH_CHECK: 'off', SDK_AUTH_BREACH_CHECK_URL: 'https://mirror.example.com/range/' })
    expect(lookups.length).toBe(2)
    for (const [name, value] of [
      ['SDK_AUTH_BREACH_CHECK_URL', 'https://mirror.example.com/range/'],
      ['SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST', '1'],
      ['SDK_AUTH_BREACH_CHECK', 'sometimes'],
      ['SDK_AUTH_BREACH_CHECK', 'API'],
      ['SDK_AUTH_BREACH_CHECK_TIMEOUT_MS', '499'],
      ['SDK_AUTH_BREACH_CHECK_MIN_COUNT', '1001'],
    ] as const) {
      expect((await reason({ ...production, [name]: value }, native)).variable, name).toBe(name)
    }
    const checker = { isBreached: async () => false }
    await expect(createSdkAuthFromEnv(production, { native, bff: { passwordBreach: { checker } } })).resolves.toBeDefined()
    await expect(createSdkAuthFromEnv({ ...production, SDK_AUTH_BREACH_CHECK: 'off' }, { native, bff: { passwordBreach: { checker } } }))
      .rejects.toMatchObject({ variable: 'SDK_AUTH_BREACH_CHECK' })
  })

  it('keeps providers from options.bff, and refuses what the environment owns', async () => {
    const { native } = fakeNative()
    const providers = { google: { issuer: 'https://accounts.google.com', clientId: 'id', clientSecret: 'secret', scopes: ['openid'] } }
    const auth = await createSdkAuthFromEnv(production, { native, bff: { providers: providers as never } })
    const capabilities = (await (await auth.handler(new Request('https://app.example.com/auth/capabilities'))).json()) as { providers?: unknown }
    expect(JSON.stringify(capabilities.providers)).toContain('google')
    const device = async () => ({ networkHash: 'x'.repeat(32) })
    for (const owned of [{ device }, { sessions: new MemoryBrowserSessionStore() }, { backend: {} }, { publicOrigin: 'https://evil.example.com' }, { basePath: '/x' }]) {
      await expect(createSdkAuthFromEnv(production, { native, bff: owned as never }), Object.keys(owned)[0]).rejects.toMatchObject({ variable: 'options.bff' })
    }
  })
})
