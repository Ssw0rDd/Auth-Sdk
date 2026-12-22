import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { inspect } from 'node:util'

import { afterEach, describe, expect, it, vi } from 'vitest'

import { networkHash } from './core.js'
import { MisconfiguredError, createSdkAuthFromEnv, type NativeModule, type SdkAuthFromEnvOptions } from './env.js'
import { deriveBffKeys } from './keyring.js'
import { createEncryptedBffStores, type AtomicBlobStore } from './stores.js'
import { deriveSubkey } from './subkeys.js'

const bytes = (byte: number) => new Uint8Array(32).fill(byte)
const text = (value: Uint8Array) => Buffer.from(value).toString('base64')
const [ROOT, NEXT] = [bytes(0x42), bytes(0x43)]
const legacy = {
  SDK_AUTH_VAULT_KEY_B64: text(bytes(1)),
  SDK_AUTH_BFF_KEY_B64: text(bytes(3)),
  SDK_AUTH_BFF_INDEX_KEY_B64: text(bytes(4)),
  SDK_AUTH_NETWORK_HASH_KEY_B64: text(bytes(5)),
}
const site = {
  SDK_AUTH_SQLITE_PATH: './auth.db',
  SDK_AUTH_PUBLIC_ORIGIN: 'https://app.example.com',
  SDK_AUTH_REALM_ID: '0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e',
}
const root = { SDK_AUTH_ROOT_KEY_B64: text(ROOT), SDK_AUTH_ROOT_KEY_GENERATION: '1' }
const standby = { ...root, SDK_AUTH_ROOT_KEY_STATE: 'standby' }
type Env = Record<string, string | undefined>

/** A binding that records its options, with the bytes as they were when it got them. */
function binding() {
  const calls: Array<{ given: Record<string, unknown>; seen: string }> = []
  const devices: unknown[] = []
  const open = (options: Record<string, unknown>) => {
    calls.push({ given: options, seen: JSON.stringify(options, (_, value: unknown) => (value instanceof Uint8Array ? text(value) : value)) })
    return {
      login: async (...args: unknown[]) => {
        devices.push(args[4])
        throw Object.assign(new Error('INVALID_CREDENTIALS:x'), { code: 'GenericFailure' })
      },
      inspectAccess: async () => ({
        userId: '0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8f', email: 'a@example.com', assuranceLevel: 'aal1', sessionExpiresAt: '2099-02-01T00:00:00Z',
      }),
      close: async () => undefined,
    } as never
  }
  const native = {
    NodeAuthService: class {
      constructor(options: Record<string, unknown>) { return open(options) }
      static async connectPostgres(options: Record<string, unknown>) { return open(options) }
    },
    parseKeyring: (document: string) => {
      const { active, lookup = active, keys } = JSON.parse(document) as { active: number; lookup?: number; keys: Array<{ generation: number; material: string }> }
      if (keys.length === 0) throw new Error('MISCONFIGURED:a keyring holds 1 to 32 root keys')
      return { active, lookup, keys: keys.map(({ generation, material }) => ({ generation, material: new Uint8Array(Buffer.from(material, 'base64')) })) }
    },
  } as unknown as NativeModule
  const options = () => JSON.parse(calls.at(-1)?.seen ?? '{}') as Record<string, unknown>
  return { native, calls, options, devices }
}

function memoryBlobs() {
  const values = new Map<string, string>()
  const blobs: AtomicBlobStore = {
    putIfAbsent: async (key, value) => !values.has(key) && Boolean(values.set(key, value)),
    set: async (key, value) => { values.set(key, value) },
    get: async (key) => values.get(key) ?? null,
    getAndDelete: async (key) => { const value = values.get(key) ?? null; values.delete(key); return value },
    delete: async (key) => { values.delete(key) },
    runExclusive: async (_key, operation) => operation(),
  }
  return { blobs, values }
}

const start = (env: Env, options: SdkAuthFromEnvOptions = {}) =>
  createSdkAuthFromEnv({ ...site, ...env }, { native: binding().native, ...options })

async function refusal(env: Env, options?: SdkAuthFromEnvOptions): Promise<MisconfiguredError> {
  const error = await start(env, options).then(() => undefined, (thrown: unknown) => thrown)
  if (error instanceof MisconfiguredError) return error
  throw new Error(`expected MISCONFIGURED, got ${String(error)}`)
}

const document = (active: number, extra: object = {}) => JSON.stringify({
  format: 1, active, ...extra, keys: [{ generation: 1, material: text(ROOT) }, { generation: 2, material: text(NEXT) }],
})

/** Signs in through the routes; the cookie the browser holds. */
async function signIn(env: Env, blobs: AtomicBlobStore): Promise<string> {
  const { native } = binding()
  const session = {
    userId: '0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8f', email: 'a@example.com', assuranceLevel: 'aal1',
    sessionId: '0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d90', accessToken: 'access-token-0123456789', refreshToken: 'refresh-token-0123456789',
    accessExpiresAt: '2099-01-01T00:00:00Z', sessionExpiresAt: '2099-02-01T00:00:00Z',
  }
  class Service { login = async () => ({ kind: 'authenticated', authentication: session }) }
  const auth = await start(env, { native: { ...native, NodeAuthService: Service as never }, blobs })
  const csrf = await auth.handler(new Request('https://app.example.com/auth/csrf'))
  const cookie = (csrf.headers.get('set-cookie') ?? '').split(';', 1)[0] ?? ''
  const response = await auth.handler(new Request('https://app.example.com/auth/password', {
    method: 'POST',
    headers: {
      origin: 'https://app.example.com', 'content-type': 'application/json', cookie,
      'x-csrf-token': ((await csrf.json()) as { csrfToken: string }).csrfToken,
    },
    body: JSON.stringify({ email: 'a@example.com', password: 'a long and unique passphrase' }),
  }))
  expect(response.status).toBe(204)
  const held = response.headers.getSetCookie().map((line) => line.split(';', 1)[0]).filter((pair) => pair?.includes('session'))
  expect(held).toHaveLength(1)
  return held[0] as string
}

const dirs: string[] = []
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }) })
const file = (content: string, mode = 0o400) => {
  const dir = mkdtempSync(join(tmpdir(), 'ska-root-'))
  dirs.push(dir)
  const path = join(dir, 'root')
  writeFileSync(path, content)
  chmodSync(path, mode)
  return path
}

describe('an active root key', () => {
  it('is the whole key configuration', async () => {
    const { native, calls, options } = binding()
    const onWarn = vi.fn()
    await start(root, { native, onWarn, blobs: memoryBlobs().blobs, deliverEmailOtp: async () => undefined, deliverReset: async () => undefined })
    expect(options()).toMatchObject({
      vaultKeys: [], rootKeys: [{ generation: 1, material: text(ROOT) }], activeGeneration: 1, lookupGeneration: 1,
      emailOtp: { mode: 'existing_users_only' }, loginMaxConsecutiveFailures: 100,
    })
    expect(options()).not.toHaveProperty('activeKeyId')
    expect(options().emailOtp).not.toHaveProperty('pepper')
    expect(onWarn).not.toHaveBeenCalled()
    // The bytes handed over are wiped once the service has its copy.
    expect((calls[0]?.given.rootKeys as Array<{ material: Uint8Array }>)[0]?.material).toEqual(new Uint8Array(32))
  })

  it('seals passwords when asked, with an end to the transition', async () => {
    const { native, options } = binding()
    const MODE = 'SDK_AUTH_PASSWORD_SEAL'
    const UNTIL = 'SDK_AUTH_PASSWORD_SEAL_UNTIL'
    const days = (count: number) => new Date(Date.now() + count * 86_400_000).toISOString()
    await start(root, { native })
    expect(options()).not.toHaveProperty('passwordSeal')
    await start({ ...root, [MODE]: 'require' }, { native })
    expect(options()).toMatchObject({ passwordSeal: 'require' })
    const until = days(30)
    const onWarn = vi.fn()
    await start({ ...root, [MODE]: 'accept-legacy', [UNTIL]: until }, { native, onWarn })
    expect(options()).toMatchObject({ passwordSeal: 'accept-legacy', passwordSealUntil: until })
    expect(onWarn).toHaveBeenCalledWith(expect.stringContaining(until))
    for (const [env, reason] of [
      [{ ...root, [MODE]: 'on' }, 'must be'],
      [{ ...legacy, [MODE]: 'require' }, 'active root key'],
      [{ ...root, [MODE]: 'require', [UNTIL]: until }, 'goes only with'],
      [{ ...root, [UNTIL]: until }, 'goes only with'],
      [{ ...root, [MODE]: 'accept-legacy' }, 'is required'],
      [{ ...root, [MODE]: 'accept-legacy', [UNTIL]: '2027-01-01' }, 'RFC 3339'],
      [{ ...root, [MODE]: 'accept-legacy', [UNTIL]: days(-1) }, 'is over'],
      [{ ...root, [MODE]: 'accept-legacy', [UNTIL]: days(91) }, '90 days'],
    ] as const) {
      await expect(start(env, { native })).rejects.toThrow(reason)
    }
  })

  it('limits wrong passwords in a row only where the owner has a way out', async () => {
    const { native, options } = binding()
    const LIMIT = 'SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES'
    const deliverReset = async () => undefined
    const limit = async (env: Record<string, string>, extra = {}) => {
      const onWarn = vi.fn()
      await start(env, { native, onWarn, ...extra })
      const warned = onWarn.mock.calls.some(([text]) => String(text).includes(LIMIT))
      return [options().loginMaxConsecutiveFailures, warned]
    }
    expect(await limit(root, { deliverReset })).toEqual([100, false])
    expect(await limit({ ...root, [LIMIT]: '10' }, { deliverReset })).toEqual([10, false])
    expect(await limit({ ...root, [LIMIT]: '0' })).toEqual([0, false])
    expect(await limit(root)).toEqual([0, true])
    expect(await limit(legacy, { deliverReset })).toEqual([0, true])
    for (const [env, extra] of [
      [{ ...root, [LIMIT]: '100' }, {}],
      [{ ...legacy, [LIMIT]: '100' }, { deliverReset }],
      [{ ...root, [LIMIT]: '9' }, { deliverReset }],
      [{ ...root, [LIMIT]: '101' }, { deliverReset }],
    ] as const) {
      await expect(start(env, { native, ...extra })).rejects.toThrow(LIMIT)
    }
  })

  it('gives Redis its privacy key', async () => {
    const { native, options } = binding()
    const postgres = { SDK_AUTH_SQLITE_PATH: undefined, SDK_AUTH_POSTGRES_URL: 'postgres://db.example.com/a', SDK_AUTH_REDIS_URL: 'rediss://cache.example.com' }
    await start({ ...root, ...postgres }, { native })
    expect(options().redisRateLimit).toEqual({ redisUrl: 'rediss://cache.example.com', allowInsecureLocalhost: false })
    await start({ ...root, ...postgres, SDK_AUTH_REDIS_PRIVACY_KEY_B64: text(bytes(6)) }, { native })
    expect(options().redisRateLimit).toMatchObject({ privacyKey: text(bytes(6)) })
  })

  it('keeps the vault keys as keys that only open, whatever their ids', async () => {
    const { native, options } = binding()
    await start({ ...root, ...legacy, SDK_AUTH_RETIRED_VAULT_KEY_B64: text(bytes(2)), SDK_AUTH_RETIRED_VAULT_KEY_ID: 'v0' }, { native })
    expect(options()).not.toHaveProperty('activeKeyId')
    expect(options().vaultKeys).toEqual([{ keyId: 'auth-v1', material: text(bytes(1)) }, { keyId: 'v0', material: text(bytes(2)) }])
    // The default identifiers are free once the key that had them is gone.
    await start({
      ...root,
      SDK_AUTH_RETIRED_VAULT_KEY_B64: text(bytes(2)), SDK_AUTH_RETIRED_VAULT_KEY_ID: 'auth-v1',
      SDK_AUTH_RETIRED_BFF_KEY_B64: text(bytes(3)), SDK_AUTH_RETIRED_BFF_KEY_ID: 'bff-v1',
    }, { native, blobs: memoryBlobs().blobs })
    expect(options().vaultKeys).toEqual([{ keyId: 'auth-v1', material: text(bytes(2)) }])
  })

  it('logs the state and the check value of each generation, as the Rust server does', async () => {
    const info = vi.spyOn(console, 'info').mockImplementation(() => undefined)
    const check = async (key: Uint8Array) => Buffer.from(await deriveSubkey(key, 'key-check')).toString('hex').slice(0, 8)
    const [first, second] = [await check(ROOT), await check(NEXT)]
    const { native } = binding()
    for (const [env, line] of [
      [legacy, undefined],
      [{ ...standby, ...legacy }, `generations=[1:standby] lookup=none kcv=[1:${first}]`],
      [root, `generations=[1:active] lookup=1 kcv=[1:${first}]`],
      [{ SDK_AUTH_KEYRING: document(2, { lookup: 1 }) }, `generations=[1:retired,2:active] lookup=1 kcv=[1:${first},2:${second}]`],
    ] as Array<[Env, string | undefined]>) {
      info.mockClear()
      await start(env, { native })
      expect(info.mock.calls).toEqual(line === undefined ? [] : [[`sdk-auth: keyring ${line}`]])
    }
  })

  it('derives the network key, unless one is set', async () => {
    for (const [env, key] of [
      [root, (await deriveBffKeys(ROOT, 1)).networkHashKey],
      [{ ...root, ...legacy }, bytes(5)],
      [{ SDK_AUTH_KEYRING: document(2, { lookup: 1 }) }, (await deriveBffKeys(ROOT, 1)).networkHashKey],
      [{ SDK_AUTH_KEYRING: document(2) }, (await deriveBffKeys(NEXT, 2)).networkHashKey],
    ] as Array<[Env, Uint8Array]>) {
      const { native, devices } = binding()
      const auth = await start(env, { native, fetchClientAddress: () => '203.0.113.7' })
      const csrf = await auth.handler(new Request('https://app.example.com/auth/csrf'))
      await auth.handler(new Request('https://app.example.com/auth/password', {
        method: 'POST',
        headers: {
          origin: 'https://app.example.com', 'content-type': 'application/json',
          cookie: (csrf.headers.get('set-cookie') ?? '').split(';', 1)[0] ?? '',
          'x-csrf-token': ((await csrf.json()) as { csrfToken: string }).csrfToken,
        },
        body: JSON.stringify({ email: 'a@example.com', password: 'wrong-password' }),
      }))
      expect(devices[0]).toMatchObject({ networkHash: await networkHash('203.0.113.7', key) })
    }
  })
})

describe('browser sessions', () => {
  it('survive the adoption and the rotation of a root', async () => {
    const { blobs, values } = memoryBlobs()
    const keyIds = () => [...values.values()].map((value) => (JSON.parse(value) as { keyId: string }).keyId)
    const signedIn = async (env: Env, cookie: string) => {
      const auth = await start(env, { blobs })
      const response = await auth.handler(new Request('https://app.example.com/auth/session', { headers: { cookie } }))
      return ((await response.json()) as { authenticated: boolean }).authenticated
    }
    const old = await signIn(legacy, blobs)
    expect(await signedIn({ ...standby, ...legacy }, old)).toBe(true)
    expect(await signedIn({ ...root, ...legacy }, old)).toBe(true)
    await signIn({ ...standby, ...legacy }, blobs)
    expect(new Set(keyIds())).toEqual(new Set(['bff-v1']))

    const adopted = await signIn({ ...root, ...legacy }, blobs)
    expect(keyIds()).toContain('root:1')
    expect(await signedIn({ ...standby, ...legacy }, adopted)).toBe(true)

    // A fresh deployment on the root alone, then a rotation that keeps finding its sessions.
    const alone = await signIn(root, blobs)
    const rotating = { SDK_AUTH_KEYRING: document(2, { lookup: 1 }) }
    expect(await signedIn(rotating, alone)).toBe(true)
    const rotated = await signIn(rotating, blobs)
    expect(keyIds()).toContain('root:2')
    expect(await signedIn({ SDK_AUTH_KEYRING: document(1) }, rotated)).toBe(true)
    // Without `lookup` every browser signs in again, once.
    expect(await signedIn({ SDK_AUTH_KEYRING: document(2) }, alone)).toBe(false)
  })

  it('are found by a host that derives the keys itself', async () => {
    const { blobs } = memoryBlobs()
    const id = (await signIn(root, blobs)).split('=')[1] ?? ''
    const keys = await deriveBffKeys(ROOT, 1)
    const stores = createEncryptedBffStores({ blobs, prefix: 'sdk-auth', activeKeyId: keys.activeKeyId, keys: keys.recordKeys, indexKey: keys.indexKey })
    expect(await stores.sessions.get(id)).toMatchObject({ backend: { accessToken: 'access-token-0123456789' } })
  })
})

describe('a root key on standby', () => {
  it('is wiped when the start is refused', async () => {
    const { native } = binding()
    const read = vi.spyOn(native as Required<NativeModule>, 'parseKeyring')
    await expect(createSdkAuthFromEnv({ ...site, SDK_AUTH_KEYRING: document(0) }, { native })).rejects.toThrow('SDK_AUTH_VAULT_KEY_B64')
    const { keys } = read.mock.results[0]?.value as { keys: Array<{ material: Uint8Array }> }
    expect(keys.map(({ material }) => text(material))).toEqual(keys.map(() => text(bytes(0))))
  })

  it('changes nothing the per-purpose keys do', async () => {
    const { native, options } = binding()
    for (const env of [standby, { SDK_AUTH_KEYRING: document(0) }]) {
      await start({ ...env, ...legacy }, { native })
      expect(options()).toMatchObject({ activeKeyId: 'auth-v1', activeGeneration: 0 })
      // The binding refuses 0 here: there is no such generation.
      expect(options()).not.toHaveProperty('lookupGeneration')
    }
  })

  it('leaves each of them required, and never says to activate the root', async () => {
    const { blobs } = memoryBlobs()
    for (const name of Object.keys(legacy)) {
      const active = await refusal({ ...legacy, [name]: undefined }, { blobs })
      expect(active.message, name).toMatch(new RegExp(`^${name}: is required unless a root key is active \\(SDK_AUTH_ROOT_KEY_B64\\)`, 'u'))
      const error = await refusal({ ...standby, ...legacy, [name]: undefined }, { blobs })
      expect(error.message).toBe(`${name}: is required while the root key is on standby; restore the key in use`)
    }
    const otp = await refusal({ ...standby, ...legacy }, { deliverEmailOtp: async () => undefined })
    expect(otp.variable).toBe('SDK_AUTH_EMAIL_OTP_KEY_B64')
  })
})

describe('what is refused', () => {
  it('names the variable and shows nothing of the key', async () => {
    const value = text(ROOT)
    const cases: Array<[Env, string]> = [
      [{ SDK_AUTH_ROOT_KEY_B64: value }, 'SDK_AUTH_ROOT_KEY_GENERATION: is required with SDK_AUTH_ROOT_KEY_B64'],
      [{ ...legacy, SDK_AUTH_ROOT_KEY_GENERATION: '1' }, 'SDK_AUTH_ROOT_KEY_GENERATION: needs SDK_AUTH_ROOT_KEY_B64'],
      [{ ...legacy, SDK_AUTH_ROOT_KEY_STATE: 'standby' }, 'SDK_AUTH_ROOT_KEY_STATE: needs SDK_AUTH_ROOT_KEY_B64'],
      [{ ...root, SDK_AUTH_KEYRING: document(1) }, 'SDK_AUTH_KEYRING: is set together with SDK_AUTH_ROOT_KEY_B64'],
      ...['0', '32768', '+1', '1.0', value].map((generation): [Env, string] =>
        [{ ...root, SDK_AUTH_ROOT_KEY_GENERATION: generation }, 'SDK_AUTH_ROOT_KEY_GENERATION: must be 1 to 32767']),
      ...['Active', 'retired', value].map((state): [Env, string] =>
        [{ ...root, SDK_AUTH_ROOT_KEY_STATE: state }, 'SDK_AUTH_ROOT_KEY_STATE: must be active or standby']),
      [{ ...root, SDK_AUTH_ROOT_KEY_B64: `${value}${value}` }, 'SDK_AUTH_ROOT_KEY_B64: must be base64 of 32 random bytes'],
      [{ ...root, SDK_AUTH_ROOT_KEY_B64: text(new Uint8Array(32)) }, 'SDK_AUTH_ROOT_KEY_B64: a root key must not be all zeros'],
      [{ ...root, SDK_AUTH_ROOT_KEY_B64: text(bytes(0xff)) }, 'SDK_AUTH_ROOT_KEY_B64: the published test root keys are refused outside tests'],
      [{ SDK_AUTH_KEYRING: value }, 'SDK_AUTH_KEYRING: is not a valid keyring document'],
      [{ SDK_AUTH_KEYRING: '{"format":1,"active":1,"keys":[]}' }, 'SDK_AUTH_KEYRING: a keyring holds 1 to 32 root keys'],
      ...[...Object.keys(legacy), 'SDK_AUTH_EMAIL_OTP_KEY_B64', 'SDK_AUTH_REDIS_PRIVACY_KEY_B64', 'SDK_AUTH_RETIRED_VAULT_KEY_B64', 'SDK_AUTH_RETIRED_BFF_KEY_B64']
        .flatMap((name) => [root, standby].map((env): [Env, string] => [{ ...env, ...legacy, [name]: value }, `${name}: must differ from every root key`])),
      [{ SDK_AUTH_KEYRING: document(1), SDK_AUTH_BFF_KEY_B64: text(NEXT) }, 'SDK_AUTH_BFF_KEY_B64: must differ from every root key'],
      ...['SDK_AUTH_VAULT_KEY_ID', 'SDK_AUTH_BFF_KEY_ID'].map((name): [Env, string] =>
        [{ ...root, ...legacy, [name]: 'root:1' }, `${name}: is not a valid key identifier`]),
    ]
    const forms = [ROOT, NEXT].flatMap((key) => [text(key).slice(0, 42), Buffer.from(key).toString('hex')])
    for (const [env, message] of cases) {
      const error = await refusal(env)
      expect(error.message).toBe(message)
      const shown = `${String(error)} ${String(error.stack)} ${inspect(error, { depth: 9 })}`
      expect(forms.some((form) => shown.includes(form)), message).toBe(false)
    }
  })

  it('includes a binding from before the root key, which would ignore it', async () => {
    const { native } = binding()
    const { parseKeyring: _, ...older } = native
    for (const env of [root, { ...standby, ...legacy }, { SDK_AUTH_KEYRING: document(1) }]) {
      expect((await refusal(env, { native: older as NativeModule })).variable).toBe('@sdk-auth/node')
    }
    await start(legacy, { native: older as NativeModule })
  })
})

describe('root key files', () => {
  it('are read from the _FILE form', async () => {
    const { native, options } = binding()
    await start({ SDK_AUTH_ROOT_KEY_B64_FILE: file(`${text(ROOT)}\n`), SDK_AUTH_ROOT_KEY_GENERATION: '1' }, { native })
    expect(options().rootKeys).toEqual([{ generation: 1, material: text(ROOT) }])
    await start({ SDK_AUTH_KEYRING_FILE: file(document(2)) }, { native })
    expect(options()).toMatchObject({ activeGeneration: 2, lookupGeneration: 2 })
  })

  it.skipIf(process.platform === 'win32')('are refused when other users can read them', async () => {
    for (const mode of [0o404, 0o444, 0o401]) {
      const loose = file(text(ROOT), mode)
      const error = await refusal({ SDK_AUTH_ROOT_KEY_B64_FILE: loose, SDK_AUTH_ROOT_KEY_GENERATION: '1' })
      expect(error.message).toBe('SDK_AUTH_ROOT_KEY_B64_FILE: the key file is readable by other users; use mode 0400 (or defaultMode 0440)')
    }
    await start({ SDK_AUTH_ROOT_KEY_B64_FILE: file(text(ROOT), 0o440), SDK_AUTH_ROOT_KEY_GENERATION: '1' })
    // The other secrets keep the rule they had.
    await start({ ...root, ...legacy, SDK_AUTH_VAULT_KEY_B64: undefined, SDK_AUTH_VAULT_KEY_B64_FILE: file(text(bytes(1)), 0o444) })
  })
})
