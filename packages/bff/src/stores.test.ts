import { describe, expect, it } from 'vitest'

import { SealedRecordUnreadableError, type AuthFlowBindingTransaction } from './index.js'
import {
  createEncryptedBffStores,
  createRedisAtomicBlobStore,
  type AtomicBlobStore,
} from './stores.js'

class FakeBlobs implements AtomicBlobStore {
  readonly values = new Map<string, { value: string; expiresAt: number }>()

  async putIfAbsent(key: string, value: string, expiresAt: number): Promise<boolean> {
    if (this.values.has(key)) return false
    this.values.set(key, { value, expiresAt })
    return true
  }

  async set(key: string, value: string, expiresAt: number): Promise<void> {
    this.values.set(key, { value, expiresAt })
  }

  async get(key: string): Promise<string | null> {
    return this.values.get(key)?.value ?? null
  }

  async getAndDelete(key: string): Promise<string | null> {
    const value = this.values.get(key)?.value ?? null
    this.values.delete(key)
    return value
  }

  async delete(key: string): Promise<void> {
    this.values.delete(key)
  }

  async runExclusive<T>(_key: string, operation: () => Promise<T>): Promise<T> {
    return operation()
  }
}

describe('encrypted BFF stores', () => {
  it('derives storage keys with the index key so a key listing never reveals a record ID', async () => {
    const blobs = new FakeBlobs()
    const options = {
      blobs, prefix: 'prod-auth', activeKeyId: 'k1',
      keys: { k1: new Uint8Array(32).fill(21) },
      indexKey: new Uint8Array(32).fill(22),
    }
    const stores = createEncryptedBffStores(options)
    const cookieId = 'cookie-value-0123456789abcdefghijklmnopqrstuv'
    await stores.sessions.put(cookieId, {
      backend: {
        accessToken: 'access-secret-value',
        refreshToken: 'refresh-secret-value',
        expiresAt: '2099-01-01T00:00:00Z',
        sessionExpiresAt: '2099-02-01T00:00:00Z',
      },
      expiresAt: Date.now() + 60_000,
    })
    const [key] = [...blobs.values.keys()]
    expect(key).toMatch(/^prod-auth:session:[A-Za-z0-9_-]{43}$/u)
    expect(key).not.toContain(cookieId)
    await expect(stores.sessions.get(cookieId)).resolves.not.toBeNull()

    // Another index key cannot find the record, even with the same cipher keys.
    const other = createEncryptedBffStores({ ...options, indexKey: new Uint8Array(32).fill(23) })
    await expect(other.sessions.get(cookieId)).resolves.toBeNull()
    expect(() => createEncryptedBffStores({ ...options, indexKey: new Uint8Array(32).fill(21) }))
      .toThrow('index key must differ')
    expect(() => createEncryptedBffStores({ ...options, indexKey: new Uint8Array(16) }))
      .toThrow('invalid encrypted store index key')
  })

  it('seals auth Flow binding updates and rejects owner or TTL changes under its lock', async () => {
    const blobs = new FakeBlobs()
    const stores = createEncryptedBffStores({
      blobs, prefix: 'prod-auth', activeKeyId: 'k1',
      keys: { k1: new Uint8Array(32).fill(11) },
      indexKey: new Uint8Array(32).fill(12),
    })
    const selector = 's'.repeat(43)
    const initial = {
      kind: 'auth_flow_binding' as const,
      flowId: '018fae96-497a-7b00-8000-000000000001',
      realmId: 'realm-1', expiresAt: Date.now() + 60_000,
    }
    await stores.pendingFlows.put(selector, initial)
    let captured: AuthFlowBindingTransaction | undefined
    await stores.pendingFlows.runAuthFlowExclusive!(selector, async (tx) => {
      captured = tx
      expect(await tx.get()).toEqual(initial)
      await tx.save({ ...initial, expiresAt: initial.expiresAt - 1_000 })
      await expect(tx.save({ ...initial, realmId: 'realm-2' })).rejects.toThrow(/binding/u)
      await expect(tx.save(initial)).rejects.toThrow(/binding/u)
    })
    await expect(captured!.get()).rejects.toThrow(/closed/u)
    expect(await stores.pendingFlows.get(selector)).toEqual({
      ...initial, expiresAt: initial.expiresAt - 1_000,
    })
    const ciphertext = [...blobs.values.values()][0]?.value ?? ''
    expect(ciphertext).not.toContain(initial.flowId)
    expect(ciphertext).not.toContain(initial.realmId)
    await stores.pendingFlows.runAuthFlowExclusive!(selector, async (tx) => tx.delete())
    expect(await stores.pendingFlows.get(selector)).toBeNull()
  })

  it('seals bearer material with context-bound AES-256-GCM and preserves atomic take', async () => {
    const blobs = new FakeBlobs()
    const stores = createEncryptedBffStores({
      blobs,
      prefix: 'prod-auth',
      activeKeyId: 'k2',
      keys: { k2: new Uint8Array(32).fill(7) },
      indexKey: new Uint8Array(32).fill(8),
    })
    const state = 'state_0123456789abcdefghijklmnopqrstuvwxyzABCDE'
    await stores.transactions.put(state, {
      binding: 'binding_0123456789abcdefghijklmnopqrstuvwxyzAB',
      expiresAt: Date.now() + 60_000,
      provider: 'google',
      rememberMe: true,
      transaction: {
        state,
        nonce: 'nonce_0123456789abcdefghijklmnopqrstuvwxyzABCDE',
        pkceVerifier: 'verifier_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ',
      },
    })
    const storedText = [...blobs.values.values()][0]?.value ?? ''
    expect(storedText).not.toContain('verifier_')
    expect(storedText).not.toContain('binding_')
    await expect(stores.transactions.claim(
      state,
      'other_binding_0123456789abcdefghijklmnopqrstuv',
      'google',
    )).resolves.toBeNull()
    await expect(stores.transactions.claim(
      state,
      'binding_0123456789abcdefghijklmnopqrstuvwxyzAB',
      'github',
    )).resolves.toBeNull()
    await expect(stores.transactions.claim(
      state,
      'binding_0123456789abcdefghijklmnopqrstuvwxyzAB',
      'google',
    )).resolves.toMatchObject({ provider: 'google' })
    await expect(stores.transactions.take(state)).resolves.toBeNull()
  })

  it('fails closed when ciphertext is tampered with or moved to another record key', async () => {
    const blobs = new FakeBlobs()
    const stores = createEncryptedBffStores({
      blobs,
      prefix: 'prod-auth',
      activeKeyId: 'k1',
      keys: { k1: new Uint8Array(32).fill(3) },
      indexKey: new Uint8Array(32).fill(4),
    })
    const record = (accessToken: string) => ({
      backend: {
        accessToken,
        refreshToken: 'refresh-secret-value',
        expiresAt: '2099-01-01T00:00:00Z',
        sessionExpiresAt: '2099-02-01T00:00:00Z',
      },
      expiresAt: Date.now() + 60_000,
    })
    await stores.sessions.put('session-a', record('access-secret-value'))
    const entry = [...blobs.values.entries()][0]
    if (!entry) throw new Error('missing encrypted record')
    await stores.sessions.put('session-b', record('other-access-value'))
    const target = [...blobs.values.keys()].find((key) => key !== entry[0])
    if (!target) throw new Error('missing second record')
    blobs.values.set(target, entry[1])
    // Asserting the TYPE, not a message substring: the caller branches on this
    // class to decide between ending the session and reporting 503.
    await expect(stores.sessions.get('session-b')).rejects.toThrow(SealedRecordUnreadableError)

    const envelope = JSON.parse(entry[1].value) as { ciphertext: string }
    envelope.ciphertext = `${envelope.ciphertext.startsWith('A') ? 'B' : 'A'}${envelope.ciphertext.slice(1)}`
    blobs.values.set(entry[0], { ...entry[1], value: JSON.stringify(envelope) })
    await expect(stores.sessions.get('session-a')).rejects.toThrow(SealedRecordUnreadableError)
  })

  it('forgets a trusted device whose key was removed, and still reports a store that fails', async () => {
    const blobs = new FakeBlobs()
    const stores = (id: string, fill: number) => createEncryptedBffStores({
      blobs, prefix: 'prod-auth', activeKeyId: id, keys: { [id]: new Uint8Array(32).fill(fill) }, indexKey: new Uint8Array(32).fill(4),
    })
    await stores('k1', 3).trustedDevices.put('device-a', { token: 'device-token', backendId: 'grant-a', expiresAt: Date.now() + 60_000 })
    await expect(stores('k1', 3).trustedDevices.get('device-a')).resolves.toMatchObject({ token: 'device-token' })
    await expect(stores('k2', 5).trustedDevices.get('device-a')).resolves.toBeNull()
    blobs.get = async () => { throw new Error('store unavailable') }
    await expect(stores('k2', 5).trustedDevices.get('device-a')).rejects.toThrow('store unavailable')
  })

  it('uses Redis NX/PXAT and GETDEL primitives instead of process-local locks', async () => {
    const commands: string[][] = []
    const redis = createRedisAtomicBlobStore({
      sendCommand: async (command) => {
        commands.push(command)
        if (command[0] === 'SET' && command.includes('NX')) return 'OK'
        if (command[0] === 'GETDEL') return 'sealed-value'
        if (command[0] === 'GET') return null
        return 1
      },
    })
    await expect(redis.putIfAbsent('key', 'sealed', 2_000_000_000_000)).resolves.toBe(true)
    await expect(redis.getAndDelete('key')).resolves.toBe('sealed-value')
    await expect(redis.runExclusive('session-key', async () => 'protected')).resolves.toBe(
      'protected',
    )
    expect(commands[0]).toEqual([
      'SET',
      'key',
      'sealed',
      'PXAT',
      '2000000000000',
      'NX',
    ])
    expect(commands[1]).toEqual(['GETDEL', 'key'])
    expect(commands[2]?.[0]).toBe('EVAL')
    expect(commands[3]?.[0]).toBe('EVAL')
  })

  it('does not allocate a permanent counter for each short-lived lease', async () => {
    const commands: string[][] = []
    const redis = createRedisAtomicBlobStore({
      sendCommand: async (command) => {
        commands.push(command)
        return 1
      },
    })
    await redis.runExclusive('short-lived-flow', async () => undefined)
    const acquire = commands[0]
    expect(acquire?.slice(0, 3)).toEqual(['EVAL', expect.any(String), '1'])
    expect(acquire?.[1]).not.toContain('INCR')
    expect(acquire?.[3]).toBe('short-lived-flow:lease')
  })

  it('renews an owner-checked lease and guards protected writes', async () => {
    const commands: string[][] = []
    const redis = createRedisAtomicBlobStore(
      {
        sendCommand: async (command) => {
          commands.push(command)
          if (command[0] === 'EVAL' && command[1]?.includes("redis.call('SET',KEYS[1]")) return 1
          return 1
        },
      },
      { leaseTtlMs: 30, acquireAttempts: 2, acquireDelayMs: 1 },
    )
    await redis.runExclusive('session-key', async () => {
      await new Promise((resolve) => setTimeout(resolve, 45))
      await redis.set('session-key', 'rotated-session', Date.now() + 60_000)
    })
    expect(commands.filter((command) => command[1]?.includes('PEXPIRE')).length).toBeGreaterThan(0)
    expect(
      commands.some(
        (command) =>
          command[0] === 'EVAL' &&
          command[1]?.includes("redis.call('SET',KEYS[2]") &&
          command.includes('rotated-session'),
      ),
    ).toBe(true)
  })

  it('prevents a stale lease owner from writing after renewal loses ownership', async () => {
    let renewalCount = 0
    const redis = createRedisAtomicBlobStore(
      {
        sendCommand: async (command) => {
          if (command[0] === 'EVAL' && command[1]?.includes("redis.call('SET',KEYS[1]")) return 1
          if (command[0] === 'EVAL' && command[1]?.includes('PEXPIRE')) {
            renewalCount += 1
            return 0
          }
          return 1
        },
      },
      { leaseTtlMs: 30, acquireAttempts: 2, acquireDelayMs: 1 },
    )
    await expect(
      redis.runExclusive('session-key', async () => {
        await new Promise((resolve) => setTimeout(resolve, 25))
        await redis.set('session-key', 'must-not-write', Date.now() + 60_000)
      }),
    ).rejects.toThrow(/lease lost/u)
    expect(renewalCount).toBeGreaterThan(0)
  })
})

describe('Redis transport', () => {
  // node-redis keeps the URL it was created with in `options.url`.
  const client = (url: unknown) => ({ sendCommand: async () => 'OK', options: { url } })

  it('requires rediss:// unless the Redis host is loopback', () => {
    expect(() => createRedisAtomicBlobStore(client('redis://cache.internal:6379'))).toThrow(
      /rediss:\/\//u,
    )
    expect(() => createRedisAtomicBlobStore(client('redis://10.0.0.5:6379/0'))).toThrow(/rediss/u)
    expect(() => createRedisAtomicBlobStore(client('redis://localhost.evil.example'))).toThrow(
      /rediss/u,
    )
    for (const url of [
      'rediss://cache.internal:6380',
      'redis://localhost:6379',
      'redis://LOCALHOST:6379',
      'redis://localhost.:6379',
      'redis://127.0.0.1:6380/1',
      'redis://[::1]:6379',
      // node-redis reads an empty URL as none.
      '',
    ]) {
      expect(() => createRedisAtomicBlobStore(client(url))).not.toThrow()
    }
  })

  it('never echoes the URL, which carries the password', () => {
    for (const url of ['redis://default:canary-password@cache.internal:6379', 'canary-password not a url']) {
      let message = ''
      try {
        createRedisAtomicBlobStore(client(url))
      } catch (error) {
        message = (error as Error).message
      }
      expect(message).toMatch(/Redis URL/u)
      expect(message).not.toContain('canary-password')
    }
  })

  it('checks only a client that exposes its URL', () => {
    expect(() => createRedisAtomicBlobStore({ sendCommand: async () => 'OK' })).not.toThrow()
    expect(() => createRedisAtomicBlobStore(client(undefined))).not.toThrow()
  })
})
