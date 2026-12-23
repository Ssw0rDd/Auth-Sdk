import { AsyncLocalStorage } from 'node:async_hooks'

import { SealedRecordUnreadableError } from './errors.js'
import { assertAuthFlowBindingUpdate } from './flow-binding.js'
import type {
  AuthFlowBindingTransaction,
  BrowserSessionStore,
  OAuthTransactionStore,
  PendingFlowStore,
  StoredAuthFlowBinding,
  StoredBrowserSession,
  StoredOAuthTransaction,
  StoredPendingFlow,
  StoredTrustedDevice,
  TrustedDeviceStore,
} from './index.js'
import { isRootKeyId } from './subkeys.js'

/**
 * Minimal distributed-store port. `putIfAbsent` and `getAndDelete` must be
 * atomic across all processes; implementations should also enforce expiresAt.
 */
export interface AtomicBlobStore {
  putIfAbsent(key: string, value: string, expiresAt: number): Promise<boolean>
  set(key: string, value: string, expiresAt: number): Promise<void>
  get(key: string): Promise<string | null>
  getAndDelete(key: string): Promise<string | null>
  delete(key: string): Promise<void>
  runExclusive<T>(key: string, operation: () => Promise<T>): Promise<T>
}

export interface EncryptedBffStoresOptions {
  blobs: AtomicBlobStore
  /** Deployment-specific namespace; changing it cryptographically separates records. */
  prefix: string
  activeKeyId: string
  /**
   * Active and retained 32-byte AES-256 keys, normally loaded from KMS/secret
   * storage or derived from the root key (`deriveBffKeys`, identifier `root:N`).
   */
  keys: Readonly<Record<string, Uint8Array>>
  /**
   * 32-byte HMAC key that turns record IDs (cookie values, OAuth state) into
   * storage keys, so a blob-store listing never reveals a live cookie. Keep it
   * separate from `keys`: it is not rotated with them, and changing it
   * orphans every record (browsers sign in again once).
   */
  indexKey: Uint8Array
}

export interface EncryptedBffStores {
  transactions: OAuthTransactionStore
  sessions: BrowserSessionStore
  pendingFlows: PendingFlowStore
  trustedDevices: TrustedDeviceStore
}

export interface RedisCommandClient {
  sendCommand(command: string[]): Promise<unknown>
}

/**
 * A request waits `acquireAttempts` times `acquireDelayMs`, 1.5 s by default,
 * for another one of the same browser. A refused `/flow/password` holds its
 * lease for the failure floor: raise these with a floor above 1 s.
 */
export interface RedisLeaseOptions {
  leaseTtlMs?: number
  acquireAttempts?: number
  acquireDelayMs?: number
}

type LeaseContext = {
  protectedKey: string
  leaseKey: string
  ownerValue: string
  lost: boolean
}

const ACQUIRE_LEASE_SCRIPT =
  "if redis.call('SET',KEYS[1],ARGV[1],'PX',ARGV[2],'NX') then return 1 else return 0 end"
const RENEW_LEASE_SCRIPT =
  "if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('PEXPIRE',KEYS[1],ARGV[2]) else return 0 end"
const RELEASE_LEASE_SCRIPT =
  "if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) else return 0 end"
const GUARDED_SET_SCRIPT =
  "if redis.call('GET',KEYS[1])==ARGV[1] then redis.call('SET',KEYS[2],ARGV[2],'PXAT',ARGV[3]); return 1 else return 0 end"
const GUARDED_DELETE_SCRIPT =
  "if redis.call('GET',KEYS[1])==ARGV[1] then redis.call('DEL',KEYS[2]); return 1 else return 0 end"

/**
 * Redis 7/8 adapter using server-side atomic primitives and absolute TTLs.
 *
 * When the client exposes the URL it was created with (node-redis keeps it
 * in `options.url`), that URL must be `rediss://` (TLS) unless its host is
 * `localhost`, `127.0.0.1` or `[::1]`: session and OAuth records must not
 * cross a network in plaintext. A client without a URL is not checked, so
 * its transport stays the host's responsibility.
 */
export function createRedisAtomicBlobStore(
  client: RedisCommandClient,
  leaseOptions: RedisLeaseOptions = {},
): AtomicBlobStore {
  assertRedisTransport(client)
  const leaseTtlMs = boundedInteger(leaseOptions.leaseTtlMs ?? 30_000, 15, 120_000, 'lease TTL')
  const acquireAttempts = boundedInteger(
    leaseOptions.acquireAttempts ?? 60,
    1,
    1_000,
    'lease attempts',
  )
  const acquireDelayMs = boundedInteger(
    leaseOptions.acquireDelayMs ?? 25,
    1,
    1_000,
    'lease retry delay',
  )
  const renewalIntervalMs = Math.max(5, Math.floor(leaseTtlMs / 3))
  const leaseStorage = new AsyncLocalStorage<LeaseContext>()

  const activeLease = (key: string): LeaseContext | null => {
    const context = leaseStorage.getStore()
    return context?.protectedKey === key ? context : null
  }

  return {
    async putIfAbsent(key, value, expiresAt) {
      const result = await client.sendCommand([
        'SET',
        key,
        value,
        'PXAT',
        String(expiresAt),
        'NX',
      ])
      if (result === 'OK') return true
      if (result === null) return false
      throw new Error('invalid Redis SET NX response')
    },
    async set(key, value, expiresAt) {
      const lease = activeLease(key)
      if (lease !== null) {
        assertLeaseOwned(lease)
        const result = await client.sendCommand([
          'EVAL',
          GUARDED_SET_SCRIPT,
          '2',
          lease.leaseKey,
          key,
          lease.ownerValue,
          value,
          String(expiresAt),
        ])
        if (!redisOne(result)) {
          lease.lost = true
          throw new Error('session lease lost before write')
        }
        return
      }
      const result = await client.sendCommand(['SET', key, value, 'PXAT', String(expiresAt)])
      if (result !== 'OK') throw new Error('invalid Redis SET response')
    },
    async get(key) {
      return redisOptionalString(await client.sendCommand(['GET', key]))
    },
    async getAndDelete(key) {
      return redisOptionalString(await client.sendCommand(['GETDEL', key]))
    },
    async delete(key) {
      const lease = activeLease(key)
      if (lease !== null) {
        assertLeaseOwned(lease)
        const result = await client.sendCommand([
          'EVAL',
          GUARDED_DELETE_SCRIPT,
          '2',
          lease.leaseKey,
          key,
          lease.ownerValue,
        ])
        if (!redisOne(result)) {
          lease.lost = true
          throw new Error('session lease lost before delete')
        }
        return
      }
      const result = await client.sendCommand(['DEL', key])
      if (typeof result !== 'number' && typeof result !== 'bigint') {
        throw new Error('invalid Redis DEL response')
      }
    },
    async runExclusive<T>(key: string, operation: () => Promise<T>): Promise<T> {
      const leaseKey = `${key}:lease`
      const ownerValue = randomOwner()
      let acquired = false
      for (let attempt = 0; attempt < acquireAttempts; attempt += 1) {
        const result = await client.sendCommand([
          'EVAL',
          ACQUIRE_LEASE_SCRIPT,
          '1',
          leaseKey,
          ownerValue,
          String(leaseTtlMs),
        ])
        if (redisOne(result)) {
          acquired = true
          break
        }
        if (result !== 0 && result !== 0n) throw new Error('invalid Redis lease response')
        await delay(acquireDelayMs)
      }
      if (!acquired) throw new Error('session lease unavailable')
      const context: LeaseContext = {
        protectedKey: key,
        leaseKey,
        ownerValue,
        lost: false,
      }
      let stopped = false
      let renewalInFlight = Promise.resolve()
      const renewal = setInterval(() => {
        renewalInFlight = renewalInFlight.then(async () => {
          if (stopped || context.lost) return
          try {
            const renewed = await client.sendCommand([
              'EVAL',
              RENEW_LEASE_SCRIPT,
              '1',
              leaseKey,
              context.ownerValue,
              String(leaseTtlMs),
            ])
            if (!redisOne(renewed)) context.lost = true
          } catch {
            context.lost = true
          }
        })
      }, renewalIntervalMs)
      renewal.unref()
      let completed = false
      try {
        const value = await leaseStorage.run(context, operation)
        assertLeaseOwned(context)
        completed = true
        return value
      } finally {
        stopped = true
        clearInterval(renewal)
        await renewalInFlight
        const released = await client.sendCommand([
          'EVAL',
          RELEASE_LEASE_SCRIPT,
          '1',
          leaseKey,
          context.ownerValue,
        ])
        if (completed && !redisOne(released)) throw new Error('session lease lost before release')
      }
    },
  }
}

function assertRedisTransport(client: RedisCommandClient): void {
  const url = (client as { options?: { url?: unknown } | null }).options?.url
  // node-redis reads an empty URL as none.
  if (typeof url !== 'string' || url === '') return
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    // Never echo the URL: it usually carries the Redis password.
    throw new Error('invalid Redis URL')
  }
  // `redis:` is not a special scheme, so the parser keeps the host's case.
  const host = parsed.hostname.toLowerCase().replace(/\.$/u, '')
  if (
    parsed.protocol !== 'rediss:' &&
    host !== 'localhost' &&
    host !== '127.0.0.1' &&
    host !== '[::1]'
  ) {
    throw new Error('Redis URL must use rediss:// (TLS) unless the host is loopback')
  }
}

function assertLeaseOwned(context: LeaseContext): void {
  if (context.lost) throw new Error('session lease lost')
}

function redisOne(value: unknown): boolean {
  return value === 1 || value === 1n
}

function boundedInteger(
  value: number,
  minimum: number,
  maximum: number,
  name: string,
): number {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`invalid ${name}`)
  }
  return value
}

interface Envelope {
  version: 1
  keyId: string
  iv: string
  ciphertext: string
}

const IDENTIFIER = /^[A-Za-z0-9_-]{1,128}$/u
const isKeyId = (id: string): boolean => IDENTIFIER.test(id) || isRootKeyId(id)

/**
 * Creates AEAD-sealed stores. AES-GCM authenticates the deployment prefix,
 * record type, record key and envelope version as associated data.
 */
export function createEncryptedBffStores(options: EncryptedBffStoresOptions): EncryptedBffStores {
  if (!IDENTIFIER.test(options.prefix) || !isKeyId(options.activeKeyId)) {
    throw new Error('invalid encrypted store identifier')
  }
  const rawKeys = new Map<string, Uint8Array>()
  for (const [keyId, material] of Object.entries(options.keys)) {
    if (!isKeyId(keyId) || material.byteLength !== 32) {
      throw new Error('invalid encrypted store key')
    }
    rawKeys.set(keyId, Uint8Array.from(material))
  }
  if (!rawKeys.has(options.activeKeyId)) throw new Error('active encrypted store key is missing')
  if (!(options.indexKey instanceof Uint8Array) || options.indexKey.byteLength !== 32) {
    throw new Error('invalid encrypted store index key')
  }
  for (const material of rawKeys.values()) {
    if (sameBytes(material, options.indexKey)) {
      throw new Error('index key must differ from every encryption key')
    }
  }
  const vault = new AesGcmVault(
    options.prefix,
    options.activeKeyId,
    rawKeys,
    Uint8Array.from(options.indexKey),
  )

  const transactions = new EncryptedCollection<StoredOAuthTransaction>(
    options.blobs,
    vault,
    'oauth',
  )
  const sessions = new EncryptedCollection<StoredBrowserSession>(options.blobs, vault, 'session')
  const pending = new EncryptedCollection<StoredPendingFlow>(options.blobs, vault, 'pending')
  const trustedDevices = new EncryptedCollection<StoredTrustedDevice>(
    options.blobs,
    vault,
    'trusted-device',
  )

  const stores: EncryptedBffStores = {
    transactions: {
      async put(state, value) {
        if (!(await transactions.putIfAbsent(state, value))) throw new Error('OAuth state collision')
      },
      take: (state) => transactions.runExclusive(state, async () => {
        const value = await transactions.get(state)
        if (value === null) return null
        await transactions.delete(state)
        return value
      }),
      claim: (state, binding, provider) => transactions.runExclusive(state, async () => {
        const value = await matchingOAuthTransaction(transactions, state, binding, provider)
        if (value === null) return null
        await transactions.delete(state)
        return value
      }),
      settle: (state, binding, provider, operation) => transactions.runExclusive(state, async () => {
        const value = await matchingOAuthTransaction(transactions, state, binding, provider)
        if (value === null) return null
        const result = await operation(value)
        await transactions.delete(state)
        return result
      }),
    },
    sessions: {
      put: (id, value) => sessions.set(id, value),
      get: (id) => sessions.get(id),
      delete: (id) => sessions.delete(id),
      runExclusive: (id, operation) => sessions.runExclusive(id, operation),
    },
    pendingFlows: {
      async put(id, value) {
        if (!(await pending.putIfAbsent(id, value))) throw new Error('pending flow collision')
      },
      get: (id) => pending.get(id),
      delete: (id) => pending.delete(id),
      runExclusive: (id, operation) => pending.runExclusive(id, operation),
      runAuthFlowExclusive: (id, operation) => pending.runExclusive(id, async () => {
        let active = true
        const getBinding = async (): Promise<StoredAuthFlowBinding | null> => {
          if (!active) throw new Error('auth flow transaction closed')
          const value = await pending.get(id)
          if (value !== null && value.kind !== 'auth_flow_binding') {
            throw new Error('invalid auth flow binding')
          }
          return value
        }
        const transaction: AuthFlowBindingTransaction = {
          get: getBinding,
          save: async (next) => {
            const current = await getBinding()
            assertAuthFlowBindingUpdate(current, next)
            await pending.set(id, next)
          },
          delete: async () => {
            if (await getBinding() !== null) await pending.delete(id)
          },
        }
        try {
          return await operation(transaction)
        } finally {
          active = false
        }
      }),
    },
    trustedDevices: {
      put: (id, value) => trustedDevices.set(id, value),
      // A device whose record no longer opens (its key was removed) is a device not
      // remembered: the person gives the second factor again. An error here would
      // refuse every sign-in from that browser for as long as the cookie lasts.
      get: (id) => trustedDevices.get(id).catch((error: unknown) => {
        if (error instanceof SealedRecordUnreadableError) return null
        throw error
      }),
      delete: (id) => trustedDevices.delete(id),
      runExclusive: (id, operation) => trustedDevices.runExclusive(id, operation),
    },
  }
  // Lets consumers such as createPasswordResetCode refuse plaintext stores.
  for (const store of Object.values(stores)) {
    Object.defineProperty(store, SEALED_STORE, { value: true })
  }
  return stores
}

const SEALED_STORE = Symbol.for('@sdk-auth/bff.sealed-store')

class EncryptedCollection<T extends { expiresAt: number }> {
  readonly #blobs: AtomicBlobStore
  readonly #vault: AesGcmVault
  readonly #kind: string

  constructor(blobs: AtomicBlobStore, vault: AesGcmVault, kind: string) {
    this.#blobs = blobs
    this.#vault = vault
    this.#kind = kind
  }

  async putIfAbsent(id: string, value: T): Promise<boolean> {
    validateRecord(id, value.expiresAt)
    return this.#blobs.putIfAbsent(
      await this.#key(id),
      await this.#vault.seal(this.#kind, id, value),
      value.expiresAt,
    )
  }

  async set(id: string, value: T): Promise<void> {
    validateRecord(id, value.expiresAt)
    await this.#blobs.set(
      await this.#key(id),
      await this.#vault.seal(this.#kind, id, value),
      value.expiresAt,
    )
  }

  async get(id: string): Promise<T | null> {
    validateRecordId(id)
    const sealed = await this.#blobs.get(await this.#key(id))
    if (sealed === null) return null
    const value = await this.#vault.open<T>(this.#kind, id, sealed)
    if (!validExpiry(value)) {
      await this.#blobs.delete(await this.#key(id))
      return null
    }
    return value
  }

  async take(id: string): Promise<T | null> {
    validateRecordId(id)
    const sealed = await this.#blobs.getAndDelete(await this.#key(id))
    if (sealed === null) return null
    const value = await this.#vault.open<T>(this.#kind, id, sealed)
    return validExpiry(value) ? value : null
  }

  async delete(id: string): Promise<void> {
    validateRecordId(id)
    await this.#blobs.delete(await this.#key(id))
  }

  async runExclusive<R>(id: string, operation: () => Promise<R>): Promise<R> {
    validateRecordId(id)
    return this.#blobs.runExclusive(await this.#key(id), operation)
  }

  #key(id: string): Promise<string> {
    return this.#vault.storageKey(this.#kind, id)
  }
}

class AesGcmVault {
  readonly #prefix: string
  readonly #activeKeyId: string
  readonly #keys = new Map<string, Promise<CryptoKey>>()
  readonly #indexKey: Promise<CryptoKey>

  constructor(
    prefix: string,
    activeKeyId: string,
    keys: ReadonlyMap<string, Uint8Array>,
    indexKey: Uint8Array,
  ) {
    this.#prefix = prefix
    this.#activeKeyId = activeKeyId
    this.#indexKey = crypto.subtle.importKey(
      'raw',
      ownedBuffer(indexKey),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    )
    for (const [keyId, material] of keys) {
      this.#keys.set(
        keyId,
        crypto.subtle.importKey('raw', ownedBuffer(material), { name: 'AES-GCM' }, false, [
          'encrypt',
          'decrypt',
        ]),
      )
    }
  }

  /** `prefix:kind:HMAC(indexKey, prefix:kind:id)`; the raw ID never reaches the blob store. */
  async storageKey(kind: string, id: string): Promise<string> {
    const label = new TextEncoder().encode(`${this.#prefix}:${kind}:${id}`)
    const tag = await crypto.subtle.sign('HMAC', await this.#indexKey, ownedBuffer(label))
    return `${this.#prefix}:${kind}:${base64Url(new Uint8Array(tag))}`
  }

  async seal(kind: string, id: string, value: unknown): Promise<string> {
    const key = await this.#requiredKey(this.#activeKeyId)
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const plaintext = new TextEncoder().encode(JSON.stringify(value))
    const ciphertext = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: ownedBuffer(iv),
        additionalData: ownedBuffer(this.#aad(kind, id)),
      },
      key,
      ownedBuffer(plaintext),
    )
    const envelope: Envelope = {
      version: 1,
      keyId: this.#activeKeyId,
      iv: base64Url(iv),
      ciphertext: base64Url(new Uint8Array(ciphertext)),
    }
    return JSON.stringify(envelope)
  }

  async open<T>(kind: string, id: string, sealed: string): Promise<T> {
    try {
      const parsed: unknown = JSON.parse(sealed)
      if (!isEnvelope(parsed)) throw new Error('invalid envelope')
      const key = await this.#requiredKey(parsed.keyId)
      const plaintext = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: ownedBuffer(fromBase64Url(parsed.iv)),
          additionalData: ownedBuffer(this.#aad(kind, id)),
        },
        key,
        ownedBuffer(fromBase64Url(parsed.ciphertext)),
      )
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext)) as T
    } catch {
      // Tipado de propósito: quem chama precisa distinguir "registro ilegível"
      // (permanente, encerra a sessão) de "store indisponível" (transitório,
      // vira 503). Ver SealedRecordUnreadableError em ./index.
      throw new SealedRecordUnreadableError()
    }
  }

  #aad(kind: string, id: string): Uint8Array {
    return new TextEncoder().encode(`${this.#prefix}:${kind}:${id}:v1`)
  }

  async #requiredKey(keyId: string): Promise<CryptoKey> {
    const key = this.#keys.get(keyId)
    if (key === undefined) throw new Error('encrypted store key unavailable')
    return key
  }
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false
  let difference = 0
  for (let index = 0; index < left.byteLength; index += 1) difference |= left[index]! ^ right[index]!
  return difference === 0
}

function validateRecord(id: string, expiresAt: number): void {
  validateRecordId(id)
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now()) {
    throw new Error('invalid encrypted store expiry')
  }
}

function validateRecordId(id: string): void {
  if (!/^[A-Za-z0-9_-]{1,512}$/u.test(id)) throw new Error('invalid encrypted store record id')
}

function validExpiry(value: unknown): value is { expiresAt: number } {
  return (
    value !== null &&
    typeof value === 'object' &&
    Number.isSafeInteger((value as { expiresAt?: unknown }).expiresAt) &&
    Number((value as { expiresAt: number }).expiresAt) > Date.now()
  )
}

function isEnvelope(value: unknown): value is Envelope {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const envelope = value as Partial<Envelope>
  return (
    envelope.version === 1 &&
    typeof envelope.keyId === 'string' &&
    isKeyId(envelope.keyId) &&
    typeof envelope.iv === 'string' &&
    typeof envelope.ciphertext === 'string'
  )
}

function base64Url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

function fromBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/u.test(value) || value.length > 1_000_000) throw new Error('invalid base64')
  const padding = '='.repeat((4 - (value.length % 4)) % 4)
  const binary = atob(value.replaceAll('-', '+').replaceAll('_', '/') + padding)
  return Uint8Array.from(binary, (character) => character.charCodeAt(0))
}

function ownedBuffer(bytes: Uint8Array): ArrayBuffer {
  const result = new ArrayBuffer(bytes.byteLength)
  new Uint8Array(result).set(bytes)
  return result
}

function redisOptionalString(value: unknown): string | null {
  if (value === null || typeof value === 'string') return value
  if (value instanceof Uint8Array) return new TextDecoder('utf-8', { fatal: true }).decode(value)
  throw new Error('invalid Redis string response')
}

function randomOwner(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  return base64Url(bytes)
}

async function matchingOAuthTransaction(
  transactions: EncryptedCollection<StoredOAuthTransaction>,
  state: string,
  binding: string,
  provider: string,
): Promise<StoredOAuthTransaction | null> {
  const value = await transactions.get(state)
  if (
    value === null ||
    value.provider !== provider ||
    value.transaction.state !== state ||
    value.expiresAt <= Date.now() ||
    !constantTimeTextEqual(value.binding, binding)
  ) return null
  return value
}

function constantTimeTextEqual(left: string, right: string): boolean {
  const leftBytes = new TextEncoder().encode(left)
  const rightBytes = new TextEncoder().encode(right)
  const size = Math.max(leftBytes.length, rightBytes.length)
  let difference = leftBytes.length ^ rightBytes.length
  for (let index = 0; index < size; index += 1) {
    difference |= (leftBytes[index] ?? 0) ^ (rightBytes[index] ?? 0)
  }
  return difference === 0
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds))
}
