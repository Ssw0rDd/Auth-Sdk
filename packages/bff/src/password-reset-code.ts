import { dispatchDelivery, type DeliveryErrorHandler } from './delivery.js'
import type { DeviceMetadata, PendingFlowStore } from './index.js'

const SELECTOR = /^[A-Za-z0-9_-]{32,512}$/u
const CODE = /^\d{8}$/u
const MAX_ATTEMPTS = 5
const TTL_MS = 10 * 60 * 1000
/** Set by `createEncryptedBffStores` on stores that seal records at rest. */
const SEALED_STORE = Symbol.for('@sdk-auth/bff.sealed-store')

export interface PasswordResetCodeOptions {
  /**
   * Holds the pending code and the reset token it redeems. Must be a sealed
   * store from `createEncryptedBffStores`, unless `allowUnsealedStore` is set.
   */
  store: PendingFlowStore
  /**
   * 32-byte HMAC key for the stored code digest. With a plain hash, anyone
   * who reads the store recovers the eight-digit code by trying all 10^8
   * values; the key makes the digest useless without it.
   */
  indexKey: Uint8Array
  issue(email: string): Promise<{ email: string; token: string; expiresAt: string } | null>
  /** Runs in the background; the request answers before it finishes. */
  deliver(payload: { email: string; code: string; expiresAt: string }): Promise<void>
  /** `device` carries the network the backend's per-network reset limit needs; pass it on to the reset. */
  complete(token: string, password: string, device?: DeviceMetadata): Promise<void>
  /**
   * The realm's password rules, with no token or account state. When set, the
   * BFF runs it on every completion before the selector or code is looked at,
   * so a wrong code and a right one get the same answer for the same password.
   */
  checkPassword?(request: { newPassword: string }): Promise<void>
  /** Receives background delivery failures. Defaults to a generic `console.error`. */
  onDeliveryError?: DeliveryErrorHandler
  /** Accepts a store that keeps records in plaintext. Tests and loopback development only. */
  allowUnsealedStore?: boolean
  now?: () => number
}

function generateCode(): string {
  const limit = Math.floor(0x100000000 / 100000000) * 100000000
  const value = new Uint32Array(1)
  do crypto.getRandomValues(value); while (value[0]! >= limit)
  return String(value[0]! % 100000000).padStart(8, '0')
}

function sameDigest(left: string, right: string): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  for (let i = 0; i < left.length; i++) difference |= left.charCodeAt(i) ^ right.charCodeAt(i)
  return difference === 0
}

export function createPasswordResetCode(options: PasswordResetCodeOptions) {
  if (!(options.indexKey instanceof Uint8Array) || options.indexKey.byteLength !== 32) {
    throw new Error('password reset code requires a 32-byte indexKey')
  }
  const sealed = (options.store as unknown as Record<symbol, unknown>)[SEALED_STORE] === true
  if (!sealed && options.allowUnsealedStore !== true) {
    throw new Error('password reset code requires a sealed store (createEncryptedBffStores)')
  }
  const material = new Uint8Array(32)
  material.set(options.indexKey)
  const hmacKey = crypto.subtle.importKey('raw', material, { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ])
  const digest = async (selector: string, code: string): Promise<string> => {
    const bytes = new TextEncoder().encode(`password-reset-code:${selector}:${code}`)
    const tag = await crypto.subtle.sign('HMAC', await hmacKey, bytes)
    return Array.from(new Uint8Array(tag), (byte) => byte.toString(16).padStart(2, '0')).join('')
  }
  const now = options.now ?? Date.now
  return {
    ...(options.checkPassword === undefined ? {} : { checkPassword: (request: { newPassword: string }) => options.checkPassword!(request) }),
    async request(selector: string, email: string): Promise<void> {
      if (!SELECTOR.test(selector)) throw new Error('invalid selector')
      const challenge = await options.issue(email)
      const code = generateCode()
      const maxExpiry = now() + TTL_MS
      const expiry = challenge === null ? maxExpiry : Math.min(maxExpiry, Date.parse(challenge.expiresAt))
      if (!Number.isFinite(expiry) || expiry <= now()) throw new Error('invalid challenge expiry')
      await options.store.put(selector, {
        kind: 'password_reset_code', codeDigest: await digest(selector, code),
        resetToken: challenge?.token ?? null, attempts: 0, expiresAt: expiry,
      })
      if (challenge !== null) {
        const payload = { email: challenge.email, code, expiresAt: new Date(expiry).toISOString() }
        dispatchDelivery(
          'password_reset_code',
          () => options.deliver(payload),
          options.onDeliveryError,
          // Neutralise, never delete: a missing record would answer a wrong
          // code with one store read where an address without an account costs
          // the same three as a live code, and that difference tells them apart.
          () => options.store.runExclusive(selector, async () => {
            const record = await options.store.get(selector)
            if (record?.kind === 'password_reset_code') {
              await options.store.delete(selector)
              await options.store.put(selector, { ...record, resetToken: null })
            }
          }),
        )
      }
    },
    async complete(selector: string, code: string, password: string, device?: DeviceMetadata): Promise<boolean> {
      if (!SELECTOR.test(selector) || !CODE.test(code) || password.length < 1 || password.length > 4096) return false
      return options.store.runExclusive(selector, async () => {
        const record = await options.store.get(selector)
        if (record === null || record.kind !== 'password_reset_code' || record.expiresAt <= now()) return false
        // A neutralised record (the delivery failed) has no token to redeem: the
        // right code counts as a wrong one, with the same store operations.
        const token = record.resetToken
        const matches = sameDigest(record.codeDigest, await digest(selector, code))
        if (!matches || token === null) {
          await options.store.delete(selector)
          if (record.attempts + 1 < MAX_ATTEMPTS) {
            await options.store.put(selector, { ...record, attempts: record.attempts + 1 })
          }
          return false
        }
        await options.complete(token, password, device)
        await options.store.delete(selector)
        return true
      })
    },
  }
}
