import { deriveSubkey, isRootKeyId } from './subkeys.js'

export { PURPOSES, type Purpose } from './subkeys.js'

/** The BFF keys of one generation of the root key. */
export interface BffKeys {
  /** `root:N`: `activeKeyId` of `createEncryptedBffStores`. */
  activeKeyId: string
  /** The record key under its identifier. While a root is rotated, spread those of every generation into `keys`. */
  recordKeys: Record<string, Uint8Array>
  /** `indexKey` of `createEncryptedBffStores`. */
  indexKey: Uint8Array
  /** The key of `networkHash`. */
  networkHashKey: Uint8Array
  /** `indexKey` of `createPasswordResetCode`. */
  resetCodeKey: Uint8Array
}

/**
 * Derives the BFF keys from one root key, as `createSdkAuthFromEnv` does: for
 * a host that builds its stores itself, also where `node:` modules do not
 * exist. Call it once at start, never per request, and fill `root` with zeros
 * when nothing else needs it.
 *
 * `generation` is 1 to 32767 and goes up by one with each new root.
 */
export async function deriveBffKeys(root: Uint8Array, generation: number): Promise<BffKeys> {
  const activeKeyId = `root:${generation}`
  if (!isRootKeyId(activeKeyId)) throw new Error('a root key generation is 1 to 32767')
  if (!(root instanceof Uint8Array) || root.byteLength !== 32) {
    throw new Error('a root key must contain exactly 32 bytes')
  }
  if (root.every((byte) => byte === 0)) throw new Error('a root key must not be all zeros')
  // Anyone can derive every key of a deployment that uses one of these.
  if (root.every((byte, index) => byte === index) || root.every((byte) => byte === 0xff)) {
    throw new Error('the published test root keys are refused outside tests')
  }
  const [recordKey, indexKey, networkHashKey, resetCodeKey] = await Promise.all([
    deriveSubkey(root, 'bff-record/aes-gcm'),
    deriveSubkey(root, 'bff-index'),
    deriveSubkey(root, 'network-hash'),
    deriveSubkey(root, 'bff-reset-code'),
  ])
  return { activeKeyId, recordKeys: { [activeKeyId]: recordKey }, indexKey, networkHashKey, resetCodeKey }
}
