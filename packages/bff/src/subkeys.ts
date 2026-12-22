/**
 * The keys derived from a root key, the same in every SDK-Auth host.
 * Internal: `deriveSubkey` takes any root, also the published test ones.
 * Hosts use `deriveBffKeys` of `@sdk-auth/bff/keyring`.
 */

/** Every purpose, in the order of Rust's `Purpose::ALL`. A label never changes its meaning. */
export const PURPOSES = [
  'vault',
  'bff-record/xchacha',
  'bff-record/aes-gcm',
  'bff-index',
  'network-hash',
  'redis-privacy',
  'email-otp',
  'password-seal',
  'row-tag',
  'recovery-code',
  'key-check',
  'device-cookie',
  'email-index',
  'ratelimit-subject',
  'bff-reset-code',
] as const

export type Purpose = (typeof PURPOSES)[number]

/** HKDF-SHA256 (RFC 5869), 32 bytes. */
export async function deriveSubkey(root: Uint8Array, purpose: Purpose): Promise<Uint8Array> {
  const encoder = new TextEncoder()
  // A copy: WebCrypto takes no view of a shared buffer.
  const material = Uint8Array.from(root)
  try {
    const key = await crypto.subtle.importKey('raw', material, 'HKDF', false, ['deriveBits'])
    const info = encoder.encode(`sdk-auth/v1/${purpose}`)
    const salt = encoder.encode('sdk-auth/root/v1')
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, 256))
  } finally {
    material.fill(0)
  }
}

/** `root:N`, the identifier of the keys derived from generation N (1 to 32767). */
export function isRootKeyId(id: string): boolean {
  return /^root:[1-9][0-9]{0,4}$/u.test(id) && Number(id.slice(5)) <= 32_767
}
