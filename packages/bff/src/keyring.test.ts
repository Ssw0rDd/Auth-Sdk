import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

import { networkHash } from './index.js'
import { PURPOSES, deriveBffKeys } from './keyring.js'
import { createEncryptedBffStores, type AtomicBlobStore } from './stores.js'
import { deriveSubkey, isRootKeyId } from './subkeys.js'

interface Vectors {
  roots: { r1: string; r2: string }
  purposes: Array<{ label: string; r1: string; r2: string }>
}
const vectors = JSON.parse(
  readFileSync(new URL('../../../security/vectors/hkdf-v1.json', import.meta.url), 'utf8'),
) as Vectors
const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'))
const hex = (value: Uint8Array | undefined) => Buffer.from(value ?? []).toString('hex')
const ROOT = new Uint8Array(32).fill(0x42)

describe('root key derivation', () => {
  it('has the purposes and the subkeys of the shared vectors', async () => {
    expect(PURPOSES).toEqual(vectors.purposes.map(({ label }) => label))
    for (const [index, purpose] of PURPOSES.entries()) {
      for (const name of ['r1', 'r2'] as const) {
        const subkey = await deriveSubkey(bytes(vectors.roots[name]), purpose)
        expect(hex(subkey), `${purpose} ${name}`).toBe(vectors.purposes[index]?.[name])
      }
    }
  })

  it('hashes a network as the Rust server does', async () => {
    const key = await deriveSubkey(bytes(vectors.roots.r1), 'network-hash')
    const v4 = 'veeDZ0b95Rw3oHkwpP48eO9Cutc6O3uf9o4w17KGb4U'
    const v6 = 'xRPh3cvzlUcsQ9H3XiDc3AOdjtyT2V38jKd-Mg8-8ig'
    for (const [address, expected] of [
      ['203.0.113.7', v4],
      ['::ffff:203.0.113.7', v4],
      ['2001:db8:1:2:3:4:5:6', v6],
      ['2001:db8:1:2:ffff::1', v6],
      ['2001:db8:1:3::1', 'sBmQHUU8FliYxoI4NAd8ldaJmu60WbkGQKMDE4t8sh8'],
    ] as const) {
      expect(await networkHash(address, key), address).toBe(expected)
    }
  })

  it('gives each BFF key the subkey of its purpose and leaves the root alone', async () => {
    const root = Uint8Array.from(ROOT)
    const keys = await deriveBffKeys(root, 7)
    expect(root).toEqual(ROOT)
    expect(keys.activeKeyId).toBe('root:7')
    expect(Object.keys(keys.recordKeys)).toEqual(['root:7'])
    expect(keys.recordKeys['root:7']).toEqual(await deriveSubkey(ROOT, 'bff-record/aes-gcm'))
    expect(keys.indexKey).toEqual(await deriveSubkey(ROOT, 'bff-index'))
    expect(keys.networkHashKey).toEqual(await deriveSubkey(ROOT, 'network-hash'))
    expect(keys.resetCodeKey).toEqual(await deriveSubkey(ROOT, 'bff-reset-code'))
  })

  it('refuses a root nobody should use, without quoting it', async () => {
    for (const [root, message] of [
      [new Uint8Array(32), 'a root key must not be all zeros'],
      [bytes(vectors.roots.r1), 'the published test root keys are refused outside tests'],
      [bytes(vectors.roots.r2), 'the published test root keys are refused outside tests'],
      [new Uint8Array(31).fill(7), 'a root key must contain exactly 32 bytes'],
      ['a'.repeat(32) as unknown as Uint8Array, 'a root key must contain exactly 32 bytes'],
    ] as const) {
      await expect(deriveBffKeys(root, 1)).rejects.toThrow(new Error(message))
    }
    for (const generation of [0, -1, 1.5, 32_768, Number.NaN, '1 ' as unknown as number]) {
      await expect(deriveBffKeys(ROOT, generation)).rejects.toThrow('a root key generation is 1 to 32767')
    }
  })
})

describe('root key identifiers', () => {
  const refused = ['root:0', 'root:32768', 'root:99999', 'root:01', 'root:', 'root:1 ', 'root:1\n', 'root:١', 'ROOT:1', 'root:-1', 'other:1']

  it('are canonical', () => {
    for (const id of ['root:1', 'root:10', 'root:32767']) expect(isRootKeyId(id), id).toBe(true)
    for (const id of [...refused, 'root', 'k1']) expect(isRootKeyId(id), id).toBe(false)
  })

  it('name the keys of the encrypted stores, never their prefix', async () => {
    const values = new Map<string, string>()
    const blobs = {
      set: async (key: string, value: string) => { values.set(key, value) },
      get: async (key: string) => values.get(key) ?? null,
      delete: async (key: string) => { values.delete(key) },
    } as unknown as AtomicBlobStore
    const legacy = { 'bff-v1': new Uint8Array(32).fill(1) }
    const indexKey = new Uint8Array(32).fill(2)
    const root = await deriveBffKeys(ROOT, 32_767)
    const session = {
      backend: {
        accessToken: 'access', refreshToken: 'refresh',
        expiresAt: '2099-01-01T00:00:00Z', sessionExpiresAt: '2099-02-01T00:00:00Z',
      },
      expiresAt: Date.now() + 60_000,
    }
    const before = createEncryptedBffStores({ blobs, prefix: 'p', activeKeyId: 'bff-v1', keys: legacy, indexKey })
    const after = createEncryptedBffStores({
      blobs, prefix: 'p', activeKeyId: root.activeKeyId, keys: { ...legacy, ...root.recordKeys }, indexKey,
    })
    const [old, fresh] = ['a'.repeat(43), 'b'.repeat(43)]
    await before.sessions.put(old, session)
    await after.sessions.put(fresh, session)
    // The adoption keeps the sessions there are, and seals new ones with the root.
    expect(await after.sessions.get(old)).toEqual(session)
    expect(await after.sessions.get(fresh)).toEqual(session)
    expect([...values.values()].map((value) => (JSON.parse(value) as { keyId: string }).keyId)).toEqual(['bff-v1', 'root:32767'])
    await expect(before.sessions.get(fresh)).rejects.toThrow('sealed record could not be opened')

    const material = new Uint8Array(32).fill(3)
    for (const id of refused) {
      expect(() => createEncryptedBffStores({ blobs, prefix: 'p', activeKeyId: id, keys: { [id]: material }, indexKey }), id).toThrow('invalid encrypted store')
      expect(() => createEncryptedBffStores({ blobs, prefix: 'p', activeKeyId: 'k', keys: { k: material, [id]: legacy['bff-v1'] }, indexKey }), id).toThrow('invalid encrypted store key')
    }
    expect(() => createEncryptedBffStores({ blobs, prefix: 'root:1', activeKeyId: 'k', keys: { k: material }, indexKey })).toThrow('invalid encrypted store identifier')
  })
})
