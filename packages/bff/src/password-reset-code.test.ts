import { describe, expect, it, vi } from 'vitest'
import { MemoryPendingFlowStore } from './index.js'
import { createPasswordResetCode } from './password-reset-code.js'

const selector = 'a'.repeat(43)
const indexKey = new Uint8Array(32).fill(5)

function fixture(found = true) {
  const store = new MemoryPendingFlowStore()
  let sent = ''
  const complete = vi.fn(async () => {})
  const service = createPasswordResetCode({
    store, indexKey, allowUnsealedStore: true,
    issue: async () => found ? { email: 'user@example.test', token: 'secret-token',
      expiresAt: new Date(Date.now() + 600_000).toISOString() } : null,
    deliver: async ({ code }) => { sent = code },
    complete,
  })
  return { service, store, complete, code: () => sent }
}

describe('password reset code', () => {
  it('redeems once and does not expose the reset token in the code', async () => {
    const f = fixture()
    await f.service.request(selector, 'user@example.test')
    expect(f.code()).toMatch(/^\d{8}$/u)
    expect(await f.service.complete(selector, f.code(), 'new-password')).toBe(true)
    expect(await f.service.complete(selector, f.code(), 'new-password')).toBe(false)
    expect(f.complete).toHaveBeenCalledOnce()
  })

  it('hands the device to the reset, and nothing when the request had none', async () => {
    const f = fixture()
    const device = { networkHash: 'n'.repeat(24) }
    await f.service.request(selector, 'user@example.test')
    expect(await f.service.complete(selector, f.code(), 'new-password', device)).toBe(true)
    await f.service.request(selector, 'user@example.test')
    expect(await f.service.complete(selector, f.code(), 'new-password')).toBe(true)
    expect(f.complete.mock.calls).toEqual([['secret-token', 'new-password', device], ['secret-token', 'new-password', undefined]])
  })

  it('limits guesses and rejects a code after five failed attempts', async () => {
    const f = fixture()
    await f.service.request(selector, 'user@example.test')
    const wrong = f.code() === '00000000' ? '00000001' : '00000000'
    for (let i = 0; i < 5; i++) expect(await f.service.complete(selector, wrong, 'password')).toBe(false)
    expect(await f.service.complete(selector, f.code(), 'password')).toBe(false)
    expect(f.complete).not.toHaveBeenCalled()
  })

  it('permits retry after the password backend rejects a password', async () => {
    const f = fixture()
    await f.service.request(selector, 'user@example.test')
    f.complete.mockRejectedValueOnce(new Error('password rejected'))
    await expect(f.service.complete(selector, f.code(), 'bad-password')).rejects.toThrow()
    expect(await f.service.complete(selector, f.code(), 'valid-password')).toBe(true)
    expect(await f.service.complete(selector, f.code(), 'valid-password')).toBe(false)
  })

  it('serializes concurrent redemption and handles unknown accounts', async () => {
    const f = fixture()
    await f.service.request(selector, 'user@example.test')
    const results = await Promise.all([
      f.service.complete(selector, f.code(), 'password'),
      f.service.complete(selector, f.code(), 'password'),
    ])
    expect(results.filter(Boolean)).toHaveLength(1)
    expect(f.complete).toHaveBeenCalledOnce()
    const unknown = fixture(false)
    await unknown.service.request(selector, 'unknown@example.test')
    expect(unknown.code()).toBe('')
    expect(await unknown.service.complete(selector, '00000000', 'password')).toBe(false)
  })

  it('rejects expired codes and codes submitted with a different selector', async () => {
    const store = new MemoryPendingFlowStore()
    let clock = Date.now()
    let code = ''
    const complete = vi.fn(async () => {})
    const service = createPasswordResetCode({
      store, indexKey, allowUnsealedStore: true, now: () => clock,
      issue: async () => ({ email: 'user@example.test', token: 'secret-token',
        expiresAt: new Date(clock + 1000).toISOString() }),
      deliver: async (payload) => { code = payload.code }, complete,
    })
    await service.request(selector, 'user@example.test')
    expect(await service.complete('b'.repeat(43), code, 'password')).toBe(false)
    clock += 1001
    expect(await service.complete(selector, code, 'password')).toBe(false)
    expect(complete).not.toHaveBeenCalled()
  })

  it('neutralises the challenge and reports when background delivery fails', async () => {
    const store = new MemoryPendingFlowStore()
    const onDeliveryError = vi.fn()
    const service = createPasswordResetCode({
      store, indexKey, allowUnsealedStore: true, onDeliveryError,
      issue: async () => ({ email: 'user@example.test', token: 'secret-token',
        expiresAt: new Date(Date.now() + 60_000).toISOString() }),
      deliver: async () => { throw new Error('delivery failed') },
      complete: async () => {},
    })
    await service.request(selector, 'user@example.test')
    await vi.waitFor(() => expect(onDeliveryError).toHaveBeenCalledOnce())
    expect(onDeliveryError).toHaveBeenCalledWith(expect.any(Error), { kind: 'password_reset_code' })
    // Kept, not deleted: see the store-operation test below.
    await vi.waitFor(async () => expect((await store.get(selector))?.kind).toBe('password_reset_code'))
    const record = await store.get(selector)
    expect(record).toMatchObject({ kind: 'password_reset_code', resetToken: null, attempts: 0 })
  })

  it('does the same store work for a live code, a failed delivery and an address without an account', async () => {
    /** Counts the store calls a `complete` makes, after setup. */
    class Counting extends MemoryPendingFlowStore {
      calls: string[] = []
      override async get(key: string) { this.calls.push('get'); return super.get(key) }
      override async put(key: string, value: Parameters<MemoryPendingFlowStore['put']>[1]) { this.calls.push('put'); return super.put(key, value) }
      override async delete(key: string) { this.calls.push('delete'); return super.delete(key) }
    }
    const build = (kind: 'live' | 'failed' | 'ghost') => {
      const store = new Counting()
      const onDeliveryError = vi.fn()
      let sent = ''
      const complete = vi.fn(async () => {})
      const service = createPasswordResetCode({
        store, indexKey, allowUnsealedStore: true, onDeliveryError,
        issue: async () => kind === 'ghost' ? null : { email: 'user@example.test', token: 'secret-token',
          expiresAt: new Date(Date.now() + 600_000).toISOString() },
        deliver: async ({ code }) => { sent = code; if (kind === 'failed') throw new Error('delivery failed') },
        complete,
      })
      return { store, service, complete, onDeliveryError, code: () => sent }
    }
    const operations = async (kind: 'live' | 'failed' | 'ghost', guess: 'wrong' | 'right') => {
      const f = build(kind)
      await f.service.request(selector, 'user@example.test')
      if (kind === 'failed') await vi.waitFor(() => expect(f.onDeliveryError).toHaveBeenCalledOnce())
      // Let the neutralising cleanup finish before the count starts.
      await new Promise((resolve) => setTimeout(resolve, 20))
      const code = guess === 'right' && kind !== 'ghost' ? f.code() : (f.code() === '00000000' ? '00000001' : '00000000')
      f.store.calls.length = 0
      expect(await f.service.complete(selector, code, 'password')).toBe(guess === 'right' && kind === 'live')
      return { calls: [...f.store.calls], redeemed: f.complete.mock.calls.length }
    }

    const live = await operations('live', 'wrong')
    const failed = await operations('failed', 'wrong')
    const ghost = await operations('ghost', 'wrong')
    expect(live.calls).toEqual(['get', 'delete', 'put'])
    expect(failed.calls).toEqual(live.calls)
    expect(ghost.calls).toEqual(live.calls)

    // The right code on a neutralised record is not redeemed, and looks like a wrong one.
    const rightOnFailed = await operations('failed', 'right')
    expect(rightOnFailed.calls).toEqual(live.calls)
    expect(rightOnFailed.redeemed).toBe(0)
  })

  it('answers before a slow delivery finishes', async () => {
    const store = new MemoryPendingFlowStore()
    let release = () => {}
    const delivered = new Promise<void>((resolve) => { release = resolve })
    const service = createPasswordResetCode({
      store, indexKey, allowUnsealedStore: true,
      issue: async () => ({ email: 'user@example.test', token: 'secret-token',
        expiresAt: new Date(Date.now() + 60_000).toISOString() }),
      deliver: () => delivered,
      complete: async () => {},
    })
    await service.request(selector, 'user@example.test')
    expect(await store.get(selector)).not.toBeNull()
    release()
  })

  it('stores a keyed digest that a plain hash of all codes cannot match', async () => {
    const f = fixture()
    await f.service.request(selector, 'user@example.test')
    const record = await f.store.get(selector)
    if (record?.kind !== 'password_reset_code') throw new Error('missing record')
    const plain = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${selector}:${f.code()}`))
    const plainHex = Array.from(new Uint8Array(plain), (b) => b.toString(16).padStart(2, '0')).join('')
    expect(record.codeDigest).toMatch(/^[0-9a-f]{64}$/u)
    expect(record.codeDigest).not.toBe(plainHex)
  })

  it('refuses plaintext stores and short keys unless explicitly allowed', () => {
    const base = {
      store: new MemoryPendingFlowStore(),
      issue: async () => null,
      deliver: async () => {},
      complete: async () => {},
    }
    expect(() => createPasswordResetCode({ ...base, indexKey })).toThrow('sealed store')
    expect(() => createPasswordResetCode({ ...base, indexKey: new Uint8Array(16), allowUnsealedStore: true }))
      .toThrow('32-byte indexKey')
  })
})
