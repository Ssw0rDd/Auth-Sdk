import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthPasskeys, type PasskeyView } from './auth-passkeys.js'
import { connectAuthPasskeys } from './controller.js'

afterEach(() => document.body.replaceChildren())

const notebook: PasskeyView = {
  id: 'passkey-1',
  label: 'Notebook',
  backupEligible: true,
  backedUp: true,
  createdAt: '2026-10-01T12:00:00Z',
  lastUsedAt: '2026-10-17T10:00:00Z',
}

describe('SdkAuthPasskeys', () => {
  it('emits register with label and proof, then clears the form', async () => {
    const element = new SdkAuthPasskeys()
    element.passkeys = [notebook]
    element.requireSecondFactor = true
    document.body.append(element)
    await element.updateComplete
    element.shadowRoot?.querySelector<HTMLButtonElement>('button.add')?.click()
    await element.updateComplete

    const received = vi.fn()
    element.addEventListener('sdk-auth:register-passkey', received)
    const label = element.shadowRoot?.querySelector<HTMLInputElement>('#label')
    const password = element.shadowRoot?.querySelector<HTMLInputElement>('#password')
    const secondFactor = element.shadowRoot?.querySelector<HTMLInputElement>('#secondFactor')
    if (!label || !password || !secondFactor) throw new Error('missing inputs')
    label.value = 'Chave do trabalho'
    password.value = 'browser-only-password'
    secondFactor.value = '654321'
    element.shadowRoot?.querySelector<HTMLFormElement>('form')?.dispatchEvent(
      new SubmitEvent('submit', { bubbles: true, cancelable: true }),
    )
    expect(received.mock.calls[0]?.[0].detail).toEqual({
      label: 'Chave do trabalho',
      proof: { kind: 'password', password: 'browser-only-password', secondFactorMethod: 'totp', secondFactor: '654321' },
    })
    expect(password.value).toBe('')
    expect(element.outerHTML).not.toContain('browser-only-password')
  })

  it('renames without proof and revokes with proof', async () => {
    const element = new SdkAuthPasskeys()
    element.passkeys = [notebook]
    element.proofMode = 'session'
    document.body.append(element)
    await element.updateComplete
    const renamed = vi.fn()
    const revoked = vi.fn()
    element.addEventListener('sdk-auth:rename-passkey', renamed)
    element.addEventListener('sdk-auth:revoke-passkey', revoked)

    element.shadowRoot?.querySelector<HTMLButtonElement>('button[aria-label="Renomear Notebook"]')?.click()
    await element.updateComplete
    expect(element.shadowRoot?.querySelector('#password')).toBeNull()
    const label = element.shadowRoot?.querySelector<HTMLInputElement>('#label')
    if (!label) throw new Error('missing label input')
    expect(label.value).toBe('Notebook')
    label.value = 'Notebook pessoal'
    element.shadowRoot?.querySelector<HTMLFormElement>('form')?.dispatchEvent(
      new SubmitEvent('submit', { bubbles: true, cancelable: true }),
    )
    expect(renamed.mock.calls[0]?.[0].detail).toEqual({ id: 'passkey-1', label: 'Notebook pessoal' })

    element.shadowRoot?.querySelector<HTMLButtonElement>('button[aria-label="Remover Notebook"]')?.click()
    await element.updateComplete
    expect(element.shadowRoot?.querySelector('#label')).toBeNull()
    element.shadowRoot?.querySelector<HTMLFormElement>('form')?.dispatchEvent(
      new SubmitEvent('submit', { bubbles: true, cancelable: true }),
    )
    expect(revoked.mock.calls[0]?.[0].detail).toEqual({ id: 'passkey-1', proof: { kind: 'current_mfa_session' } })
  })

  it('disables adding at the limit', async () => {
    const element = new SdkAuthPasskeys()
    element.maxPasskeys = 1
    element.passkeys = [notebook]
    document.body.append(element)
    await element.updateComplete
    const add = element.shadowRoot?.querySelector<HTMLButtonElement>('button.add')
    expect(add?.disabled).toBe(true)
    expect(add?.textContent).toContain('Limite de 1')
  })

  it('relays through the client, reloads, and names a cancelled ceremony', async () => {
    const element = new SdkAuthPasskeys()
    document.body.append(element)
    const client = {
      passkeys: vi.fn(async (): Promise<PasskeyView[]> => [notebook]),
      registerPasskey: vi.fn(async () => notebook),
      renamePasskey: vi.fn(async () => {}),
      revokePasskey: vi.fn(async () => {}),
    }
    connectAuthPasskeys(element, client)
    await vi.waitFor(() => expect(element.passkeys).toEqual([notebook]))

    element.dispatchEvent(new CustomEvent('sdk-auth:rename-passkey', { detail: { id: 'passkey-1', label: 'Novo' } }))
    await vi.waitFor(() => expect(client.renamePasskey).toHaveBeenCalledWith('passkey-1', 'Novo'))
    await vi.waitFor(() => expect(client.passkeys).toHaveBeenCalledTimes(2))
    await vi.waitFor(() => expect(element.busy).toBe(false))

    client.registerPasskey.mockRejectedValueOnce(Object.assign(new Error('cancel'), { code: 'ceremony_cancelled' }))
    element.dispatchEvent(new CustomEvent('sdk-auth:register-passkey', {
      detail: { label: 'Outra', proof: { kind: 'current_passkey_session' } },
    }))
    await vi.waitFor(() => expect(element.error).toContain('cancelado'))
    expect(client.passkeys).toHaveBeenCalledTimes(2)

    element.dispatchEvent(new CustomEvent('sdk-auth:revoke-passkey', { detail: { id: '', proof: { kind: 'current_mfa_session' } } }))
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(client.revokePasskey).not.toHaveBeenCalled()
    await vi.waitFor(() => expect(element.busy).toBe(false))
  })
})
