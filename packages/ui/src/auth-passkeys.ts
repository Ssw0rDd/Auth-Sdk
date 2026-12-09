import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from 'lit'

import type { UnlinkProof } from './auth-identities.js'
import { LocaleController, formatDate, msg } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/** One passkey as the BFF exposes it. The credential itself never leaves the authenticator. */
export interface PasskeyView {
  id: string
  label: string
  backupEligible: boolean
  backedUp: boolean
  createdAt: string
  lastUsedAt?: string | null
}

/** Fresh proof relayed to the BFF for registration or revocation. */
export type PasskeyProof = UnlinkProof

export interface RegisterPasskeyDetail {
  label: string
  proof: PasskeyProof
}

export interface RevokePasskeyDetail {
  id: string
  proof: PasskeyProof
}

export interface RenamePasskeyDetail {
  id: string
  label: string
}

type Pending = { kind: 'register' } | { kind: 'revoke'; id: string } | { kind: 'rename'; id: string }

function readProof(data: FormData, proofMode: 'session' | 'password', requireSecondFactor: boolean): PasskeyProof {
  if (proofMode === 'session') return { kind: 'current_mfa_session' }
  const password = String(data.get('password') ?? '')
  const secondFactor = String(data.get('secondFactor') ?? '').trim()
  const method = data.get('secondFactorMethod')
  return {
    kind: 'password',
    password,
    ...(requireSecondFactor && secondFactor
      ? { secondFactorMethod: method === 'recovery_code' ? 'recovery_code' : 'totp', secondFactor }
      : {}),
  }
}

/**
 * Lists passkeys and asks for fresh proof before adding or revoking one.
 *
 * The WebAuthn ceremony itself runs in the host through `@sdk-auth/browser`;
 * this component only collects the label and the proof, then emits events.
 */
export class SdkAuthPasskeys extends LitElement {
  static properties = {
    busy: { type: Boolean, reflect: true },
    error: { type: String },
    heading: { type: String },
    passkeys: { attribute: false },
    proofMode: { type: String, attribute: 'proof-mode' },
    requireSecondFactor: { type: Boolean, attribute: 'require-second-factor' },
    maxPasskeys: { type: Number, attribute: 'max-passkeys' },
    pending: { state: true },
  }

  declare busy: boolean
  declare error: string
  declare heading: string
  declare passkeys: PasskeyView[]
  declare proofMode: 'session' | 'password'
  declare requireSecondFactor: boolean
  declare maxPasskeys: number
  declare pending: Pending | null

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.busy = false
    this.error = ''
    this.heading = this.i18n.bind('heading', 'passkeys.heading')
    this.passkeys = []
    this.proofMode = 'password'
    this.requireSecondFactor = false
    this.maxPasskeys = 10
    this.pending = null
  }

  protected updated(changed: PropertyValues<this>): void {
    super.updated(changed)
    if (
      changed.has('passkeys') &&
      this.pending &&
      this.pending.kind !== 'register' &&
      !this.passkeys.some((passkey) => passkey.id === (this.pending as { id: string }).id)
    ) {
      this.pending = null
    }
    if (changed.has('error') && this.error) {
      this.renderRoot.querySelector<HTMLElement>('#passkeys-error')?.focus({ preventScroll: true })
    }
  }

  private toggle(next: Pending): void {
    if (this.busy) return
    this.error = ''
    const same =
      this.pending !== null &&
      this.pending.kind === next.kind &&
      (next.kind === 'register' || (this.pending as { id?: string }).id === next.id)
    this.pending = same ? null : next
  }

  private submit(event: SubmitEvent): void {
    event.preventDefault()
    if (this.busy || !this.pending) return
    const form = event.currentTarget
    if (!(form instanceof HTMLFormElement) || !form.reportValidity()) return
    const data = new FormData(form)
    const pending = this.pending
    let eventName: string
    let detail: RegisterPasskeyDetail | RevokePasskeyDetail | RenamePasskeyDetail
    if (pending.kind === 'register') {
      eventName = 'sdk-auth:register-passkey'
      detail = {
        label: String(data.get('label') ?? '').trim(),
        proof: readProof(data, this.proofMode, this.requireSecondFactor),
      }
    } else if (pending.kind === 'revoke') {
      eventName = 'sdk-auth:revoke-passkey'
      detail = { id: pending.id, proof: readProof(data, this.proofMode, this.requireSecondFactor) }
    } else {
      eventName = 'sdk-auth:rename-passkey'
      detail = { id: pending.id, label: String(data.get('label') ?? '').trim() }
    }
    form.reset()
    this.dispatchEvent(new CustomEvent(eventName, { bubbles: true, composed: true, detail }))
  }

  private renderProofFields() {
    if (this.proofMode === 'session') {
      return html`<p class="status">${msg('common.sessionProof')}</p>`
    }
    return html`<div class="field">
        <label for="password">${msg('common.currentPassword')}</label>
        <input
          id="password"
          name="password"
          type="password"
          autocomplete="current-password"
          aria-describedby=${this.error ? 'passkeys-error' : nothing}
          ?disabled=${this.busy}
          required
        />
      </div>
      ${this.requireSecondFactor
        ? html`<div class="field">
            <label for="secondFactor">${msg('common.secondFactor.label')}</label>
            <div class="second-factor">
              <select name="secondFactorMethod" aria-label=${msg('common.secondFactor.type')} ?disabled=${this.busy}>
                <option value="totp">${msg('common.secondFactor.totp')}</option>
                <option value="recovery_code">${msg('common.secondFactor.recoveryCode')}</option>
              </select>
              <input
                id="secondFactor"
                name="secondFactor"
                type="text"
                autocomplete="one-time-code"
                spellcheck="false"
                ?disabled=${this.busy}
                required
              />
            </div>
          </div>`
        : nothing}`
  }

  private renderForm() {
    const pending = this.pending
    if (!pending) return nothing
    const target = pending.kind === 'register' ? null : this.passkeys.find((passkey) => passkey.id === pending.id)
    const label = target?.label ?? msg('passkeys.unnamed')
    const title =
      pending.kind === 'register'
        ? msg('passkeys.add')
        : pending.kind === 'revoke'
          ? msg('passkeys.remove.label', { label })
          : msg('passkeys.rename.label', { label })
    return html`<form @submit=${this.submit} novalidate aria-labelledby="passkey-form-heading">
      <h3 id="passkey-form-heading">${title}</h3>
      ${pending.kind === 'revoke'
        ? nothing
        : html`<div class="field">
            <label for="label">${msg('passkeys.name')}</label>
            <input
              id="label"
              name="label"
              type="text"
              maxlength="128"
              autocomplete="off"
              .value=${pending.kind === 'rename' ? (target?.label ?? '') : ''}
              ?disabled=${this.busy}
              required
            />
          </div>`}
      ${pending.kind === 'rename' ? nothing : this.renderProofFields()}
      ${this.error
        ? html`<p id="passkeys-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
        : html`<p class="status" aria-live="polite">${this.busy ? msg('common.processing') : ''}</p>`}
      <button class="submit" type="submit" ?disabled=${this.busy}>
        <span>
          ${pending.kind === 'register'
            ? msg(this.busy ? 'passkeys.register.busy' : 'passkeys.register.submit')
            : pending.kind === 'revoke'
              ? msg(this.busy ? 'passkeys.remove.busy' : 'passkeys.remove.submit')
              : msg(this.busy ? 'passkeys.rename.busy' : 'passkeys.rename.submit')}
        </span>
      </button>
    </form>`
  }

  protected render(): TemplateResult {
    const full = this.passkeys.length >= this.maxPasskeys
    return html`
      <section class="passkeys" aria-busy=${String(this.busy)} aria-labelledby="passkeys-heading">
        <div class="edge" aria-hidden="true"></div>
        <header><span class="index">${msg('passkeys.index')}</span></header>
        <h2 id="passkeys-heading">${this.heading}</h2>
        <p class="lede">${msg('passkeys.lede')}</p>
        ${this.passkeys.length === 0
          ? html`<p class="empty">${msg('passkeys.empty')}</p>`
          : html`<ul class="list" role="list">
              ${this.passkeys.map(
                (passkey) => html`<li class=${this.pending && this.pending.kind !== 'register' && this.pending.id === passkey.id ? 'selected' : ''}>
                  <div class="meta">
                    <span class="label">
                      ${passkey.label}
                      ${passkey.backedUp ? html`<span class="badge">${msg('passkeys.synced')}</span>` : nothing}
                    </span>
                    <span class="dates">${msg('passkeys.dates', {
                      createdAt: formatDate(passkey.createdAt),
                      lastUsedAt: formatDate(passkey.lastUsedAt),
                    })}</span>
                  </div>
                  <div class="actions">
                    <button
                      type="button"
                      class="action"
                      aria-label=${msg('passkeys.rename.label', { label: passkey.label })}
                      ?disabled=${this.busy}
                      @click=${() => this.toggle({ kind: 'rename', id: passkey.id })}
                    >
                      ${msg('passkeys.rename')}
                    </button>
                    <button
                      type="button"
                      class="action danger"
                      aria-label=${msg('passkeys.remove.label', { label: passkey.label })}
                      ?disabled=${this.busy}
                      @click=${() => this.toggle({ kind: 'revoke', id: passkey.id })}
                    >
                      ${msg('passkeys.remove')}
                    </button>
                  </div>
                </li>`,
              )}
            </ul>`}
        <button
          type="button"
          class="add"
          aria-pressed=${String(this.pending?.kind === 'register')}
          ?disabled=${this.busy || full}
          @click=${() => this.toggle({ kind: 'register' })}
        >
          ${full
            ? msg('passkeys.limit', { max: this.maxPasskeys })
            : this.pending?.kind === 'register' ? msg('common.cancel') : msg('passkeys.add')}
        </button>
        ${this.renderForm()}
        ${!this.pending && this.error
          ? html`<p id="passkeys-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
          : nothing}
      </section>
    `
  }

  static styles = css`
    :host {
      --_void: var(--ska-void, #050608);
      --_steel: var(--ska-steel, #1c212b);
      --_ember: var(--ska-ember, #f23a4a);
      --_flare: var(--ska-flare, #ff6a5c);
      --_bone: var(--ska-bone, #f3efe8);
      --_ash: var(--ska-ash, #8b929e);
      --_mist: var(--ska-mist, #b6bcc6);
      --_danger: var(--ska-danger, #ff7a83);
      --_ease: var(--ska-ease-out, cubic-bezier(0.2, 0.8, 0.2, 1));
      display: block;
      min-width: 0;
      color: var(--_bone);
      font-family: var(--ska-font-body, 'Manrope', sans-serif);
      color-scheme: dark;
      container-type: inline-size;
    }

    :host([hidden]) {
      display: none;
    }

    * {
      box-sizing: border-box;
    }

    button,
    input,
    select {
      font: inherit;
      touch-action: manipulation;
    }

    button:focus-visible {
      outline: 2px solid var(--_flare);
      outline-offset: 2px;
    }

    .passkeys {
      position: relative;
      width: min(100%, 40rem);
      overflow: hidden;
      border: 1px solid color-mix(in srgb, var(--_ash) 26%, transparent);
      border-radius: var(--ska-radius, 1.15rem);
      padding: clamp(1.5rem, 4.5cqi, 3rem);
      background:
        linear-gradient(155deg, color-mix(in srgb, var(--_steel) 70%, var(--_void)) 0%, var(--_void) 72%),
        var(--_void);
      isolation: isolate;
    }

    .edge {
      position: absolute;
      inset: 0 auto 0 0;
      width: 0.32rem;
      background: linear-gradient(180deg, var(--_flare), var(--_ember) 55%, transparent);
    }

    header .index {
      font-size: 0.72rem;
      letter-spacing: 0.18em;
      color: var(--_ash);
    }

    h2 {
      margin: 0.75rem 0 0.5rem;
      font-size: clamp(1.4rem, 4cqi, 1.9rem);
      line-height: 1.1;
    }

    h3 {
      margin: 1.5rem 0 0.75rem;
      font-size: 1.05rem;
    }

    .lede,
    .empty,
    .status {
      margin: 0 0 1rem;
      color: var(--_mist);
      line-height: 1.5;
    }

    .list {
      display: grid;
      gap: 0.75rem;
      margin: 0 0 1rem;
      padding: 0;
      list-style: none;
    }

    li {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      padding: 0.9rem 1rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 22%, transparent);
      border-radius: 0.75rem;
      background: color-mix(in srgb, var(--_steel) 55%, transparent);
    }

    li.selected {
      border-color: color-mix(in srgb, var(--_ember) 60%, transparent);
    }

    .meta {
      display: grid;
      gap: 0.2rem;
      min-width: 0;
    }

    .label {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
      font-weight: 600;
      overflow-wrap: anywhere;
    }

    .badge {
      padding: 0.1rem 0.5rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 45%, transparent);
      border-radius: 999px;
      color: var(--_mist);
      font-size: 0.72rem;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }

    .dates {
      color: var(--_mist);
      font-size: 0.85rem;
      overflow-wrap: anywhere;
    }

    .actions {
      display: flex;
      flex: 0 0 auto;
      gap: 0.5rem;
    }

    .action,
    .add,
    .submit {
      min-height: 2.75rem;
      padding: 0 1rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 35%, transparent);
      border-radius: 0.65rem;
      background: transparent;
      color: var(--_bone);
      cursor: pointer;
      transition: border-color 160ms var(--_ease);
    }

    .action:hover,
    .add:hover,
    .submit:hover {
      border-color: var(--_ember);
    }

    .action.danger:hover {
      border-color: var(--_danger);
    }

    .add {
      width: 100%;
    }

    .submit {
      width: 100%;
      margin-top: 0.75rem;
      background: linear-gradient(135deg, var(--_flare), var(--_ember));
      color: #140406;
      font-weight: 700;
    }

    button:disabled,
    input:disabled,
    select:disabled {
      cursor: not-allowed;
      opacity: 0.6;
    }

    :host([busy]) button:disabled {
      cursor: progress;
    }

    .field {
      display: grid;
      gap: 0.4rem;
      margin-bottom: 0.9rem;
    }

    label {
      font-size: 0.85rem;
      color: var(--_mist);
    }

    input,
    select {
      min-height: 2.75rem;
      padding: 0 0.85rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 35%, transparent);
      border-radius: 0.65rem;
      background: var(--_void);
      color: var(--_bone);
    }

    input:focus-visible,
    select:focus-visible {
      border-color: var(--_ember);
      outline: 2px solid color-mix(in srgb, var(--_ember) 45%, transparent);
      outline-offset: 2px;
    }

    .second-factor {
      display: grid;
      grid-template-columns: minmax(8rem, auto) 1fr;
      gap: 0.5rem;
    }

    .error {
      display: flex;
      gap: 0.5rem;
      margin: 0.75rem 0;
      padding: 0.75rem 0.9rem;
      border: 1px solid color-mix(in srgb, var(--_danger) 55%, transparent);
      border-radius: 0.65rem;
      color: var(--_danger);
    }

    .error:focus {
      outline: 2px solid var(--_danger);
      outline-offset: 2px;
    }

    @container (max-width: 430px) {
      li {
        flex-direction: column;
        align-items: stretch;
      }

      .actions {
        justify-content: stretch;
      }

      .action {
        flex: 1;
      }

      .second-factor {
        grid-template-columns: 1fr;
      }
    }

    @media (forced-colors: active) {
      .action,
      .add,
      .submit,
      .badge,
      input,
      select {
        border-color: ButtonText;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      * {
        transition: none !important;
      }
    }
  `
}

if (!customElements.get('sdk-auth-passkeys')) {
  customElements.define('sdk-auth-passkeys', SdkAuthPasskeys)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-passkeys': SdkAuthPasskeys
  }
}
