import { LitElement, css, html, nothing, type TemplateResult } from 'lit'

import type { ChallengeMethod } from './auth-challenge.js'
import { LocaleController, formatDate, msg } from './i18n.js'
import { themeScheme } from './theme-scheme.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/** Password plus the current second factor; the strong proof every MFA mutation requires. */
export interface StrongMfaProof {
  password: string
  method: ChallengeMethod
  proof: string
}

export interface BeginTotpDetail {
  password: string
  /** Present when replacing an active factor. */
  current?: Pick<StrongMfaProof, 'method' | 'proof'>
}

export interface ConfirmTotpDetail {
  code: string
  trustCurrentDevice: boolean
}

/** Single-display enrollment material. Set by the host, cleared by the component after confirmation. */
export interface TotpEnrollmentView {
  enrollmentId: string
  base32Secret: string
  provisioningUri: string
  expiresAt: string
}

export interface ChangePasswordDetail {
  currentPassword: string
  newPassword: string
  /** Required by the BFF when a second factor is enrolled. */
  current?: Pick<StrongMfaProof, 'method' | 'proof'>
}

export interface TrustedDeviceView {
  id: string
  name?: string | null
  createdAt: string
  lastUsedAt?: string | null
  expiresAt: string
}

type Panel = 'idle' | 'begin' | 'replace' | 'confirm' | 'codes' | 'regenerate' | 'disable' | 'password'

function readStrongProof(data: FormData): StrongMfaProof {
  const method = data.get('method')
  return {
    password: String(data.get('password') ?? ''),
    method: method === 'recovery_code' ? 'recovery_code' : 'totp',
    proof: String(data.get('proof') ?? '').trim(),
  }
}

/**
 * Account screen for TOTP, recovery codes and trusted devices.
 *
 * The host sets `enrollment` after the BFF starts an enrollment and
 * `recoveryCodes` after confirmation or regeneration. Both are single display:
 * the component clears them when the user leaves the panel, and never writes
 * them anywhere else. Password and codes typed by the user leave only through
 * events and the form is reset right after.
 */
export class SdkAuthMfa extends LitElement {
  static properties = {
    busy: { type: Boolean, reflect: true },
    error: { type: String },
    heading: { type: String },
    mfaEnabled: { type: Boolean, attribute: 'mfa-enabled' },
    hasPassword: { type: Boolean, attribute: 'has-password' },
    enrollment: { attribute: false },
    recoveryCodes: { attribute: false },
    trustedDevices: { attribute: false },
    panel: { state: true },
  }

  declare busy: boolean
  declare error: string
  declare heading: string
  declare mfaEnabled: boolean
  declare hasPassword: boolean
  declare enrollment: TotpEnrollmentView | null
  declare recoveryCodes: string[] | null
  declare trustedDevices: TrustedDeviceView[]
  declare panel: Panel

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.busy = false
    this.error = ''
    this.heading = this.i18n.bind('heading', 'mfa.heading')
    this.mfaEnabled = false
    this.hasPassword = true
    this.enrollment = null
    this.recoveryCodes = null
    this.trustedDevices = []
    this.panel = 'idle'
  }

  protected willUpdate(changed: Map<PropertyKey, unknown>): void {
    super.willUpdate(changed)
    if (changed.has('enrollment') && this.enrollment) this.panel = 'confirm'
    if (changed.has('recoveryCodes') && this.recoveryCodes) this.panel = 'codes'
  }

  protected updated(changed: Map<PropertyKey, unknown>): void {
    super.updated(changed)
    if (changed.has('error') && this.error) {
      this.renderRoot.querySelector<HTMLElement>('#mfa-error')?.focus({ preventScroll: true })
    }
  }

  /** Leaves any panel and drops single-display material. */
  dismiss(): void {
    this.panel = 'idle'
    this.enrollment = null
    this.recoveryCodes = null
    this.error = ''
  }

  private open(panel: Panel): void {
    if (this.busy) return
    this.error = ''
    this.panel = this.panel === panel ? 'idle' : panel
  }

  private submit(event: SubmitEvent): void {
    event.preventDefault()
    if (this.busy) return
    const form = event.currentTarget
    if (!(form instanceof HTMLFormElement) || !form.reportValidity()) return
    const data = new FormData(form)
    const panel = this.panel
    let eventName: string
    let detail: BeginTotpDetail | ConfirmTotpDetail | StrongMfaProof | ChangePasswordDetail
    if (panel === 'password') {
      eventName = 'sdk-auth:change-password'
      const newPassword = String(data.get('newPassword') ?? '')
      if (newPassword !== String(data.get('confirmPassword') ?? '')) {
        this.error = msg('mfa.password.mismatch')
        return
      }
      const proof = String(data.get('proof') ?? '').trim()
      const method = data.get('method')
      detail = {
        currentPassword: String(data.get('password') ?? ''),
        newPassword,
        ...(this.mfaEnabled && proof
          ? { current: { method: method === 'recovery_code' ? 'recovery_code' : 'totp', proof } }
          : {}),
      }
    } else if (panel === 'begin') {
      eventName = 'sdk-auth:begin-totp'
      detail = { password: String(data.get('password') ?? '') }
    } else if (panel === 'replace') {
      eventName = 'sdk-auth:begin-totp'
      const strong = readStrongProof(data)
      detail = { password: strong.password, current: { method: strong.method, proof: strong.proof } }
    } else if (panel === 'confirm') {
      eventName = 'sdk-auth:confirm-totp'
      detail = { code: String(data.get('code') ?? '').trim(), trustCurrentDevice: data.get('trustCurrentDevice') === 'on' }
    } else if (panel === 'regenerate') {
      eventName = 'sdk-auth:regenerate-recovery-codes'
      detail = readStrongProof(data)
    } else if (panel === 'disable') {
      eventName = 'sdk-auth:disable-mfa'
      detail = readStrongProof(data)
    } else {
      return
    }
    form.reset()
    this.dispatchEvent(new CustomEvent(eventName, { bubbles: true, composed: true, detail }))
  }

  private revokeDevice(id: string): void {
    if (this.busy) return
    this.dispatchEvent(new CustomEvent('sdk-auth:revoke-trusted-device', { bubbles: true, composed: true, detail: { id } }))
  }

  private renderPasswordField() {
    return html`<div class="field" part="field">
      <label part="label" for="password">${msg('common.currentPassword')}</label>
      <input part="input" id="password" name="password" type="password" autocomplete="current-password" ?disabled=${this.busy} required />
    </div>`
  }

  private renderSecondFactorField() {
    return html`<div class="field" part="field">
      <label part="label" for="proof">${msg('common.secondFactor.label')}</label>
      <div class="second-factor">
        <select part="input" name="method" aria-label=${msg('common.secondFactor.type')} ?disabled=${this.busy}>
          <option value="totp">${msg('common.secondFactor.totp')}</option>
          <option value="recovery_code">${msg('common.secondFactor.recoveryCode')}</option>
        </select>
        <input part="input" id="proof" name="proof" type="text" autocomplete="one-time-code" spellcheck="false" ?disabled=${this.busy} required />
      </div>
    </div>`
  }

  private renderStatus() {
    return this.error
      ? html`<p id="mfa-error" class="error" part="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
      : html`<p class="status" aria-live="polite">${this.busy ? msg('common.processing') : ''}</p>`
  }

  private renderPanel() {
    switch (this.panel) {
      case 'password':
        return html`<form part="form" @submit=${this.submit} novalidate aria-labelledby="mfa-panel-heading">
          <h3 id="mfa-panel-heading">${msg('mfa.password.heading')}</h3>
          <p class="status">${msg('mfa.password.notice')}</p>
          ${this.renderPasswordField()}
          <div class="field" part="field">
            <label part="label" for="newPassword">${msg('common.newPassword')}</label>
            <input part="input" id="newPassword" name="newPassword" type="password" autocomplete="new-password" ?disabled=${this.busy} required />
          </div>
          <div class="field" part="field">
            <label part="label" for="confirmPassword">${msg('common.confirmNewPassword')}</label>
            <input part="input" id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" ?disabled=${this.busy} required />
          </div>
          ${this.mfaEnabled ? this.renderSecondFactorField() : nothing}
          ${this.renderStatus()}
          <button part="button-primary" class="submit" type="submit" ?disabled=${this.busy}><span>${this.busy ? msg('mfa.password.busy') : msg('mfa.password.submit')}</span></button>
        </form>`
      case 'begin':
      case 'replace':
        return html`<form part="form" @submit=${this.submit} novalidate aria-labelledby="mfa-panel-heading">
          <h3 id="mfa-panel-heading">${this.panel === 'begin' ? msg('mfa.begin.heading') : msg('mfa.replace.heading')}</h3>
          ${this.renderPasswordField()}
          ${this.panel === 'replace' ? this.renderSecondFactorField() : nothing}
          ${this.renderStatus()}
          <button part="button-primary" class="submit" type="submit" ?disabled=${this.busy}><span>${this.busy ? msg('mfa.begin.busy') : msg('mfa.begin.submit')}</span></button>
        </form>`
      case 'confirm': {
        const enrollment = this.enrollment
        if (!enrollment) return nothing
        return html`<form part="form" @submit=${this.submit} novalidate aria-labelledby="mfa-panel-heading">
          <h3 id="mfa-panel-heading">${msg('mfa.confirm.heading')}</h3>
          <p class="status">${msg('mfa.confirm.notice', { expiresAt: formatDate(enrollment.expiresAt) })}</p>
          <slot name="qr"></slot>
          <p class="secret" aria-label=${msg('mfa.confirm.secret')}><code>${enrollment.base32Secret}</code></p>
          <div class="field" part="field">
            <label part="label" for="code">${msg('mfa.confirm.code')}</label>
            <input part="input" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" ?disabled=${this.busy} required />
          </div>
          <label part="label" class="trust">
            <input part="checkbox" name="trustCurrentDevice" type="checkbox" ?disabled=${this.busy} />
            <span>${msg('common.trustDevice')}</span>
          </label>
          ${this.renderStatus()}
          <button part="button-primary" class="submit" type="submit" ?disabled=${this.busy}><span>${this.busy ? msg('mfa.confirm.busy') : msg('mfa.confirm.submit')}</span></button>
          <button part="link" class="link" type="button" ?disabled=${this.busy} @click=${this.dismiss}>${msg('common.cancel')}</button>
        </form>`
      }
      case 'codes': {
        const codes = this.recoveryCodes ?? []
        return html`<section aria-labelledby="mfa-panel-heading">
          <h3 id="mfa-panel-heading">${msg('mfa.codes.heading')}</h3>
          <p class="status">${msg('mfa.codes.notice')}</p>
          <ol class="codes">
            ${codes.map((code) => html`<li><code>${code}</code></li>`)}
          </ol>
          <slot name="download"></slot>
          <button part="button-primary" class="submit" type="button" @click=${this.dismiss}><span>${msg('mfa.codes.done')}</span></button>
        </section>`
      }
      case 'regenerate':
      case 'disable':
        return html`<form part="form" @submit=${this.submit} novalidate aria-labelledby="mfa-panel-heading">
          <h3 id="mfa-panel-heading">${this.panel === 'regenerate' ? msg('mfa.regenerate.heading') : msg('mfa.disable.heading')}</h3>
          ${this.panel === 'regenerate'
            ? html`<p class="status">${msg('mfa.regenerate.notice')}</p>`
            : html`<p class="status">${msg('mfa.disable.notice')}</p>`}
          ${this.renderPasswordField()}
          ${this.renderSecondFactorField()}
          ${this.renderStatus()}
          <button part="button-primary" class=${this.panel === 'disable' ? 'submit danger' : 'submit'} type="submit" ?disabled=${this.busy}>
            <span>${this.busy ? msg('mfa.busy') : this.panel === 'regenerate' ? msg('mfa.regenerate.submit') : msg('mfa.disable.submit')}</span>
          </button>
        </form>`
      default:
        return this.error
          ? html`<p id="mfa-error" class="error" part="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
          : nothing
    }
  }

  protected render(): TemplateResult {
    return html`
      <section class="mfa" part="container" aria-busy=${String(this.busy)} aria-labelledby="mfa-heading">
        <div class="edge" aria-hidden="true"></div>
        <header><span class="index">${msg('mfa.index')}</span></header>
        <h2 part="heading" id="mfa-heading">${this.heading}</h2>
        <p class="lede">${this.mfaEnabled ? msg('mfa.lede.enabled') : msg('mfa.lede.disabled')}</p>
        <div class="actions" role="group" aria-label=${msg('mfa.actions')}>
          ${this.hasPassword
            ? html`<button part="button-secondary" type="button" class="action" aria-pressed=${String(this.panel === 'password')} ?disabled=${this.busy} @click=${() => this.open('password')}>${msg('mfa.action.changePassword')}</button>`
            : nothing}
          ${this.mfaEnabled
            ? html`<button part="button-secondary" type="button" class="action" aria-pressed=${String(this.panel === 'replace')} ?disabled=${this.busy} @click=${() => this.open('replace')}>${msg('mfa.action.replace')}</button>
                <button part="button-secondary" type="button" class="action" aria-pressed=${String(this.panel === 'regenerate')} ?disabled=${this.busy} @click=${() => this.open('regenerate')}>${msg('mfa.action.regenerate')}</button>
                <button part="button-secondary" type="button" class="action danger" aria-pressed=${String(this.panel === 'disable')} ?disabled=${this.busy} @click=${() => this.open('disable')}>${msg('mfa.action.disable')}</button>`
            : html`<button part="button-secondary" type="button" class="action primary" aria-pressed=${String(this.panel === 'begin')} ?disabled=${this.busy} @click=${() => this.open('begin')}>${msg('mfa.action.enable')}</button>`}
        </div>
        ${this.renderPanel()}
        ${this.mfaEnabled
          ? html`<h3 class="devices-heading">${msg('mfa.devices.heading')}</h3>
              ${this.trustedDevices.length === 0
                ? html`<p class="empty">${msg('mfa.devices.empty')}</p>`
                : html`<ul class="list" role="list">
                    ${this.trustedDevices.map(
                      (device) => html`<li>
                        <div class="meta">
                          <span class="label">${device.name || msg('common.device.unnamed')}</span>
                          <span class="dates">${msg('mfa.devices.dates', {
                            lastUsedAt: formatDate(device.lastUsedAt),
                            expiresAt: formatDate(device.expiresAt),
                          })}</span>
                        </div>
                        <button part="button-secondary" type="button" class="action" aria-label=${msg('mfa.devices.revoke.label', { device: device.name || msg('common.device.unnamedInline') })} ?disabled=${this.busy} @click=${() => this.revokeDevice(device.id)}>${msg('mfa.devices.revoke')}</button>
                      </li>`,
                    )}
                  </ul>`}`
          : nothing}
      </section>
    `
  }

  static styles = [css`
    :host {
      --_ease: var(--ska-ease-out, cubic-bezier(0.2, 0.8, 0.2, 1));
      display: block;
      min-width: 0;
      color: var(--_bone);
      font-family: var(--ska-font-body, 'Manrope', sans-serif);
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

    .mfa {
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

    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
    }

    .action,
    .submit {
      min-height: 2.75rem;
      padding: 0 1rem;
      border: 1px solid var(--_control);
      border-radius: 0.65rem;
      background: transparent;
      color: var(--_bone);
      cursor: pointer;
      transition: border-color 160ms var(--_ease);
    }

    .action:hover,
    .submit:hover {
      border-color: var(--_ember);
    }

    .action.danger:hover,
    .submit.danger {
      border-color: var(--_danger);
    }

    .action.primary,
    .submit {
      background: linear-gradient(135deg, var(--_flare), var(--_ember));
      color: var(--_on-ember);
      font-weight: 700;
    }

    .submit.danger {
      background: transparent;
      color: var(--_danger);
      font-weight: 600;
    }

    .submit {
      width: 100%;
      margin-top: 0.75rem;
    }

    .link {
      display: block;
      min-height: 2.75rem;
      margin: 0.5rem auto 0;
      padding: 0 0.75rem;
      border: 0;
      background: none;
      color: var(--_mist);
      text-decoration: underline;
      cursor: pointer;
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

    /* The checkbox is small by nature; the whole label is the 44 px target. */
    .trust {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      min-height: 2.75rem;
      margin-bottom: 0.9rem;
      cursor: pointer;
    }

    input,
    select {
      min-height: 2.75rem;
      padding: 0 0.85rem;
      border: 1px solid var(--_control);
      border-radius: 0.65rem;
      background: var(--_void);
      color: var(--_bone);
    }

    input[type='checkbox'] {
      min-height: 0;
      width: 1.1rem;
      height: 1.1rem;
      padding: 0;
      accent-color: var(--_ember);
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

    .secret,
    .codes {
      margin: 0 0 1rem;
      padding: 0.75rem 0.9rem;
      border: 1px dashed color-mix(in srgb, var(--_ash) 45%, transparent);
      border-radius: 0.65rem;
      font-family: ui-monospace, 'Cascadia Mono', monospace;
      letter-spacing: 0.08em;
      overflow-wrap: anywhere;
      user-select: all;
    }

    .codes {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 0.35rem 1rem;
      list-style-position: inside;
    }

    .devices-heading {
      margin-top: 2rem;
    }

    .list {
      display: grid;
      gap: 0.75rem;
      margin: 0;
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

    .meta {
      display: grid;
      gap: 0.2rem;
      min-width: 0;
    }

    .label {
      font-weight: 600;
      overflow-wrap: anywhere;
    }

    .dates {
      color: var(--_mist);
      font-size: 0.85rem;
      overflow-wrap: anywhere;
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
      li,
      .actions {
        flex-direction: column;
        align-items: stretch;
      }

      .codes,
      .second-factor {
        grid-template-columns: 1fr;
      }
    }

    @media (forced-colors: active) {
      .action,
      .submit,
      input,
      select,
      .secret,
      .codes {
        border-color: ButtonText;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      * {
        transition: none !important;
      }
    }
  `, themeScheme]
}

if (!customElements.get('sdk-auth-mfa')) {
  customElements.define('sdk-auth-mfa', SdkAuthMfa)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-mfa': SdkAuthMfa
  }
}
