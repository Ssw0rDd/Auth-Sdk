import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from 'lit'

import { LocaleController, msg, msgParts } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

export interface RecoveryRequestDetail {
  email: string
}

export interface RecoveryResetDetail {
  newPassword: string
}

type Stage = 'request' | 'sent' | 'reset' | 'done'

/**
 * Password recovery in two halves: ask for the link (generic response, never
 * reveals whether the address exists) and, on the page the link opens, set the
 * new password. The host passes the token to the connector from the URL; it
 * never enters this component's properties or markup.
 */
export class SdkAuthRecovery extends LitElement {
  static properties = {
    busy: { type: Boolean, reflect: true },
    error: { type: String },
    minPasswordLength: { type: Number, attribute: 'min-password-length' },
    stage: { attribute: false },
    sentTo: { state: true },
  }

  declare busy: boolean
  declare error: string
  declare minPasswordLength: number
  declare stage: Stage
  declare sentTo: string

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.busy = false
    this.error = ''
    this.minPasswordLength = 12
    this.stage = 'request'
    this.sentTo = ''
  }

  protected updated(changed: PropertyValues<this>): void {
    super.updated(changed)
    if (changed.has('error') && this.error) {
      this.renderRoot.querySelector<HTMLElement>('#recovery-error')?.focus({ preventScroll: true })
    }
  }

  markSent(email: string): void {
    this.sentTo = email
    this.stage = 'sent'
    this.error = ''
  }

  markDone(): void {
    this.stage = 'done'
    this.error = ''
  }

  private submitRequest(event: SubmitEvent): void {
    event.preventDefault()
    if (this.busy) return
    const form = event.currentTarget
    if (!(form instanceof HTMLFormElement) || !form.reportValidity()) return
    const email = String(new FormData(form).get('email') ?? '').trim()
    form.reset()
    this.dispatchEvent(new CustomEvent<RecoveryRequestDetail>('sdk-auth:recovery-request', { bubbles: true, composed: true, detail: { email } }))
  }

  private submitReset(event: SubmitEvent): void {
    event.preventDefault()
    if (this.busy) return
    const form = event.currentTarget
    if (!(form instanceof HTMLFormElement) || !form.reportValidity()) return
    const data = new FormData(form)
    const newPassword = String(data.get('newPassword') ?? '')
    if (newPassword !== String(data.get('confirmPassword') ?? '')) {
      this.error = msg('common.password.mismatch')
      return
    }
    if (newPassword.length < this.minPasswordLength) {
      this.error = msg('common.password.tooShort', { min: this.minPasswordLength })
      return
    }
    form.reset()
    this.dispatchEvent(new CustomEvent<RecoveryResetDetail>('sdk-auth:recovery-reset', { bubbles: true, composed: true, detail: { newPassword } }))
  }

  private renderStatus() {
    return this.error
      ? html`<p id="recovery-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
      : html`<p class="status" aria-live="polite">${this.busy ? msg('common.processing') : ''}</p>`
  }

  protected render(): TemplateResult {
    return html`
      <section class="recovery" aria-busy=${String(this.busy)} aria-labelledby="recovery-heading">
        <div class="edge" aria-hidden="true"></div>
        <header><span class="index">${msg('recovery.index')}</span></header>
        ${this.stage === 'request'
          ? html`<h2 id="recovery-heading">${msg('recovery.request.heading')}</h2>
              <p class="lede">${msg('recovery.request.lede')}</p>
              <form @submit=${this.submitRequest} novalidate>
                <div class="field">
                  <label for="email">${msg('common.email')}</label>
                  <input id="email" name="email" type="email" autocomplete="email" inputmode="email" spellcheck="false" ?disabled=${this.busy} required />
                </div>
                ${this.renderStatus()}
                <button class="submit" type="submit" ?disabled=${this.busy}><span>${this.busy ? msg('recovery.request.busy') : msg('recovery.request.submit')}</span></button>
              </form>`
          : this.stage === 'sent'
            ? html`<h2 id="recovery-heading">${msg('common.checkEmail')}</h2>
                <p class="lede">${msgParts('recovery.sent.lede', { email: html`<strong>${this.sentTo}</strong>` })}</p>
                ${this.renderStatus()}
                <button class="link-button" type="button" ?disabled=${this.busy} @click=${() => { this.stage = 'request'; this.sentTo = ''; this.error = '' }}>${msg('common.useAnotherEmail')}</button>`
            : this.stage === 'reset'
              ? html`<h2 id="recovery-heading">${msg('recovery.reset.heading')}</h2>
                  <p class="lede">${msg('recovery.reset.lede')}</p>
                  <form @submit=${this.submitReset} novalidate>
                    <div class="field">
                      <label for="newPassword">${msg('common.newPassword')}</label>
                      <input id="newPassword" name="newPassword" type="password" autocomplete="new-password" minlength=${this.minPasswordLength} ?disabled=${this.busy} required />
                    </div>
                    <div class="field">
                      <label for="confirmPassword">${msg('common.confirmNewPassword')}</label>
                      <input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" ?disabled=${this.busy} required />
                    </div>
                    ${this.renderStatus()}
                    <button class="submit" type="submit" ?disabled=${this.busy}><span>${this.busy ? msg('recovery.reset.busy') : msg('recovery.reset.submit')}</span></button>
                  </form>`
              : html`<h2 id="recovery-heading">${msg('recovery.done.heading')}</h2>
                  <p class="lede">${msg('recovery.done.lede')}</p>
                  <div class="alt"><slot name="sign-in"></slot></div>`}
        ${this.stage === 'done' ? nothing : html`<div class="alt"><slot name="back"></slot></div>`}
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
    input {
      font: inherit;
      touch-action: manipulation;
    }

    button:focus-visible {
      outline: 2px solid var(--_flare);
      outline-offset: 2px;
    }

    .recovery {
      position: relative;
      width: min(100%, 36rem);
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

    .lede,
    .status {
      margin: 0 0 1rem;
      color: var(--_mist);
      line-height: 1.5;
      overflow-wrap: anywhere;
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

    input {
      min-height: 2.75rem;
      padding: 0 0.85rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 35%, transparent);
      border-radius: 0.65rem;
      background: var(--_void);
      color: var(--_bone);
    }

    input:focus-visible {
      border-color: var(--_ember);
      outline: 2px solid color-mix(in srgb, var(--_ember) 45%, transparent);
      outline-offset: 2px;
    }

    .submit {
      width: 100%;
      min-height: 2.75rem;
      margin-top: 0.75rem;
      border: 1px solid transparent;
      border-radius: 0.65rem;
      background: linear-gradient(135deg, var(--_flare), var(--_ember));
      color: #140406;
      font-weight: 700;
      cursor: pointer;
    }

    .link-button {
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

    .alt {
      margin-top: 1.25rem;
      text-align: center;
      color: var(--_mist);
    }

    button:disabled,
    input:disabled {
      cursor: progress;
      opacity: 0.6;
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

    @media (forced-colors: active) {
      .submit,
      input {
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

if (!customElements.get('sdk-auth-recovery')) {
  customElements.define('sdk-auth-recovery', SdkAuthRecovery)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-recovery': SdkAuthRecovery
  }
}
