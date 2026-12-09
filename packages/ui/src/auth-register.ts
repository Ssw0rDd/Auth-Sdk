import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from 'lit'

import { LocaleController, msg, msgParts } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

export interface RegisterSubmitDetail {
  email: string
  password: string
}

export interface ResendVerificationDetail {
  email: string
}

type Stage = 'form' | 'sent'

/**
 * Password registration with the generic "check your inbox" stage.
 *
 * The BFF answers the same way whether the address is new or already taken,
 * so this screen never says "account exists". The verification link arrives
 * by email through the trusted host; the browser never sees the token here.
 */
export class SdkAuthRegister extends LitElement {
  static properties = {
    busy: { type: Boolean, reflect: true },
    error: { type: String },
    heading: { type: String },
    minPasswordLength: { type: Number, attribute: 'min-password-length' },
    stage: { state: true },
    sentTo: { state: true },
  }

  declare busy: boolean
  declare error: string
  declare heading: string
  declare minPasswordLength: number
  declare stage: Stage
  declare sentTo: string

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.busy = false
    this.error = ''
    this.heading = this.i18n.bind('heading', 'register.heading')
    this.minPasswordLength = 12
    this.stage = 'form'
    this.sentTo = ''
  }

  protected updated(changed: PropertyValues<this>): void {
    super.updated(changed)
    if (changed.has('error') && this.error) {
      this.renderRoot.querySelector<HTMLElement>('#register-error')?.focus({ preventScroll: true })
    }
  }

  /** Switches to the generic confirmation stage. The host calls this after `register` resolves. */
  markSent(email: string): void {
    this.sentTo = email
    this.stage = 'sent'
    this.error = ''
  }

  /** Back to the form, for example after the user typed the wrong address. */
  reset(): void {
    this.stage = 'form'
    this.sentTo = ''
    this.error = ''
  }

  private submit(event: SubmitEvent): void {
    event.preventDefault()
    if (this.busy) return
    const form = event.currentTarget
    if (!(form instanceof HTMLFormElement) || !form.reportValidity()) return
    const data = new FormData(form)
    const email = String(data.get('email') ?? '').trim()
    const password = String(data.get('password') ?? '')
    const confirm = String(data.get('confirmPassword') ?? '')
    if (password !== confirm) {
      this.error = msg('common.password.mismatch')
      return
    }
    if (password.length < this.minPasswordLength) {
      this.error = msg('common.password.tooShort', { min: this.minPasswordLength })
      return
    }
    form.reset()
    this.dispatchEvent(new CustomEvent<RegisterSubmitDetail>('sdk-auth:register-submit', { bubbles: true, composed: true, detail: { email, password } }))
  }

  private resend(): void {
    if (this.busy || !this.sentTo) return
    this.dispatchEvent(new CustomEvent<ResendVerificationDetail>('sdk-auth:resend-verification', { bubbles: true, composed: true, detail: { email: this.sentTo } }))
  }

  protected render(): TemplateResult {
    return html`
      <section class="register" aria-busy=${String(this.busy)} aria-labelledby="register-heading">
        <div class="edge" aria-hidden="true"></div>
        <header><span class="index">${msg('register.index')}</span></header>
        ${this.stage === 'form'
          ? html`<h2 id="register-heading">${this.heading}</h2>
              <p class="lede">${msg('register.lede')}</p>
              <form @submit=${this.submit} novalidate>
                <div class="field">
                  <label for="email">${msg('common.email')}</label>
                  <input id="email" name="email" type="email" autocomplete="email" inputmode="email" spellcheck="false" ?disabled=${this.busy} required />
                </div>
                <div class="field">
                  <label for="password">${msg('register.password')}</label>
                  <input id="password" name="password" type="password" autocomplete="new-password" minlength=${this.minPasswordLength} aria-describedby="password-hint" ?disabled=${this.busy} required />
                  <span id="password-hint" class="hint">${msg('register.password.hint', { min: this.minPasswordLength })}</span>
                </div>
                <div class="field">
                  <label for="confirmPassword">${msg('register.confirmPassword')}</label>
                  <input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" ?disabled=${this.busy} required />
                </div>
                ${this.error
                  ? html`<p id="register-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
                  : html`<p class="status" aria-live="polite">${this.busy ? msg('register.busy.status') : ''}</p>`}
                <button class="submit" type="submit" ?disabled=${this.busy}><span>${this.busy ? msg('register.busy.button') : msg('register.submit')}</span></button>
              </form>
              <div class="alt"><slot name="sign-in"></slot></div>`
          : html`<h2 id="register-heading">${msg('common.checkEmail')}</h2>
              <p class="lede">${msgParts('register.sent.lede', { email: html`<strong>${this.sentTo}</strong>` })}</p>
              ${this.error
                ? html`<p id="register-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
                : html`<p class="status" aria-live="polite">${this.busy ? msg('register.resend.status') : ''}</p>`}
              <button class="submit" type="button" ?disabled=${this.busy} @click=${this.resend}><span>${this.busy ? msg('register.resend.busy') : msg('register.resend')}</span></button>
              <button class="link-button" type="button" ?disabled=${this.busy} @click=${this.reset}>${msg('common.useAnotherEmail')}</button>`}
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
    input {
      font: inherit;
      touch-action: manipulation;
    }

    button:focus-visible {
      outline: 2px solid var(--_flare);
      outline-offset: 2px;
    }

    .register {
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

    .hint {
      font-size: 0.78rem;
      color: var(--_ash);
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

if (!customElements.get('sdk-auth-register')) {
  customElements.define('sdk-auth-register', SdkAuthRegister)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-register': SdkAuthRegister
  }
}
