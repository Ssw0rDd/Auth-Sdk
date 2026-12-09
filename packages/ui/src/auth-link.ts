import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from 'lit'

import type { ChallengeMethod } from './auth-challenge.js'
import { LocaleController, msg } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/** Proof relayed to `POST /link/complete`. Secrets leave only through the event. */
export type LinkProof =
  | { kind: 'current_passkey_session' }
  | { kind: 'current_mfa_session' }
  | { kind: 'password'; password: string; secondFactorMethod?: ChallengeMethod; secondFactor?: string }

export interface LinkSubmitDetail {
  proof: LinkProof
}

const providerLabels: Readonly<Record<string, string>> = {
  google: 'Google',
  github: 'GitHub',
  microsoft: 'Microsoft',
  apple: 'Apple',
  linkedin: 'LinkedIn',
}

/**
 * Screen shown after an OAuth callback found an existing account with the same
 * verified email. The identity is **not** linked until the user proves control
 * of the local account; the link bearer stays server-side in the pending cookie.
 *
 * Two states: without a browser session, the host must sign the user in first
 * (`requireSignIn`); with a session, the component asks for fresh proof.
 */
export class SdkAuthLink extends LitElement {
  static properties = {
    busy: { type: Boolean, reflect: true },
    error: { type: String },
    heading: { type: String },
    providerId: { type: String, attribute: 'provider-id' },
    requireSignIn: { type: Boolean, attribute: 'require-sign-in' },
    proofMode: { type: String, attribute: 'proof-mode' },
    requireSecondFactor: { type: Boolean, attribute: 'require-second-factor' },
  }

  declare busy: boolean
  declare error: string
  declare heading: string
  declare providerId: string
  declare requireSignIn: boolean
  declare proofMode: 'session' | 'password'
  declare requireSecondFactor: boolean

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.busy = false
    this.error = ''
    this.heading = this.i18n.bind('heading', 'link.heading')
    this.providerId = ''
    this.requireSignIn = true
    this.proofMode = 'password'
    this.requireSecondFactor = false
  }

  protected updated(changed: PropertyValues<this>): void {
    super.updated(changed)
    if (changed.has('error') && this.error) {
      this.renderRoot.querySelector<HTMLElement>('#link-error')?.focus({ preventScroll: true })
    }
  }

  private submit(event: SubmitEvent): void {
    event.preventDefault()
    if (this.busy) return
    const form = event.currentTarget
    if (!(form instanceof HTMLFormElement) || !form.reportValidity()) return
    const data = new FormData(form)
    let proof: LinkProof
    if (this.proofMode === 'session') {
      proof = { kind: 'current_mfa_session' }
    } else {
      const password = String(data.get('password') ?? '')
      const secondFactor = String(data.get('secondFactor') ?? '').trim()
      const method = data.get('secondFactorMethod')
      proof = {
        kind: 'password',
        password,
        ...(this.requireSecondFactor && secondFactor
          ? { secondFactorMethod: method === 'recovery_code' ? 'recovery_code' : 'totp', secondFactor }
          : {}),
      }
    }
    form.reset()
    this.dispatchEvent(new CustomEvent<LinkSubmitDetail>('sdk-auth:link-submit', { bubbles: true, composed: true, detail: { proof } }))
  }

  private cancel(): void {
    if (this.busy) return
    this.dispatchEvent(new CustomEvent('sdk-auth:link-cancel', { bubbles: true, composed: true }))
  }

  protected render(): TemplateResult {
    const provider = providerLabels[this.providerId] ?? (this.providerId || msg('link.providerFallback'))
    return html`
      <section class="link" aria-busy=${String(this.busy)} aria-labelledby="link-heading">
        <div class="edge" aria-hidden="true"></div>
        <header><span class="index">${msg('link.index')}</span></header>
        <h2 id="link-heading">${this.heading}</h2>
        <p class="lede">${msg('link.lede', { provider })}</p>
        ${this.requireSignIn
          ? html`<p class="status">${msg('link.signInFirst')}</p>
              <slot name="sign-in"></slot>`
          : html`<form @submit=${this.submit} novalidate aria-labelledby="link-heading">
              ${this.proofMode === 'password'
                ? html`<div class="field">
                      <label for="password">${msg('common.currentPassword')}</label>
                      <input
                        id="password"
                        name="password"
                        type="password"
                        autocomplete="current-password"
                        aria-describedby=${this.error ? 'link-error' : nothing}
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
                            <input id="secondFactor" name="secondFactor" type="text" autocomplete="one-time-code" spellcheck="false" ?disabled=${this.busy} required />
                          </div>
                        </div>`
                      : nothing}`
                : html`<p class="status">${msg('common.sessionProof')}</p>`}
              ${this.error
                ? html`<p id="link-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
                : html`<p class="status" aria-live="polite">${this.busy ? msg('link.busy.status') : ''}</p>`}
              <button class="submit" type="submit" ?disabled=${this.busy}>
                <span>${this.busy ? msg('link.busy.button') : msg('link.submit', { provider })}</span>
              </button>
            </form>`}
        ${this.requireSignIn && this.error
          ? html`<p id="link-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
          : nothing}
        <button class="link-button" type="button" ?disabled=${this.busy} @click=${this.cancel}>${msg('link.decline')}</button>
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

    .link {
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

    button:disabled,
    input:disabled,
    select:disabled {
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

    @container (max-width: 430px) {
      .second-factor {
        grid-template-columns: 1fr;
      }
    }

    @media (forced-colors: active) {
      .submit,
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

if (!customElements.get('sdk-auth-link')) {
  customElements.define('sdk-auth-link', SdkAuthLink)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-link': SdkAuthLink
  }
}
