import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from 'lit'

import type { ChallengeMethod } from './auth-challenge.js'
import { LocaleController, formatDate, msg } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/** One active external identity as the BFF exposes it. The subject is an opaque handle. */
export interface LinkedIdentityView {
  id: string
  providerId: string
  issuer: string
  subject: string
  verifiedEmail: string
  createdAt: string
  lastUsedAt?: string | null
}

/** Fresh proof the host must relay to the BFF; the component never stores it. */
export type UnlinkProof =
  | { kind: 'current_passkey_session' }
  | { kind: 'current_mfa_session' }
  | { kind: 'password'; password: string; secondFactorMethod?: ChallengeMethod; secondFactor?: string }

export interface UnlinkIdentityDetail {
  identity: Pick<LinkedIdentityView, 'id' | 'issuer' | 'subject'>
  proof: UnlinkProof
}

const providerLabels: Readonly<Record<string, string>> = {
  google: 'Google',
  github: 'GitHub',
  microsoft: 'Microsoft',
  apple: 'Apple',
  linkedin: 'LinkedIn',
}

function providerLabel(providerId: string): string {
  return providerLabels[providerId] ?? providerId
}

/**
 * Lists linked external identities and asks for fresh proof before unlinking one.
 *
 * The host decides whether the current session already counts as fresh proof
 * (`proofMode="session"`) or whether the password and, when enrolled, a second
 * factor must be typed (`proofMode="password"`). Secrets stay in the form and
 * leave only through the `sdk-auth:unlink-identity` event.
 */
export class SdkAuthIdentities extends LitElement {
  static properties = {
    busy: { type: Boolean, reflect: true },
    error: { type: String },
    heading: { type: String },
    identities: { attribute: false },
    proofMode: { type: String, attribute: 'proof-mode' },
    requireSecondFactor: { type: Boolean, attribute: 'require-second-factor' },
    selectedId: { state: true },
  }

  declare busy: boolean
  declare error: string
  declare heading: string
  declare identities: LinkedIdentityView[]
  declare proofMode: 'session' | 'password'
  declare requireSecondFactor: boolean
  declare selectedId: string

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.busy = false
    this.error = ''
    this.heading = this.i18n.bind('heading', 'identities.heading')
    this.identities = []
    this.proofMode = 'password'
    this.requireSecondFactor = false
    this.selectedId = ''
  }

  protected updated(changed: PropertyValues<this>): void {
    super.updated(changed)
    if (changed.has('identities') && !this.identities.some((identity) => identity.id === this.selectedId)) {
      this.selectedId = ''
    }
    if (changed.has('error') && this.error) {
      this.renderRoot.querySelector<HTMLElement>('#identities-error')?.focus({ preventScroll: true })
    }
  }

  private select(id: string): void {
    if (this.busy) return
    this.error = ''
    this.selectedId = this.selectedId === id ? '' : id
  }

  private submit(event: SubmitEvent): void {
    event.preventDefault()
    if (this.busy) return
    const form = event.currentTarget
    if (!(form instanceof HTMLFormElement) || !form.reportValidity()) return
    const identity = this.identities.find((candidate) => candidate.id === this.selectedId)
    if (!identity) return
    const data = new FormData(form)
    let proof: UnlinkProof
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
          ? {
              secondFactorMethod: method === 'recovery_code' ? 'recovery_code' : 'totp',
              secondFactor,
            }
          : {}),
      }
    }
    form.reset()
    this.dispatchEvent(
      new CustomEvent<UnlinkIdentityDetail>('sdk-auth:unlink-identity', {
        bubbles: true,
        composed: true,
        detail: {
          identity: { id: identity.id, issuer: identity.issuer, subject: identity.subject },
          proof,
        },
      }),
    )
  }

  protected render(): TemplateResult {
    const selected = this.identities.find((identity) => identity.id === this.selectedId)
    return html`
      <section class="identities" aria-busy=${String(this.busy)} aria-labelledby="identities-heading">
        <div class="edge" aria-hidden="true"></div>
        <header>
          <span class="index">${msg('identities.index')}</span>
        </header>
        <h2 id="identities-heading">${this.heading}</h2>
        <p class="lede">${msg('identities.lede')}</p>

        ${this.identities.length === 0
          ? html`<p class="empty">${msg('identities.empty')}</p>`
          : html`<ul class="list" role="list">
              ${this.identities.map(
                (identity) => html`<li class=${identity.id === this.selectedId ? 'selected' : ''}>
                  <div class="meta">
                    <span class="provider">${providerLabel(identity.providerId)}</span>
                    <span class="email">${identity.verifiedEmail}</span>
                    <span class="dates">${msg('identities.dates', {
                      createdAt: formatDate(identity.createdAt),
                      lastUsedAt: formatDate(identity.lastUsedAt),
                    })}</span>
                  </div>
                  <button
                    type="button"
                    class="unlink"
                    aria-pressed=${String(identity.id === this.selectedId)}
                    aria-describedby="identities-heading"
                    ?disabled=${this.busy}
                    @click=${() => this.select(identity.id)}
                  >
                    ${identity.id === this.selectedId ? msg('common.cancel') : msg('identities.unlink')}
                  </button>
                </li>`,
              )}
            </ul>`}

        ${selected
          ? html`<form @submit=${this.submit} novalidate aria-labelledby="unlink-heading">
              <h3 id="unlink-heading">${msg('identities.form.heading', { provider: providerLabel(selected.providerId) })}</h3>
              ${this.proofMode === 'password'
                ? html`<div class="field">
                      <label for="password">${msg('common.currentPassword')}</label>
                      <input
                        id="password"
                        name="password"
                        type="password"
                        autocomplete="current-password"
                        aria-describedby=${this.error ? 'identities-error' : nothing}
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
                              inputmode="text"
                              autocomplete="one-time-code"
                              spellcheck="false"
                              ?disabled=${this.busy}
                              required
                            />
                          </div>
                        </div>`
                      : nothing}`
                : html`<p class="status">${msg('common.sessionProof')}</p>`}
              ${this.error
                ? html`<p id="identities-error" class="error" role="alert" tabindex="-1">
                    <span aria-hidden="true">!</span>${this.error}
                  </p>`
                : html`<p class="status" aria-live="polite">${this.busy ? msg('identities.busy.status') : ''}</p>`}
              <button class="submit" type="submit" ?disabled=${this.busy}>
                <span>${this.busy ? msg('identities.busy.button') : msg('identities.submit')}</span>
              </button>
            </form>`
          : this.error
            ? html`<p id="identities-error" class="error" role="alert" tabindex="-1">
                <span aria-hidden="true">!</span>${this.error}
              </p>`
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

    .identities {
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

    li.selected {
      border-color: color-mix(in srgb, var(--_ember) 60%, transparent);
    }

    .meta {
      display: grid;
      gap: 0.2rem;
      min-width: 0;
    }

    .provider {
      font-weight: 600;
    }

    .email,
    .dates {
      color: var(--_mist);
      font-size: 0.85rem;
      overflow-wrap: anywhere;
    }

    .unlink,
    .submit {
      min-height: 2.75rem;
      padding: 0 1rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 35%, transparent);
      border-radius: 0.65rem;
      background: transparent;
      color: var(--_bone);
      cursor: pointer;
      transition: border-color 160ms var(--_ease), background 160ms var(--_ease);
    }

    .unlink:hover,
    .submit:hover {
      border-color: var(--_ember);
    }

    button:focus-visible {
      border-color: var(--_ember);
      outline: 2px solid var(--_flare);
      outline-offset: 2px;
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
      cursor: progress;
      opacity: 0.6;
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
      margin: 0 0 0.75rem;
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

      .second-factor {
        grid-template-columns: 1fr;
      }
    }

    @media (forced-colors: active) {
      .unlink,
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

if (!customElements.get('sdk-auth-identities')) {
  customElements.define('sdk-auth-identities', SdkAuthIdentities)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-identities': SdkAuthIdentities
  }
}
