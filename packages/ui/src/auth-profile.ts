import { LitElement, css, html, nothing, type TemplateResult } from 'lit'

import { LocaleController, msg, msgParts } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/**
 * Fresh owner proof, built from the fields the screen shows: the current
 * password when the account has one, a fresh sign-in when it has none, plus
 * an authenticator code when MFA is enabled.
 */
export type ProfileProof =
  | { kind: 'password'; password: string; secondFactorMethod?: 'totp'; secondFactor?: string }
  | { kind: 'recent_sign_in'; secondFactorMethod?: 'totp'; secondFactor?: string }

export interface ProfileCapabilities {
  emailChange: boolean
  passwordSet: boolean
  dataExport: boolean
  deletion: boolean
}

export interface RequestEmailChangeDetail {
  newEmail: string
  proof: ProfileProof
}

export interface SetPasswordDetail {
  newPassword: string
  proof: ProfileProof
}

export interface ProofOnlyDetail {
  proof: ProfileProof
}

type ProfileAction = 'email' | 'password' | 'export' | 'delete'

const EVENTS: Record<ProfileAction, string> = {
  email: 'sdk-auth:request-email-change',
  password: 'sdk-auth:set-password',
  export: 'sdk-auth:export-data',
  delete: 'sdk-auth:delete-account',
}

/**
 * Address, first password, data export and account deletion.
 *
 * Every action asks for fresh proof in the same form: the current password
 * (or nothing, right after signing in, on an account without one) and an
 * authenticator code when MFA is on. The element only emits events; it keeps
 * no proof after the event and never talks to the network itself.
 */
export class SdkAuthProfile extends LitElement {
  static properties = {
    busy: { type: Boolean, reflect: true },
    error: { type: String },
    notice: { type: String },
    email: { type: String },
    hasPassword: { type: Boolean, attribute: 'has-password' },
    mfaEnabled: { type: Boolean, attribute: 'mfa-enabled' },
    capabilities: { attribute: false },
  }

  declare busy: boolean
  declare error: string
  /** Polite confirmation of the last action. */
  declare notice: string
  declare email: string
  declare hasPassword: boolean
  declare mfaEnabled: boolean
  declare capabilities: ProfileCapabilities

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.busy = false
    this.error = ''
    this.notice = ''
    this.email = ''
    this.hasPassword = true
    this.mfaEnabled = false
    this.capabilities = { emailChange: false, passwordSet: false, dataExport: false, deletion: false }
  }

  protected updated(changed: Map<PropertyKey, unknown>): void {
    super.updated(changed)
    if (changed.has('error') && this.error) {
      this.renderRoot.querySelector<HTMLElement>('#profile-error')?.focus({ preventScroll: true })
    }
  }

  /** Clears every secret field, after a submission and when the host asks. */
  clearSecrets(): void {
    for (const input of this.renderRoot.querySelectorAll<HTMLInputElement>('input[data-secret]')) input.value = ''
  }

  private proof(form: HTMLFormElement): ProfileProof | null {
    const field = (name: string) => form.querySelector<HTMLInputElement>(`input[name="${name}"]`)?.value ?? ''
    const code = field('code').trim()
    if (this.mfaEnabled && (code.length < 1 || code.length > 512)) return null
    const second = this.mfaEnabled ? { secondFactorMethod: 'totp' as const, secondFactor: code } : {}
    if (!this.hasPassword) return { kind: 'recent_sign_in', ...second }
    const password = field('password')
    if (password.length < 1 || password.length > 4_096) return null
    return { kind: 'password', password, ...second }
  }

  private submit(action: ProfileAction, event: SubmitEvent): void {
    event.preventDefault()
    if (this.busy) return
    const form = event.currentTarget as HTMLFormElement
    if (!form.reportValidity()) return
    const proof = this.proof(form)
    if (proof === null) {
      this.error = msg(this.mfaEnabled ? 'profile.proof.missingWithCode' : 'profile.proof.missing')
      return
    }
    let detail: RequestEmailChangeDetail | SetPasswordDetail | ProofOnlyDetail = { proof }
    if (action === 'email') {
      const newEmail = form.querySelector<HTMLInputElement>('input[name="newEmail"]')?.value.trim() ?? ''
      detail = { newEmail, proof }
    } else if (action === 'password') {
      const newPassword = form.querySelector<HTMLInputElement>('input[name="newPassword"]')?.value ?? ''
      detail = { newPassword, proof }
    }
    this.error = ''
    this.notice = ''
    this.dispatchEvent(new CustomEvent(EVENTS[action], { bubbles: true, composed: true, detail }))
    this.clearSecrets()
  }

  private proofFields(id: string) {
    return html`
      ${this.hasPassword
        ? html`<label for=${`${id}-password`}>${msg('common.currentPassword')}</label>
            <input id=${`${id}-password`} name="password" type="password" autocomplete="current-password"
              required maxlength="4096" data-secret ?disabled=${this.busy} />`
        : html`<p class="hint">${msg('profile.proof.noPassword')}</p>`}
      ${this.mfaEnabled
        ? html`<label for=${`${id}-code`}>${msg('profile.proof.code')}</label>
            <input id=${`${id}-code`} name="code" inputmode="numeric" autocomplete="one-time-code"
              required maxlength="512" data-secret ?disabled=${this.busy} />`
        : nothing}
    `
  }

  protected render(): TemplateResult {
    const caps = this.capabilities
    return html`
      <section class="profile" aria-busy=${String(this.busy)} aria-labelledby="profile-heading">
        <div class="edge" aria-hidden="true"></div>
        <header><span class="index">${msg('profile.index')}</span></header>
        <h2 id="profile-heading">${msg('profile.heading')}</h2>
        ${this.email
          ? html`<p class="lede">${msgParts('profile.account', { email: html`<strong>${this.email}</strong>` })}</p>`
          : nothing}

        ${caps.emailChange
          ? html`<form class="card" @submit=${(event: SubmitEvent) => this.submit('email', event)}>
              <h3>${msg('profile.email.heading')}</h3>
              <p class="hint">${msg('profile.email.hint')}</p>
              <label for="email-new">${msg('profile.email.label')}</label>
              <input id="email-new" name="newEmail" type="email" autocomplete="email" required
                minlength="3" maxlength="320" ?disabled=${this.busy} />
              ${this.proofFields('email')}
              <button type="submit" ?disabled=${this.busy}>${msg('profile.email.submit')}</button>
            </form>`
          : nothing}

        ${caps.passwordSet && !this.hasPassword
          ? html`<form class="card" @submit=${(event: SubmitEvent) => this.submit('password', event)}>
              <h3>${msg('profile.password.heading')}</h3>
              <p class="hint">${msg('profile.password.hint')}</p>
              <label for="password-new">${msg('common.newPassword')}</label>
              <input id="password-new" name="newPassword" type="password" autocomplete="new-password"
                required minlength="1" maxlength="4096" data-secret ?disabled=${this.busy} />
              ${this.proofFields('password')}
              <button type="submit" ?disabled=${this.busy}>${msg('profile.password.submit')}</button>
            </form>`
          : nothing}

        ${caps.dataExport
          ? html`<form class="card" @submit=${(event: SubmitEvent) => this.submit('export', event)}>
              <h3>${msg('profile.export.heading')}</h3>
              <p class="hint">${msg('profile.export.hint')}</p>
              ${this.proofFields('export')}
              <button type="submit" ?disabled=${this.busy}>${msg('profile.export.submit')}</button>
            </form>`
          : nothing}

        ${caps.deletion
          ? html`<form class="card danger-zone" @submit=${(event: SubmitEvent) => this.submit('delete', event)}>
              <h3>${msg('profile.delete.heading')}</h3>
              <p class="hint">${msg('profile.delete.hint')}</p>
              <label class="confirm">
                <input name="confirm" type="checkbox" required ?disabled=${this.busy} />
                ${msg('profile.delete.confirm')}
              </label>
              ${this.proofFields('delete')}
              <button type="submit" class="danger" ?disabled=${this.busy}>${msg('profile.delete.submit')}</button>
            </form>`
          : nothing}

        ${this.error
          ? html`<p id="profile-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
          : html`<p class="status" aria-live="polite">${this.busy ? msg('profile.busy') : this.notice}</p>`}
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

    .profile {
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
      margin: 0 0 0.35rem;
      font-size: 1.05rem;
    }

    .lede,
    .hint,
    .status {
      margin: 0 0 0.75rem;
      color: var(--_mist);
      line-height: 1.5;
      overflow-wrap: anywhere;
    }

    .card {
      display: grid;
      gap: 0.5rem;
      margin-top: 1rem;
      padding: 1rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 22%, transparent);
      border-radius: 0.75rem;
      background: color-mix(in srgb, var(--_steel) 55%, transparent);
    }

    .danger-zone {
      border-color: color-mix(in srgb, var(--_danger) 45%, transparent);
    }

    label {
      font-size: 0.85rem;
      color: var(--_mist);
    }

    .confirm {
      display: flex;
      gap: 0.5rem;
      align-items: flex-start;
      color: var(--_bone);
    }

    input:not([type='checkbox']) {
      min-height: 2.75rem;
      padding: 0 0.85rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 35%, transparent);
      border-radius: 0.65rem;
      background: var(--_void);
      color: var(--_bone);
      font: inherit;
    }

    input:focus-visible,
    button:focus-visible {
      outline: 2px solid var(--_flare);
      outline-offset: 2px;
    }

    button {
      min-height: 2.75rem;
      margin-top: 0.25rem;
      padding: 0 1rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 35%, transparent);
      border-radius: 0.65rem;
      background: transparent;
      color: var(--_bone);
      font: inherit;
      cursor: pointer;
      touch-action: manipulation;
      transition: border-color 160ms var(--_ease);
    }

    button:hover {
      border-color: var(--_ember);
    }

    .danger {
      border-color: color-mix(in srgb, var(--_danger) 55%, transparent);
      color: var(--_danger);
    }

    button:disabled {
      cursor: progress;
      opacity: 0.6;
    }

    .error {
      display: flex;
      gap: 0.5rem;
      margin: 0.75rem 0 0;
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
      button,
      input,
      .card {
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

if (!customElements.get('sdk-auth-profile')) {
  customElements.define('sdk-auth-profile', SdkAuthProfile)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-profile': SdkAuthProfile
  }
}
