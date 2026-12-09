import { LitElement, css, html, nothing, type TemplateResult } from 'lit'

import { SdkAuthMfa } from './auth-mfa.js'
import { SdkAuthPasskeys } from './auth-passkeys.js'
import { SdkAuthIdentities } from './auth-identities.js'
import { SdkAuthSessions } from './auth-sessions.js'
import { SdkAuthProfile } from './auth-profile.js'
import { LocaleController, msg, type SdkAuthMessageKey } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/**
 * The account screens, in the order the Account Center shows them. `profile`
 * (address, first password, export, deletion) is opt-in: add it to `sections`.
 */
export type AccountSection = 'mfa' | 'passkeys' | 'identities' | 'sessions' | 'profile'

const ALL_SECTIONS: readonly AccountSection[] = ['mfa', 'passkeys', 'identities', 'sessions', 'profile']
const DEFAULT_SECTIONS: readonly AccountSection[] = ['mfa', 'passkeys', 'identities', 'sessions']

/**
 * Account Center: one element that stacks second factor, passkeys, linked
 * identities and sessions. It owns no data and holds no proof; each child
 * screen keeps its own contract and `connectAuthAccount` wires the four
 * connectors to one client. `sections` narrows what is shown; order is fixed.
 */
export class SdkAuthAccount extends LitElement {
  static properties = {
    heading: { type: String },
    lede: { type: String },
    sections: { attribute: false },
  }

  declare heading: string
  declare lede: string
  declare sections: AccountSection[]

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.heading = this.i18n.bind('heading', 'account.heading')
    this.lede = this.i18n.bind('lede', 'account.lede')
    this.sections = [...DEFAULT_SECTIONS]
  }

  /** Child screens after the first render; `null` until then. */
  get mfa(): SdkAuthMfa | null {
    return this.renderRoot?.querySelector<SdkAuthMfa>('sdk-auth-mfa') ?? null
  }

  get passkeys(): SdkAuthPasskeys | null {
    return this.renderRoot?.querySelector<SdkAuthPasskeys>('sdk-auth-passkeys') ?? null
  }

  get identities(): SdkAuthIdentities | null {
    return this.renderRoot?.querySelector<SdkAuthIdentities>('sdk-auth-identities') ?? null
  }

  get profile(): SdkAuthProfile | null {
    return this.renderRoot?.querySelector<SdkAuthProfile>('sdk-auth-profile') ?? null
  }

  get sessions(): SdkAuthSessions | null {
    return this.renderRoot?.querySelector<SdkAuthSessions>('sdk-auth-sessions') ?? null
  }

  private visible(): AccountSection[] {
    const wanted = new Set(this.sections.filter((section) => ALL_SECTIONS.includes(section)))
    return ALL_SECTIONS.filter((section) => wanted.has(section))
  }

  /**
   * Fragment links cannot reach ids inside a shadow root, so the table of
   * contents scrolls and moves focus itself. The section wrapper takes focus
   * (`tabindex="-1"`) so keyboard and screen-reader users land on the heading.
   */
  private jump(section: AccountSection, event: Event): void {
    event.preventDefault()
    const target = this.renderRoot.querySelector<HTMLElement>(`#account-${section}`)
    if (!target) return
    const reduced = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches
    target.scrollIntoView({ block: 'start', behavior: reduced ? 'auto' : 'smooth' })
    target.focus({ preventScroll: true })
  }

  protected render(): TemplateResult {
    const sections = this.visible()
    return html`
      <div class="account">
        <header>
          <h1 id="account-heading">${this.heading}</h1>
          ${this.lede ? html`<p class="lede">${this.lede}</p>` : nothing}
        </header>
        <nav aria-label=${msg('account.nav')}>
          <ul class="toc">
            ${sections.map(
              (section) => html`
                <li>
                  <a href=${`#account-${section}`} @click=${(event: Event) => this.jump(section, event)}>
                    ${sectionLabel(section)}
                  </a>
                </li>
              `,
            )}
          </ul>
        </nav>
        <div class="stack" role="list" aria-labelledby="account-heading">
          ${sections.map(
            (section) => html`
              <div class="section" role="listitem" id=${`account-${section}`} tabindex="-1">
                ${renderSection(section)}
              </div>
            `,
          )}
        </div>
      </div>
    `
  }

  static styles = css`
    :host {
      --_bone: var(--ska-bone, #f3efe8);
      --_ash: var(--ska-ash, #8b929e);
      --_mist: var(--ska-mist, #b6bcc6);
      --_flare: var(--ska-flare, #ff6a5c);
      display: block;
      container-type: inline-size;
      color: var(--_bone);
      font-family: var(--ska-font-body, system-ui, sans-serif);
    }

    :host([hidden]) {
      display: none;
    }

    *,
    *::before,
    *::after {
      box-sizing: border-box;
    }

    .account {
      display: grid;
      gap: 1.5rem;
      width: min(100%, 40rem);
    }

    h1 {
      margin: 0;
      font-family: var(--ska-font-display, inherit);
      font-size: clamp(1.7rem, 5cqi, 2.4rem);
      line-height: 1.05;
      letter-spacing: -0.02em;
    }

    .lede {
      margin: 0.6rem 0 0;
      color: var(--_mist);
      line-height: 1.5;
    }

    .toc {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem 1rem;
      margin: 0;
      padding: 0;
      list-style: none;
      font-size: 0.85rem;
    }

    .toc a {
      display: inline-flex;
      align-items: center;
      min-height: 2.75rem;
      color: var(--_ash);
      text-decoration: none;
      border-bottom: 1px solid transparent;
    }

    .toc a:hover,
    .toc a:focus-visible {
      color: var(--_bone);
      border-bottom-color: var(--_flare);
      outline: none;
    }

    .toc a:focus-visible {
      outline: 2px solid var(--_flare);
      outline-offset: 2px;
    }

    .stack {
      display: grid;
      gap: 1.5rem;
    }

    .section {
      scroll-margin-top: 1rem;
      outline: none;
    }

    .section:focus-visible {
      outline: 2px solid var(--_flare);
      outline-offset: 4px;
      border-radius: var(--ska-radius, 1.15rem);
    }
  `
}

const SECTION_LABELS: Readonly<Record<AccountSection, SdkAuthMessageKey>> = {
  mfa: 'account.section.mfa',
  passkeys: 'account.section.passkeys',
  identities: 'account.section.identities',
  sessions: 'account.section.sessions',
  profile: 'account.section.profile',
}

function sectionLabel(section: AccountSection): string {
  return msg(SECTION_LABELS[section])
}

function renderSection(section: AccountSection) {
  switch (section) {
    case 'mfa':
      return html`<sdk-auth-mfa></sdk-auth-mfa>`
    case 'passkeys':
      return html`<sdk-auth-passkeys></sdk-auth-passkeys>`
    case 'identities':
      return html`<sdk-auth-identities></sdk-auth-identities>`
    case 'sessions':
      return html`<sdk-auth-sessions></sdk-auth-sessions>`
    case 'profile':
      return html`<sdk-auth-profile></sdk-auth-profile>`
  }
}

if (!customElements.get('sdk-auth-account')) {
  customElements.define('sdk-auth-account', SdkAuthAccount)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-account': SdkAuthAccount
  }
}
