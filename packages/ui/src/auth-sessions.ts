import { LitElement, css, html, nothing, type TemplateResult } from 'lit'

import { LocaleController, formatDateTime, msg } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/** One device session as the BFF exposes it. IDs are public handles, not bearers. */
export interface AccountSessionView {
  id: string
  current: boolean
  deviceName?: string | null
  createdAt: string
  lastSeenAt: string
  expiresAt: string
}

export interface RevokeSessionDetail {
  id: string
  current: boolean
}

/**
 * Lists the account's device sessions and lets the user revoke any of them.
 *
 * Revoking the current session is a sign-out; the host handles navigation after
 * the BFF clears the browser cookie. Nothing here needs fresh proof because the
 * BFF already requires an authenticated browser session and revocation only
 * reduces access.
 */
export class SdkAuthSessions extends LitElement {
  static properties = {
    busy: { type: Boolean, reflect: true },
    error: { type: String },
    heading: { type: String },
    sessions: { attribute: false },
    hasMore: { type: Boolean, attribute: 'has-more' },
    bulkActions: { type: Boolean, attribute: 'bulk-actions' },
  }

  declare busy: boolean
  declare error: string
  declare heading: string
  declare sessions: AccountSessionView[]
  declare hasMore: boolean
  /** Shows "sign out of other devices" and "sign out everywhere". */
  declare bulkActions: boolean

  private readonly i18n = new LocaleController(this)

  constructor() {
    super()
    this.busy = false
    this.error = ''
    this.heading = this.i18n.bind('heading', 'sessions.heading')
    this.sessions = []
    this.hasMore = false
    this.bulkActions = false
  }

  protected updated(changed: Map<PropertyKey, unknown>): void {
    super.updated(changed)
    if (changed.has('error') && this.error) {
      this.renderRoot.querySelector<HTMLElement>('#sessions-error')?.focus({ preventScroll: true })
    }
  }

  private revoke(session: AccountSessionView): void {
    if (this.busy) return
    this.dispatchEvent(
      new CustomEvent<RevokeSessionDetail>('sdk-auth:revoke-session', {
        bubbles: true,
        composed: true,
        detail: { id: session.id, current: session.current },
      }),
    )
  }

  private signal(name: 'sdk-auth:revoke-other-sessions' | 'sdk-auth:logout-everywhere'): void {
    if (this.busy) return
    this.dispatchEvent(new CustomEvent(name, { bubbles: true, composed: true }))
  }

  private loadMore(): void {
    if (this.busy) return
    this.dispatchEvent(new CustomEvent('sdk-auth:load-more-sessions', { bubbles: true, composed: true }))
  }

  protected render(): TemplateResult {
    return html`
      <section class="sessions" aria-busy=${String(this.busy)} aria-labelledby="sessions-heading">
        <div class="edge" aria-hidden="true"></div>
        <header><span class="index">${msg('sessions.index')}</span></header>
        <h2 id="sessions-heading">${this.heading}</h2>
        <p class="lede">${msg('sessions.lede')}</p>
        ${this.sessions.length === 0
          ? html`<p class="empty">${this.busy ? msg('sessions.loading') : msg('sessions.empty')}</p>`
          : html`<ul class="list" role="list">
              ${this.sessions.map(
                (session) => html`<li class=${session.current ? 'current' : ''}>
                  <div class="meta">
                    <span class="device">
                      ${session.deviceName || msg('common.device.unnamed')}
                      ${session.current ? html`<span class="badge">${msg('sessions.current')}</span>` : nothing}
                    </span>
                    <span class="dates">${msg('sessions.dates', {
                      lastSeenAt: formatDateTime(session.lastSeenAt),
                      expiresAt: formatDateTime(session.expiresAt),
                    })}</span>
                  </div>
                  <button
                    type="button"
                    class="revoke"
                    aria-label=${session.current
                      ? msg('sessions.signOut.label')
                      : msg('sessions.revoke.label', { device: session.deviceName || msg('common.device.unnamedInline') })}
                    ?disabled=${this.busy}
                    @click=${() => this.revoke(session)}
                  >
                    ${session.current ? msg('sessions.signOut') : msg('sessions.revoke')}
                  </button>
                </li>`,
              )}
            </ul>`}
        ${this.hasMore
          ? html`<button type="button" class="more" ?disabled=${this.busy} @click=${this.loadMore}>${msg('sessions.loadMore')}</button>`
          : nothing}
        ${this.bulkActions && this.sessions.length > 0
          ? html`<div class="bulk">
              ${this.hasMore || this.sessions.some((session) => !session.current)
                ? html`<button type="button" class="more" ?disabled=${this.busy}
                    @click=${() => this.signal('sdk-auth:revoke-other-sessions')}>${msg('sessions.revokeOthers')}</button>`
                : nothing}
              <button type="button" class="more danger" ?disabled=${this.busy}
                @click=${() => this.signal('sdk-auth:logout-everywhere')}>${msg('sessions.logoutEverywhere')}</button>
            </div>`
          : nothing}
        ${this.error
          ? html`<p id="sessions-error" class="error" role="alert" tabindex="-1"><span aria-hidden="true">!</span>${this.error}</p>`
          : html`<p class="status" aria-live="polite">${this.busy && this.sessions.length > 0 ? msg('sessions.refreshing') : ''}</p>`}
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

    button {
      font: inherit;
      touch-action: manipulation;
    }

    button:focus-visible {
      outline: 2px solid var(--_flare);
      outline-offset: 2px;
    }

    .sessions {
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

    li.current {
      border-color: color-mix(in srgb, var(--_ember) 60%, transparent);
    }

    .meta {
      display: grid;
      gap: 0.2rem;
      min-width: 0;
    }

    .device {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
      font-weight: 600;
    }

    .badge {
      padding: 0.1rem 0.5rem;
      border: 1px solid color-mix(in srgb, var(--_ember) 60%, transparent);
      border-radius: 999px;
      color: var(--_flare);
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

    .revoke,
    .more {
      min-height: 2.75rem;
      padding: 0 1rem;
      border: 1px solid color-mix(in srgb, var(--_ash) 35%, transparent);
      border-radius: 0.65rem;
      background: transparent;
      color: var(--_bone);
      cursor: pointer;
      transition: border-color 160ms var(--_ease);
    }

    .revoke:hover,
    .more:hover {
      border-color: var(--_ember);
    }

    .more {
      width: 100%;
      margin-top: 0.75rem;
    }

    .bulk {
      display: grid;
      gap: 0;
      margin-top: 0.5rem;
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

    @container (max-width: 430px) {
      li {
        flex-direction: column;
        align-items: stretch;
      }
    }

    @media (forced-colors: active) {
      .revoke,
      .more,
      .badge {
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

if (!customElements.get('sdk-auth-sessions')) {
  customElements.define('sdk-auth-sessions', SdkAuthSessions)
}

declare global {
  interface HTMLElementTagNameMap {
    'sdk-auth-sessions': SdkAuthSessions
  }
}
