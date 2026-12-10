import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

import { afterEach, describe, expect, it, vi } from 'vitest'

import { SdkAuthLogin } from './auth-login.js'
import { SdkAuthRegister } from './auth-register.js'
import { SdkAuthSessions } from './auth-sessions.js'
import { themeScheme } from './theme-scheme.js'

const read = (name: string) => readFileSync(new URL(name, import.meta.url), 'utf8')
// The build minifies the templates (and so does the test run), so compare a
// normal form: no blanks around punctuation, no quotes, long hex colours.
const norm = (css: string): string =>
  css
    .replace(/\/\*[\s\S]*?\*\//gu, '')
    .replace(/\s+/gu, ' ')
    .replace(/ ?([{};:,()]) ?/gu, '$1')
    .replace(/['"]/gu, '')
    .toLowerCase()
    .replace(/#([0-9a-f])([0-9a-f])([0-9a-f])(?![0-9a-f])/gu, '#$1$1$2$2$3$3')
const schemeCss = norm(themeScheme.cssText)
const themeCss = norm(read('./theme.css'))

type Pair = { light: string; dark: string }

/** `--_x: var(--ska-x, light-dark(light, dark))` declarations of the `:host` block, by token. */
function palette(): Record<string, Pair> {
  const host = schemeCss.slice(schemeCss.indexOf(':host{') + 6, schemeCss.indexOf('}'))
  const out: Record<string, Pair> = {}
  for (const declaration of host.split(';')) {
    const match = /^--_[a-z-]+:var\((--ska-[a-z-]+),light-dark\((#[0-9a-f]{6}),(#[0-9a-f]{6})\)\)$/u.exec(declaration)
    if (match) out[match[1]!] = { light: match[2]!, dark: match[3]! }
  }
  return out
}

const hex = (value: string): [number, number, number] => {
  const h = /^#([0-9a-f]{6})$/iu.exec(value)?.[1]
  if (h === undefined) throw new Error(`not a hex colour: ${value}`)
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)) as [number, number, number]
}
const luminance = (rgb: [number, number, number]) => {
  const [r, g, b] = rgb.map((v) => {
    const c = v / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  }) as [number, number, number]
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}
const ratio = (a: string, b: string) => {
  const [hi, lo] = [luminance(hex(a)), luminance(hex(b))].sort((x, y) => y - x) as [number, number]
  return (hi + 0.05) / (lo + 0.05)
}

const colors = palette()

/**
 * The documented cascade, for the `color-scheme` a component ends up with and
 * the colour a token takes in it: a `--ska-*` the host set wins; otherwise
 * `data-theme` on the element, then `--ska-scheme` from an ancestor scope, then
 * the system preference (read through `matchMedia`).
 */
function scheme(host: { ownTheme?: 'light' | 'dark'; scope?: 'light' | 'dark' }): 'light' | 'dark' {
  if (host.ownTheme !== undefined) return host.ownTheme
  if (host.scope !== undefined) return host.scope
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
}
const resolve = (token: string, host: Parameters<typeof scheme>[0] & { set?: Record<string, string> }): string | undefined =>
  host.set?.[token] ?? colors[token]?.[scheme(host)]

function stubScheme(light: boolean): void {
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query === '(prefers-color-scheme: light)' ? light : false,
    media: query,
    addEventListener: () => {},
    removeEventListener: () => {},
  }))
}

afterEach(() => {
  vi.unstubAllGlobals()
  document.body.replaceChildren()
})

describe('theme palette', () => {
  it('has the twelve tokens, each a light and a dark colour', () => {
    expect(Object.keys(colors).sort()).toEqual(
      ['void', 'void-lift', 'iron', 'steel', 'ember', 'flare', 'bone', 'ash', 'mist', 'danger', 'control', 'on-ember'].map((n) => `--ska-${n}`).sort(),
    )
  })

  it('keeps the README table in step', () => {
    const readme = readFileSync(join(import.meta.dirname ?? __dirname, '../README.md'), 'utf8')
    for (const [token, pair] of Object.entries(colors)) {
      const row = readme.split('\n').find((line) => line.startsWith(`| \`${token}\``))
      expect(row, token).toBeDefined()
      expect(row!.toLowerCase(), token).toContain(`\`${pair.light}\` | \`${pair.dark}\``)
    }
  })

  it('keeps the forge preset dark tokens equal to the dark side', () => {
    for (const [token, pair] of Object.entries(colors)) {
      const declared = new RegExp(`${token}:(#[0-9a-f]{6});`, 'u').exec(themeCss)?.[1]
      if (declared !== undefined) expect(declared, token).toBe(pair.dark)
    }
  })

  it('stays at WCAG AA in both themes', () => {
    for (const side of ['light', 'dark'] as const) {
      const t = (name: string) => colors[`--ska-${name}`]![side]
      const surfaces = ['void', 'void-lift', 'iron', 'steel'].map(t)
      for (const surface of surfaces) {
        for (const text of ['bone', 'mist', 'ash', 'flare', 'danger']) {
          expect(ratio(t(text), surface), `${side} ${text} on ${surface}`).toBeGreaterThanOrEqual(4.5)
        }
        expect(ratio(t('control'), surface), `${side} control on ${surface}`).toBeGreaterThanOrEqual(3)
        expect(ratio(t('flare'), surface), `${side} focus ring on ${surface}`).toBeGreaterThanOrEqual(3)
        expect(ratio(t('ember'), surface), `${side} ember on ${surface}`).toBeGreaterThanOrEqual(3)
      }
      // The primary button: text on the ember fill (the gradient runs flare to ember).
      expect(ratio(t('on-ember'), t('ember'))).toBeGreaterThanOrEqual(4.5)
      expect(ratio(t('on-ember'), t('flare'))).toBeGreaterThanOrEqual(4.5)
    }
  })
})

describe('theme selection', () => {
  it('declares where the scheme comes from, in order of strength', () => {
    expect(schemeCss).toContain('color-scheme:var(--ska-scheme,light dark)')
    expect(schemeCss).toMatch(/:host\(\[data-theme=light\]\)\{color-scheme:light;?\}/u)
    expect(schemeCss).toMatch(/:host\(\[data-theme=dark\]\)\{color-scheme:dark;?\}/u)
    expect(themeCss).toMatch(/\[data-theme=light\]\{--ska-scheme:light;?\}/u)
    expect(themeCss).toMatch(/\[data-theme=dark\]\{--ska-scheme:dark;?\}/u)
  })

  it('follows prefers-color-scheme', () => {
    stubScheme(false)
    expect(resolve('--ska-void', {})).toBe('#050608')
    stubScheme(true)
    expect(resolve('--ska-void', {})).toBe('#f7f4ee')
    expect(resolve('--ska-bone', {})).toBe('#15171c')
  })

  it('lets data-theme on the element override the system preference and an ancestor', () => {
    stubScheme(true)
    expect(resolve('--ska-void', { ownTheme: 'dark' })).toBe('#050608')
    stubScheme(false)
    expect(resolve('--ska-void', { ownTheme: 'light' })).toBe('#f7f4ee')
    expect(resolve('--ska-void', { ownTheme: 'light', scope: 'dark' })).toBe('#f7f4ee')
  })

  it('lets an ancestor scope override the system preference', () => {
    stubScheme(false)
    expect(resolve('--ska-void', { scope: 'light' })).toBe('#f7f4ee')
    stubScheme(true)
    expect(resolve('--ska-void', { scope: 'dark' })).toBe('#050608')
  })

  it('lets a --ska-* token the host set win over every palette', () => {
    stubScheme(true)
    expect(resolve('--ska-ember', { ownTheme: 'light', set: { '--ska-ember': '#0a7cff' } })).toBe('#0a7cff')
  })

  it('paints no page without the forge opt-in', () => {
    expect(themeCss).not.toMatch(/(^|\})?:root\{/u)
  })

  it('reaches every component through the shared fragment', () => {
    for (const ctor of [SdkAuthLogin, SdkAuthRegister, SdkAuthSessions]) {
      expect((ctor.styles as unknown[]).includes(themeScheme), ctor.name).toBe(true)
    }
    const sources = readdirSync(import.meta.dirname ?? __dirname).filter((f) => /^auth-[a-z]+\.ts$/u.test(f))
    expect(sources).toHaveLength(11)
    for (const file of sources) {
      const source = read(`./${file}`)
      expect(source, file).toContain('themeScheme]')
      expect(source, file).not.toMatch(/color-scheme: dark/u)
      expect(source, file).not.toMatch(/--_[a-z-]+: var\(--ska-(void|iron|steel|ember|flare|bone|ash|mist|danger)/u)
    }
  })
})

describe('parts', () => {
  const names = (root: ShadowRoot | null) =>
    new Set([...(root?.querySelectorAll('[part]') ?? [])].flatMap((el) => el.getAttribute('part')!.split(' ')))

  it('names the form pieces of sign-in', async () => {
    const element = new SdkAuthLogin()
    element.error = 'Não foi possível entrar.'
    element.showPasskey = true
    document.body.append(element)
    await element.updateComplete
    const found = names(element.shadowRoot)
    for (const part of ['container', 'heading', 'form', 'field', 'label', 'input', 'checkbox', 'button-primary', 'button-secondary', 'error']) {
      expect(found.has(part), part).toBe(true)
    }
    expect(element.shadowRoot?.querySelector('[part="button-primary"]')?.getAttribute('type')).toBe('submit')
    expect(element.shadowRoot?.querySelector('[part="error"]')?.getAttribute('role')).toBe('alert')
    expect(element.shadowRoot?.querySelector('form')?.getAttribute('part')).toBe('form')
  })

  it('names the pieces of the other screens', async () => {
    const register = new SdkAuthRegister()
    const sessions = new SdkAuthSessions()
    sessions.error = 'Falhou.'
    document.body.append(register, sessions)
    await Promise.all([register.updateComplete, sessions.updateComplete])
    for (const part of ['container', 'heading', 'form', 'field', 'label', 'input', 'button-primary']) {
      expect(names(register.shadowRoot).has(part), `register ${part}`).toBe(true)
    }
    for (const part of ['container', 'heading', 'error']) {
      expect(names(sessions.shadowRoot).has(part), `sessions ${part}`).toBe(true)
    }
  })

  it('leaves no form control, label or button without a part', () => {
    const tag = /<(form|input|select|label|button)\b((?:[^>]|=>)*?)(?:\/>|>)/gu
    for (const file of readdirSync(import.meta.dirname ?? __dirname).filter((f) => /^auth-[a-z]+\.ts$/u.test(f))) {
      for (const match of read(`./${file}`).matchAll(tag)) {
        expect(match[2], `${file}: <${match[1]}> without part`).toMatch(/\bpart="/u)
      }
    }
  })
})
