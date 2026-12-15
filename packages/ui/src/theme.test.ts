import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import { describe, expect, it } from 'vitest'

const here = import.meta.dirname ?? __dirname
const css = readFileSync(join(here, 'theme.css'), 'utf8')

describe('theme.css', () => {
  it('applies the forge preset only under an explicit opt-in scope', () => {
    const globalRules = css
      .replace(/\/\*[\s\S]*?\*\//gu, '')
      .split('}')
      .map((block) => block.trim())
      .filter((block) => block.length > 0)
      .map((block) => block.split('{')[0]!.trim())
    const scopedToForge = (selector: string) =>
      selector.split(',').every((part) => /ska-forge|data-ska-theme/u.test(part))
    for (const selector of globalRules) {
      if (/background|color-scheme/u.test(css.slice(css.indexOf(selector)).split('}')[0] ?? '')) {
        expect(scopedToForge(selector), `${selector} paints the page without opt-in`).toBe(true)
      }
    }
    expect(css).toMatch(/\.ska-forge,\s*\[data-ska-theme='forge'\]\s*\{/u)
    expect(css).not.toMatch(/^:root\s*\{/mu)
    expect(css).not.toMatch(/^body\s*\{/mu)
  })

  it('keeps the component fallbacks in sync with the preset tokens', () => {
    const preset = Object.fromEntries(
      [...css.matchAll(/--(ska-[a-z-]+):\s*(#[0-9a-f]{6});/gu)].map((match) => [match[1], match[2]]),
    )
    const component = readFileSync(join(here, 'auth-login.ts'), 'utf8')
    for (const [token, value] of Object.entries(preset)) {
      const fallback = new RegExp(`var\\(--${token},\\s*(#[0-9a-f]{6})\\)`, 'u').exec(component)
      if (fallback) expect(fallback[1], token).toBe(value)
    }
  })
})
