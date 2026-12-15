import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

const read = (name: string) => readFileSync(new URL(name, import.meta.url), 'utf8')

describe('theme tokens', () => {
  it('names exactly the custom properties theme.css defines', () => {
    const defined = new Set([...read('./theme.css').matchAll(/^\s*(--ska-[a-z-]+):/gmu)].map((match) => match[1]))
    const typed = new Set([...read('./theme-tokens.ts').matchAll(/\| '(--ska-[a-z-]+)'/gu)].map((match) => match[1]))
    expect(defined.size).toBeGreaterThan(15)
    expect([...typed].sort()).toEqual([...defined].sort())
  })
})
