import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { transform } from 'lightningcss'
import { build } from 'vite'
import { afterAll, describe, expect, it } from 'vitest'

import { squeezeLitCss } from './squeeze-lit-css.js'

const root = mkdtempSync(join(tmpdir(), 'squeeze-lit-css-'))
afterAll(() => rmSync(root, { recursive: true, force: true }))

async function bundle(name: string, source: string): Promise<string> {
  const dir = join(root, name, 'src')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, 'entry.ts'), source)
  const result = await build({
    configFile: false,
    logLevel: 'silent',
    root: join(root, name),
    plugins: [squeezeLitCss],
    build: {
      write: false,
      minify: false,
      lib: { entry: 'src/entry.ts', formats: ['es'] },
      rollupOptions: { external: ['lit'] },
    },
  })
  const outputs = Array.isArray(result) ? result.flatMap((r) => ('output' in r ? r.output : [])) : 'output' in result ? result.output : []
  const chunk = outputs.find((o) => o.type === 'chunk')
  if (chunk?.type !== 'chunk') throw new Error('no chunk')
  return chunk.code
}

const min = (css: string): string =>
  transform({ filename: 'x.css', code: Buffer.from(css), minify: true }).code.toString()

describe('squeezeLitCss', () => {
  it('shrinks a static css template to what lightningcss makes of it', async () => {
    const body = `
      /* a comment */
      :host { display: block; margin: 0.5rem 0 }
      .a::after { content: "a  b"; }
    `
    const code = await bundle('static', `import { css } from 'lit'\nexport const styles = css\`${body}\`\n`)
    const shipped = code.match(/css`([^`]*)`/u)?.[1]
    expect(shipped).toBe(min(body))
    expect(shipped).toContain('"a  b"')
  })

  it('leaves a template with an expression, an escape or another tag alone', async () => {
    const source = [
      "import { css } from 'lit'",
      'export const w = Math.random()',
      'export const withExpr = css`:host { width: ${w}px; }`',
      'export const withEscape = css`.a::before { content: "\\31  0"; }`',
      'export const other = String.raw`.b { color : red }`',
      '',
    ].join('\n')
    const code = await bundle('untouched', source)
    expect(code).toContain('css`:host { width: ${w}px; }`')
    expect(code).toContain('content: "\\31  0"')
    expect(code).toContain('.b { color : red }')
  })

  it('does not touch code that only mentions css` in a comment or a string', async () => {
    const source = [
      '// see foo.css` and the other one: bar.css`',
      "export const guard = (s: { current: boolean }): boolean => {",
      '  if (s.current) return false',
      '  return true',
      '}',
      'export const text = "x.css`" + "y"',
      '',
    ].join('\n')
    const code = await bundle('prose', source)
    expect(code).toContain('if (s.current) return false')
    expect(code).toContain('return true')
  })

  it('fails the build on CSS it cannot parse', async () => {
    await expect(bundle('broken', "import { css } from 'lit'\nexport const s = css`.a { color: red;; }}}{{`\n")).rejects.toThrow()
  })
})
