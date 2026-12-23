import { transform } from 'lightningcss'
import type { Plugin } from 'vite'

interface TemplateNode {
  type: string
  start: number
  end: number
  tag?: { type: string; name?: string }
  quasi?: { start: number; end: number; expressions: unknown[]; quasis: unknown[] }
  [key: string]: unknown
}

function collectCssTemplates(node: unknown, found: TemplateNode[]): void {
  if (Array.isArray(node)) {
    for (const child of node) collectCssTemplates(child, found)
    return
  }
  if (node === null || typeof node !== 'object') return
  const candidate = node as TemplateNode
  if (candidate.type === 'TaggedTemplateExpression' && candidate.tag?.type === 'Identifier' && candidate.tag.name === 'css') {
    found.push(candidate)
  }
  for (const key of Object.keys(candidate)) {
    if (key !== 'type' && key !== 'start' && key !== 'end') collectCssTemplates(candidate[key], found)
  }
}

const minifyCss = (css: string): string =>
  transform({ filename: 'component.css', code: Buffer.from(css), minify: true }).code.toString()

/**
 * Minifies the CSS inside Lit `css` templates with lightningcss: the JS
 * minifier leaves template text alone, and the styles of every component ship
 * in the entry chunk. Only a tagged template whose tag is the identifier `css`
 * and that has no `${}` is touched, found through the AST (never by pattern
 * on the source); anything else, including a template with an escape, stays as
 * written. A template that does not parse as CSS, or a `css` template that
 * could not be handled at all, fails the build.
 */
export const squeezeLitCss: Plugin = {
  name: 'squeeze-lit-css',
  enforce: 'pre',
  transform(code, id) {
    if (!/\/src\/[^/]+\.ts$/u.test(id) || id.endsWith('.test.ts')) return null
    if (!code.includes('css`')) return null
    const templates: TemplateNode[] = []
    collectCssTemplates(this.parse(code, { lang: 'ts' }), templates)
    let out = ''
    let last = 0
    for (const { quasi } of templates) {
      if (quasi === undefined) throw new Error(`squeeze-lit-css: unexpected css node in ${id}`)
      if (quasi.expressions.length > 0) continue
      const raw = code.slice(quasi.start + 1, quasi.end - 1)
      if (raw.includes('\\')) continue
      const body = minifyCss(raw)
      if (/[`\\]|\$\{/u.test(body)) {
        throw new Error(`squeeze-lit-css: minified CSS is not template-safe in ${id}`)
      }
      out += code.slice(last, quasi.start + 1) + body
      last = quasi.end - 1
    }
    if (last === 0) return null
    return { code: out + code.slice(last), map: null }
  },
}
