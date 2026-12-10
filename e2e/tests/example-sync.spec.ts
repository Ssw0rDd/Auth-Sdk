import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { expect, test } from '@playwright/test'

// The guide's code and the example's files must stay the same text: the example
// is "the runnable version" of the guide.
const root = resolve(import.meta.dirname, '../..')
const normalize = (text: string): string => text.replace(/\r\n/gu, '\n').trimEnd()
const guide = normalize(readFileSync(resolve(root, 'docs/guides/your-own-login-page.md'), 'utf8'))
const example = (file: string): string => normalize(readFileSync(resolve(root, 'examples/headless-login/src', file), 'utf8'))

/** Every ```ts block of the guide, with the line before it. */
function blocks(): Array<{ label: string; code: string }> {
  const found: Array<{ label: string; code: string }> = []
  const lines = guide.split('\n')
  for (let index = 0; index < lines.length; index += 1) {
    if (lines[index] !== '```ts') continue
    let end = index + 1
    while (lines[end] !== '```') end += 1
    found.push({ label: lines[index - 2] ?? '', code: lines.slice(index + 1, end).join('\n') })
    index = end
  }
  return found
}

test('the guide has the example files as code blocks, text for text', () => {
  const all = blocks()
  const labelled = (name: string) => all.filter((block) => block.label === `\`${name}\`:`)
  const [client, fetchFile] = labelled('auth.ts')
  expect(client, 'first auth.ts block (@sdk-auth/browser)').toBeDefined()
  expect(fetchFile, 'second auth.ts block (fetch)').toBeDefined()
  expect(client?.code).toBe(example('auth-client.ts'))
  expect(fetchFile?.code).toBe(example('auth-fetch.ts'))
  expect(labelled('page.ts')[0]?.code).toBe(example('page.ts'))
  const resetCode = all.find((block) => block.code.startsWith('// Reset by an eight-digit code'))
  expect(resetCode?.code).toBe(example('reset-code.ts'))
})
