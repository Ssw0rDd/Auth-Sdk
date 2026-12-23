#!/usr/bin/env node
// Gzip size budget for each published entry point, measured the way an app's
// bundler ships it: the built entry is bundled again with rolldown (the
// bundler inside Vite), minified, and the entry chunk plus every chunk it
// imports statically is gzipped. Lazy `import()` chunks are not counted,
// since they load only when used. An entry whose own function always loads its
// lazy chunk sets `"includeLazy": true`: the entry chunk's own `import()`
// targets, and what they import statically, are counted too, so the split
// cannot hide that code.
// Bare imports (`lit`, `react`) stay external: they are the app's dependencies
// and are listed apart.
//
//   node scripts/bundle-budget.mjs            check against scripts/bundle-budget.json
//   node scripts/bundle-budget.mjs --report   print sizes without failing
//
// Run after `npm run build` of the packages.
import { existsSync, readFileSync } from 'node:fs'
import { dirname, isAbsolute, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

import { rolldown } from 'rolldown'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const budgets = JSON.parse(readFileSync(join(root, 'scripts/bundle-budget.json'), 'utf8'))
const report = process.argv.includes('--report')
const gzip = (code) => gzipSync(code, { level: 9 }).length

async function measure(file, platform, includeLazy) {
  if (file.endsWith('.css')) return { bytes: gzip(readFileSync(file)), chunks: 1, external: [] }
  const bundle = await rolldown({
    input: file,
    platform,
    external: (id) => !id.startsWith('.') && !isAbsolute(id),
    logLevel: 'silent',
  })
  try {
    const { output } = await bundle.generate({ format: 'es', minify: true })
    const chunks = new Map(output.filter((item) => item.type === 'chunk').map((chunk) => [chunk.fileName, chunk]))
    const entry = [...chunks.values()].find((chunk) => chunk.isEntry)
    if (!entry) throw new Error(`${file}: no entry chunk`)
    const counted = new Set()
    const external = new Set()
    const pending = [entry.fileName]
    while (pending.length > 0) {
      const name = pending.pop()
      if (counted.has(name)) continue
      const chunk = chunks.get(name)
      if (!chunk) {
        external.add(name)
        continue
      }
      counted.add(name)
      pending.push(...chunk.imports)
      // Only the entry's own lazy chunks: the lazy chunks those pull in (the
      // BFF's per-capability routes) still load only when used.
      if (includeLazy && name === entry.fileName) pending.push(...chunk.dynamicImports)
    }
    const bytes = [...counted].reduce((sum, name) => sum + gzip(chunks.get(name).code), 0)
    return { bytes, chunks: counted.size, external: [...external].sort() }
  } finally {
    await bundle.close()
  }
}

let failures = 0
const kb = (bytes) => (bytes / 1000).toFixed(2)
for (const [label, { file, platform = 'browser', maxGzipBytes, includeLazy = false }] of Object.entries(budgets)) {
  const path = join(root, file)
  if (!existsSync(path)) throw new Error(`${file} is missing; build the package first`)
  const { bytes, chunks, external } = await measure(path, platform, includeLazy)
  const over = bytes > maxGzipBytes
  if (over) failures += 1
  const deps = external.length > 0 ? `  (+ ${external.join(', ')})` : ''
  console.log(
    `${(over ? 'OVER' : 'ok').padEnd(4)} ${label.padEnd(16)} ${kb(bytes).padStart(6)} kB / ${kb(maxGzipBytes)} kB gzip, ${chunks} chunk(s)${deps}`,
  )
}
if (failures > 0 && !report) {
  console.error(`${failures} entry point(s) over budget`)
  process.exit(1)
}
