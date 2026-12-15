#!/usr/bin/env node
// Fails unless a TypeScript package ships every file its package.json points
// at: each string leaf under `exports` (JS entry, .d.ts entry, openapi.yaml,
// theme.css, ...) plus `main`, `module` and `types` when present. The list is
// derived from the manifest, so it cannot drift from it.
//
// The repo .npmrc sets ignore-scripts=true, so `npm pack` never runs the
// `prepack` build. Build first (`npm run build`), then verify.
//
//   node scripts/release/verify-ts-package.mjs <package-dir> [tarball.tgz]
//
// Without a tarball the check uses `npm pack --dry-run --json`, which lists
// what a pack would contain without writing it.
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { gunzipSync } from 'node:zlib'

const [dir, tarball] = process.argv.slice(2)
if (!dir) {
  console.error('usage: verify-ts-package.mjs <package-dir> [tarball.tgz]')
  process.exit(2)
}

const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))

function leaves(value, out) {
  if (typeof value === 'string') out.add(value)
  else if (value && typeof value === 'object') for (const v of Object.values(value)) leaves(v, out)
  return out
}

const expected = new Set()
for (const field of ['main', 'module', 'types']) {
  if (typeof manifest[field] === 'string') expected.add(manifest[field])
}
leaves(manifest.exports, expected)
const paths = [...expected].map((p) => posix.normalize(p.replace(/^\.\//, '')))
if (paths.length === 0) {
  console.error(`${manifest.name}: package.json declares no entry points`)
  process.exit(1)
}
if (!paths.some((p) => p.endsWith('.js')) || !paths.some((p) => p.endsWith('.d.ts'))) {
  console.error(`${manifest.name}: package.json declares no JS entry or no .d.ts entry`)
  process.exit(1)
}

function tarNames(archive) {
  const data = gunzipSync(readFileSync(archive))
  const names = []
  for (let offset = 0; offset + 512 <= data.length; ) {
    const header = data.subarray(offset, offset + 512)
    if (header.every((b) => b === 0)) break
    const name = header.toString('utf8', 0, 100).replace(/\0.*$/, '')
    const prefix = header.toString('utf8', 345, 500).replace(/\0.*$/, '')
    const size = parseInt(header.toString('utf8', 124, 136).replace(/\0.*$/, '').trim() || '0', 8)
    const type = String.fromCharCode(header[156])
    if (type === '0' || type === '\0') names.push((prefix ? `${prefix}/${name}` : name).replace(/^package\//, ''))
    offset += 512 + Math.ceil(size / 512) * 512
  }
  return names
}

let shipped
if (tarball) {
  shipped = new Set(tarNames(tarball))
} else {
  const run = spawnSync('npm pack --dry-run --json --ignore-scripts', {
    cwd: dir,
    encoding: 'utf8',
    shell: true,
  })
  if (run.status !== 0) {
    console.error(`${manifest.name}: npm pack --dry-run failed`)
    process.exit(1)
  }
  shipped = new Set(JSON.parse(run.stdout)[0].files.map((f) => f.path))
}

const missing = paths.filter((p) => !shipped.has(p))
if (missing.length > 0) {
  console.error(`${manifest.name}: the package would ship without: ${missing.join(', ')}`)
  console.error('Run the package build before packing (prepack does not run under ignore-scripts).')
  process.exit(1)
}
console.log(`${manifest.name}: ${paths.length} declared files present`)
