#!/usr/bin/env node
// Every crate under crates/ ships its own copy of LICENSE-MIT and LICENSE-APACHE:
// Apache-2.0 requires the license text to travel with each distribution, and
// `cargo package` only packs files inside the crate directory. This fails when a
// crate lacks a copy or a copy differs from the one at the repository root
// (line endings aside: core.autocrlf changes them in a Windows working tree).
//
//   node scripts/check-license-copies.mjs
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const licenses = ['LICENSE-MIT', 'LICENSE-APACHE']
const text = (path) => readFileSync(path, 'utf8').replace(/\r\n/g, '\n')

const problems = []
for (const entry of readdirSync(join(root, 'crates'), { withFileTypes: true })) {
  const dir = join('crates', entry.name)
  if (!entry.isDirectory() || !existsSync(join(root, dir, 'Cargo.toml'))) continue
  for (const license of licenses) {
    const copy = join(dir, license)
    if (!existsSync(join(root, copy))) {
      problems.push(`${copy} is missing: copy ${license} from the repository root`)
    } else if (text(join(root, copy)) !== text(join(root, license))) {
      problems.push(`${copy} differs from ${license}: copy it again from the repository root`)
    }
  }
}
if (problems.length > 0) {
  console.error(problems.join('\n'))
  process.exit(1)
}
console.log(`license copies match the root in every crate (${licenses.join(', ')})`)
