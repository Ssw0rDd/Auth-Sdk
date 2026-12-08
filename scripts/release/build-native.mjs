#!/usr/bin/env node
// `napi build --platform --release <args>`, then strip-platform-requires.mjs on
// the generated index.js. The repo .npmrc sets ignore-scripts, so a `postbuild`
// hook would never run; the packages' build scripts call this wrapper instead.
// Run from the package directory (npm does that for workspace scripts).
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'

import { stripPlatformRequires } from './strip-platform-requires.mjs'

// npm puts node_modules/.bin on PATH; the shim is a .cmd on Windows.
const build = spawnSync(['napi', 'build', '--platform', '--release', ...process.argv.slice(2)].join(' '), {
  stdio: 'inherit',
  shell: true,
})
if (build.status !== 0) process.exit(build.status ?? 1)

const { source, removed } = stripPlatformRequires(readFileSync('index.js', 'utf8'), 'index.js')
if (removed > 0) writeFileSync('index.js', source)
console.log(`index.js: removed ${removed} platform package require(s)`)
