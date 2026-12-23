#!/usr/bin/env node
// `napi build --platform --release <args>`, then strip-platform-requires.mjs on
// the generated index.js. The repo .npmrc sets ignore-scripts, so a `postbuild`
// hook would never run; the packages' build scripts call this wrapper instead.
// Run from the package directory (npm does that for workspace scripts).
//
// The CLI runs as `node <@napi-rs/cli bin.napi> ...` without a shell: every
// argument reaches napi as one argv entry, so a value with a space or a shell
// metacharacter is neither split nor interpreted.
import { spawnSync } from 'node:child_process'
import { readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { stripPlatformRequires } from './strip-platform-requires.mjs'

/** The `napi` entry file of the installed `@napi-rs/cli`. */
export function napiCli() {
  const manifest = createRequire(import.meta.url).resolve('@napi-rs/cli/package.json')
  const bin = JSON.parse(readFileSync(manifest, 'utf8')).bin
  const entry = typeof bin === 'string' ? bin : bin?.napi
  if (typeof entry !== 'string') throw new Error('@napi-rs/cli declares no `napi` bin')
  return resolve(dirname(manifest), entry)
}

/** Runs `napi build --platform --release <args>`; `options` go to `spawnSync`. */
export function runNapi(args, { cli = napiCli(), ...options } = {}) {
  return spawnSync(process.execPath, [cli, 'build', '--platform', '--release', ...args], {
    stdio: 'inherit',
    ...options,
  })
}

/** True when this file is the script node was started with, also through a junction or symlink. */
function isMain(url) {
  const entry = process.argv[1]
  if (entry === undefined) return false
  try {
    return realpathSync(fileURLToPath(url)) === realpathSync(entry)
  } catch {
    return false
  }
}

if (isMain(import.meta.url)) {
  const build = runNapi(process.argv.slice(2))
  if (build.error) throw build.error
  if (build.status !== 0) process.exit(build.status ?? 1)

  const { source, removed } = stripPlatformRequires(readFileSync('index.js', 'utf8'), 'index.js')
  if (removed > 0) writeFileSync('index.js', source)
  console.log(`index.js: removed ${removed} platform package require(s)`)
}
