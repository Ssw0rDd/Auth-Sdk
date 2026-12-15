#!/usr/bin/env node
// napi-rs generates an `index.js` that, after the local `./<name>.<platform>.node`
// lookup, also requires `@sdk-auth/<package>-<platform>` (and a WASI package).
// None of those packages is published yet, so a third party could register one
// of the names and have its native code loaded by a user's `require`.
//
// This script removes those fallbacks and keeps the local binary lookups and
// `NAPI_RS_NATIVE_LIBRARY_PATH`. It is idempotent (a file that is already
// stripped is left alone) and fails loudly when the generated shape is not the
// one it knows, so a napi-rs upgrade cannot silently leave a require behind.
// Delete it, and the `build-native.mjs` wrapper, once the per-platform
// packages are published under names this project owns.
//
//   node scripts/release/strip-platform-requires.mjs <index.js> [...]
import { readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const PLATFORM_REQUIRE = /^(\s*)const binding = require\('@sdk-auth\/[A-Za-z0-9-]+'\)$/u
const PLATFORM_WASI = "__napiWasiResolveCandidate('@sdk-auth/"

export function stripPlatformRequires(source, label = 'index.js') {
  const crlf = source.includes('\r\n')
  const lines = source.replace(/\r\n/gu, '\n').split('\n')
  const kept = []
  let removed = 0
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]
    const match = PLATFORM_REQUIRE.exec(line)
    if (match) {
      // The napi shape: `try {` / const binding / version const / if { throw } / return binding / `} catch (e) {` / push / `}`.
      const indent = match[1]
      const open = kept.pop()
      if (open !== `${indent.slice(2)}try {`) throw new Error(`${label}: unexpected shape before line ${i + 1}`)
      let j = i
      while (j < lines.length && lines[j] !== `${indent.slice(2)}} catch (e) {`) j += 1
      if (
        j >= lines.length ||
        lines[j + 1] !== `${indent}loadErrors.push(e)` ||
        lines[j + 2] !== `${indent.slice(2)}}` ||
        !lines.slice(i, j).some((entry) => entry.trim() === 'return binding')
      ) {
        throw new Error(`${label}: unexpected shape of the platform require at line ${i + 1}`)
      }
      i = j + 2
      removed += 1
    } else if (line.includes(PLATFORM_WASI)) {
      // The WASI package candidate: an `if (...) {` block two spaces deep.
      let start = kept.length - 1
      while (start >= 0 && kept[start] !== '  if (!wasiBindingLoaded && (!__napiWasiFlavorRequested || __napiWasiFlavor === "wasm32-wasi")) {') {
        start -= 1
      }
      let end = i
      while (end < lines.length && lines[end] !== '  }') end += 1
      if (start < 0 || end >= lines.length) throw new Error(`${label}: unexpected shape of the WASI candidate at line ${i + 1}`)
      kept.length = start
      i = end
      removed += 1
    } else {
      kept.push(line)
    }
  }
  const out = kept.join('\n')
  if (/require\(\s*[`'"]@sdk-auth\//u.test(out) || /['"`]@sdk-auth\/[^'"`]*-(?:[a-z0-9]+-)?[a-z0-9]+['"`]/u.test(out.replace(/package\.json/gu, ''))) {
    throw new Error(`${label}: a package under @sdk-auth/ is still referenced after stripping`)
  }
  if (!out.includes('NAPI_RS_NATIVE_LIBRARY_PATH') || !/require\('\.\/[\w-]+\.[\w-]+\.node'\)/u.test(out)) {
    throw new Error(`${label}: the local binary lookups are missing; the generated shape changed`)
  }
  return { source: crlf ? out.replace(/\n/gu, '\r\n') : out, removed }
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
  const files = process.argv.slice(2)
  if (files.length === 0) {
    console.error('usage: strip-platform-requires.mjs <index.js> [...]')
    process.exit(2)
  }
  for (const file of files) {
    const { source, removed } = stripPlatformRequires(readFileSync(file, 'utf8'), file)
    if (removed > 0) writeFileSync(file, source)
    console.log(`${file}: removed ${removed} platform package require(s)`)
  }
}
