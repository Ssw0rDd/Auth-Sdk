#!/usr/bin/env node
// Unpacks a packed NAPI package and its platform package the way npm lays them
// out for a consumer, and loads the main package through its shipped loader:
//
//   node_modules/<name>            from <name>-<version>.tgz
//   node_modules/<name>-<suffix>   from the platform tarball
//
// Since 0.9 the shipped loaders try no platform package (none of those names is
// owned yet, so a plain `require` of one is a dependency-confusion vector), so
// the main package cannot find the platform package by itself. This script
// therefore does the finding: it points NAPI_RS_NATIVE_LIBRARY_PATH at the .node
// that the platform tarball ships. What it proves, in order:
//
//   - the main tarball carries no binary and its loader requires no @sdk-auth/ package;
//   - the main package pins the platform package as an exact optionalDependency,
//     and name, version, os, cpu and libc of the platform package match;
//   - the .node from the platform tarball loads through the main package's loader
//     and exports every name `index.d.ts` declares.
//
// The napi version check (NAPI_RS_ENFORCE_VERSION_CHECK) lived in the platform
// package branch of the generated loader, which is gone; the version equality
// above replaces it.
//
//   node scripts/release/consumer-check.mjs <tarballs-dir> <package-name> <target>
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, normalize, sep } from 'node:path'
import { gunzipSync } from 'node:zlib'

import { platform } from './platforms.mjs'

const [tarballsDir, packageName, target] = process.argv.slice(2)
if (!tarballsDir || !packageName || !target) {
  console.error('usage: consumer-check.mjs <tarballs-dir> <package-name> <target>')
  process.exit(2)
}
const { suffix, os, cpu, libc } = platform(target)

function tarball(name) {
  const prefix = `${name.replace('@', '').replace('/', '-')}-`
  const matches = readdirSync(tarballsDir).filter(
    (file) => file.startsWith(prefix) && /^\d/.test(file.slice(prefix.length)) && file.endsWith('.tgz'),
  )
  if (matches.length !== 1) throw new Error(`expected one tarball for ${name}, found ${matches.join(', ') || 'none'}`)
  return join(tarballsDir, matches[0])
}

// Minimal ustar/pax reader: npm pack writes regular files under `package/`.
function extract(file, destination) {
  const data = gunzipSync(readFileSync(file))
  let offset = 0
  let paxPath = null
  while (offset + 512 <= data.length) {
    const header = data.subarray(offset, offset + 512)
    if (header.every((byte) => byte === 0)) break
    const text = (start, length) => header.subarray(start, start + length).toString('utf8').replace(/\0.*$/s, '')
    const size = Number.parseInt(text(124, 12).trim() || '0', 8)
    const type = text(156, 1) || '0'
    const body = data.subarray(offset + 512, offset + 512 + size)
    offset += 512 + Math.ceil(size / 512) * 512
    if (type === 'x') {
      const match = /\d+ path=([^\n]*)\n/.exec(body.toString('utf8'))
      paxPath = match ? match[1] : null
      continue
    }
    if (type === 'g') continue
    const prefix = text(345, 155)
    const name = paxPath ?? (prefix ? `${prefix}/${text(0, 100)}` : text(0, 100))
    paxPath = null
    if (type !== '0') continue
    const relative = normalize(name.split('/').slice(1).join('/'))
    if (!relative || isAbsolute(relative) || relative.split(sep).includes('..')) {
      throw new Error(`unsafe path in ${file}: ${name}`)
    }
    const path = join(destination, relative)
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, body)
  }
}

const consumer = mkdtempSync(join(tmpdir(), 'sdk-auth-consumer-'))
try {
  const modules = join(consumer, 'node_modules')
  extract(tarball(packageName), join(modules, ...packageName.split('/')))
  const platformName = `${packageName}-${suffix}`
  extract(tarball(platformName), join(modules, ...platformName.split('/')))

  const mainDir = join(modules, ...packageName.split('/'))
  const platformDir = join(modules, ...platformName.split('/'))
  const main = JSON.parse(readFileSync(join(mainDir, 'package.json'), 'utf8'))
  const native = JSON.parse(readFileSync(join(platformDir, 'package.json'), 'utf8'))
  const problems = []
  if (main.name !== packageName) problems.push(`main package is named ${main.name}`)
  if (native.name !== platformName) problems.push(`platform package is named ${native.name}`)
  if (native.version !== main.version) problems.push(`platform version ${native.version} differs from main ${main.version}`)
  if (main.optionalDependencies?.[platformName] !== main.version) {
    problems.push(`main package does not pin ${platformName} at exactly ${main.version}`)
  }
  if (JSON.stringify(native.os) !== JSON.stringify([os]) || JSON.stringify(native.cpu) !== JSON.stringify([cpu])) {
    problems.push(`platform package os/cpu ${native.os}/${native.cpu} is not ${os}/${cpu}`)
  }
  if (JSON.stringify(native.libc ?? null) !== JSON.stringify(libc ? [libc] : null)) problems.push('platform package libc mismatch')
  const nodeFiles = (dir) => readdirSync(dir).filter((file) => file.endsWith('.node'))
  if (nodeFiles(mainDir).length > 0) problems.push(`main package ships a binary: ${nodeFiles(mainDir).join(', ')}`)
  if (nodeFiles(platformDir).length !== 1 || nodeFiles(platformDir)[0] !== native.main) {
    problems.push('platform package must ship exactly the .node its "main" names')
  }
  const loaders = readdirSync(mainDir).filter((file) => /\.(?:c|m)?js$/.test(file))
  for (const file of loaders) {
    if (/(?:require|resolve\w*)\(\s*['"`]@sdk-auth\//.test(readFileSync(join(mainDir, file), 'utf8'))) {
      problems.push(`${file} requires a package under @sdk-auth/`)
    }
  }
  const binary = join(platformDir, native.main ?? '')
  if (!existsSync(binary)) problems.push(`missing ${binary}`)
  if (problems.length > 0) throw new Error(`${packageName}: ${problems.join('; ')}`)

  const declarations = readFileSync(join(mainDir, 'index.d.ts'), 'utf8')
  const expected = [...declarations.matchAll(/^export declare (?:class|function|const enum|enum|const) (\w+)/gm)].map(
    (match) => match[1],
  )
  if (expected.length === 0) throw new Error('index.d.ts declares no exports')

  const env = { ...process.env, NAPI_RS_NATIVE_LIBRARY_PATH: binary }
  for (const name of ['NAPI_RS_FORCE_WASI', 'NAPI_RS_WASI_FLAVOR', 'SDK_AUTH_NODE_BINDING', 'SDK_AUTH_OAUTH_NODE_BINDING']) {
    delete env[name]
  }
  const probe = `
    const binding = require(${JSON.stringify(packageName)})
    const missing = ${JSON.stringify(expected)}.filter((name) => binding[name] === undefined)
    if (missing.length > 0) throw new Error('binding lacks ' + missing.join(', '))
    console.log('loaded ' + ${JSON.stringify(packageName)} + ' from ' + process.env.NAPI_RS_NATIVE_LIBRARY_PATH)
  `
  const result = spawnSync(process.execPath, ['-e', probe], { cwd: consumer, env, encoding: 'utf8' })
  process.stdout.write(result.stdout)
  process.stderr.write(result.stderr)
  if (result.status !== 0) process.exit(result.status ?? 1)
  console.log(`${packageName}@${main.version} (${suffix}): ${expected.length} exports present`)
} finally {
  rmSync(consumer, { recursive: true, force: true })
}
