#!/usr/bin/env node
// Installs a packed NAPI package the way npm lays it out for a consumer and
// loads it through its `index.js` loader, with no override that would bypass
// platform resolution:
//
//   node_modules/<name>            from <name>-<version>.tgz
//   node_modules/<name>-<suffix>   from the platform tarball
//
// Then checks that the loaded binding exports every name `index.d.ts`
// declares, with the loader's version check on, so a main package and a
// platform package from different builds fail here.
//
//   node scripts/release/consumer-check.mjs <tarballs-dir> <package-name> <target>
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, normalize, sep } from 'node:path'
import { gunzipSync } from 'node:zlib'

import { platform } from './platforms.mjs'

const [tarballsDir, packageName, target] = process.argv.slice(2)
if (!tarballsDir || !packageName || !target) {
  console.error('usage: consumer-check.mjs <tarballs-dir> <package-name> <target>')
  process.exit(2)
}
const { suffix } = platform(target)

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

  const declarations = readFileSync(join(modules, ...packageName.split('/'), 'index.d.ts'), 'utf8')
  const expected = [...declarations.matchAll(/^export declare (?:class|function|const enum|enum|const) (\w+)/gm)].map(
    (match) => match[1],
  )
  if (expected.length === 0) throw new Error('index.d.ts declares no exports')

  const env = { ...process.env, NAPI_RS_ENFORCE_VERSION_CHECK: '1' }
  for (const name of ['NAPI_RS_NATIVE_LIBRARY_PATH', 'NAPI_RS_FORCE_WASI', 'SDK_AUTH_NODE_BINDING', 'SDK_AUTH_OAUTH_NODE_BINDING']) {
    delete env[name]
  }
  const probe = `
    const binding = require(${JSON.stringify(packageName)})
    const missing = ${JSON.stringify(expected)}.filter((name) => binding[name] === undefined)
    if (missing.length > 0) throw new Error('binding lacks ' + missing.join(', '))
    const resolved = require.resolve(${JSON.stringify(`${platformName}/package.json`)})
    console.log('loaded ' + ${JSON.stringify(packageName)} + ' through ' + resolved)
  `
  const result = spawnSync(process.execPath, ['-e', probe], { cwd: consumer, env, encoding: 'utf8' })
  process.stdout.write(result.stdout)
  process.stderr.write(result.stderr)
  if (result.status !== 0) process.exit(result.status ?? 1)
  console.log(`${packageName} (${suffix}): ${expected.length} exports present`)
} finally {
  rmSync(consumer, { recursive: true, force: true })
}
