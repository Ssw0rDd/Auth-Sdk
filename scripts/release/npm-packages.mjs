#!/usr/bin/env node
// Lays out the npm packages of one NAPI crate for release:
//
//   <out>/<name>-<suffix>/  one package per platform, holding only its .node
//   <out>/<name>/           the main package: loader, types and licenses, with
//                           every platform package as an exact optionalDependency
//
// `npm pack` each directory afterwards. The main package never carries a
// binary, so `npm install` fetches only the one that matches the machine.
// Until the @sdk-auth scope is owned the shipped loaders do not look the platform
// package up (see docs/RELEASE.md); consumer-check.mjs loads it by path.
//
//   node scripts/release/npm-packages.mjs <crate-dir> <native-dir> <out-dir> [--allow-missing]
//
// --allow-missing skips platforms without a binary (local checks only; the
// release workflow requires all of them).
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { platform } from './platforms.mjs'

const args = process.argv.slice(2)
const allowMissing = args.includes('--allow-missing')
const [crateDir, nativeDir, outDir] = args.filter((arg) => !arg.startsWith('--'))
if (!crateDir || !nativeDir || !outDir) {
  console.error('usage: npm-packages.mjs <crate-dir> <native-dir> <out-dir> [--allow-missing]')
  process.exit(2)
}

const pkg = JSON.parse(readFileSync(join(crateDir, 'package.json'), 'utf8'))
const { binaryName, packageName = pkg.name, targets = [] } = pkg.napi ?? {}
if (!binaryName || targets.length === 0) throw new Error(`${crateDir}: napi.binaryName and napi.targets are required`)
const shortName = packageName.split('/').pop()
const licenses = ['LICENSE-APACHE', 'LICENSE-MIT']

function writePackage(dir, manifest, files) {
  rmSync(dir, { recursive: true, force: true })
  mkdirSync(dir, { recursive: true })
  for (const [from, name] of files) copyFileSync(from, join(dir, name))
  writeFileSync(join(dir, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`)
}

const optionalDependencies = {}
for (const target of targets) {
  const { suffix, os, cpu, libc } = platform(target)
  const file = `${binaryName}.${suffix}.node`
  const binary = join(nativeDir, file)
  if (!existsSync(binary)) {
    if (allowMissing) continue
    throw new Error(`missing ${binary}`)
  }
  const name = `${packageName}-${suffix}`
  writePackage(
    join(outDir, `${shortName}-${suffix}`),
    {
      name,
      version: pkg.version,
      description: `${packageName} native binary for ${suffix}`,
      homepage: pkg.homepage,
      bugs: pkg.bugs,
      repository: pkg.repository,
      license: pkg.license,
      os: [os],
      cpu: [cpu],
      ...(libc ? { libc: [libc] } : {}),
      main: file,
      files: [file, ...licenses],
      engines: pkg.engines,
      publishConfig: pkg.publishConfig,
    },
    [[binary, file], ...licenses.map((license) => [join(crateDir, license), license])],
  )
  optionalDependencies[name] = pkg.version
}
if (Object.keys(optionalDependencies).length === 0) throw new Error('no platform binary found')

const { scripts, devDependencies, overrides, ...published } = pkg
const mainFiles = pkg.files.filter((file) => !file.endsWith('.node'))
writePackage(
  join(outDir, shortName),
  { ...published, files: mainFiles, optionalDependencies },
  mainFiles.map((file) => [join(crateDir, file), file]),
)
console.log(`${packageName}@${pkg.version}: ${Object.keys(optionalDependencies).length} platform package(s)`)
