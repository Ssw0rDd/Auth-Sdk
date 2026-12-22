#!/usr/bin/env node
// Copies the cdylib that `cargo build --release --target <triple>` produced for
// a NAPI crate to `<out>/<binaryName>.<suffix>.node`, the name the package's
// `index.js` loader looks for, and prints its SHA-256.
//
//   node scripts/release/collect-native.mjs <crate-dir> <target> <cargo-target-dir> <out-dir>
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'

import { cdylibName, platform } from './platforms.mjs'

const [crateDir, target, cargoTargetDir, outDir] = process.argv.slice(2)
if (!crateDir || !target || !cargoTargetDir || !outDir) {
  console.error('usage: collect-native.mjs <crate-dir> <target> <cargo-target-dir> <out-dir>')
  process.exit(2)
}

const pkg = JSON.parse(readFileSync(join(crateDir, 'package.json'), 'utf8'))
const binaryName = pkg.napi?.binaryName
if (!binaryName) throw new Error(`${crateDir}/package.json has no napi.binaryName`)
if (!pkg.napi.targets?.includes(target)) throw new Error(`${target} is not in napi.targets`)

// Always a `--target` build: a host build under target/release could be any arch.
const source = join(cargoTargetDir, target, 'release', cdylibName(basename(resolve(crateDir)), target))
if (!existsSync(source)) throw new Error(`missing ${source}; build with --release --target ${target}`)

mkdirSync(outDir, { recursive: true })
const file = `${binaryName}.${platform(target).suffix}.node`
const destination = join(outDir, file)
copyFileSync(source, destination)
const digest = createHash('sha256').update(readFileSync(destination)).digest('hex')
console.log(`${digest}  ${file}`)
