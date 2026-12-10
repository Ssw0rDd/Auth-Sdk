'use strict'
// Runs each napi-generated loader inside a vm, for every target the release
// builds (gnu and musl on Linux) and for platforms it does not, with a fake
// `process`, `fs` and `child_process`. Whatever the loader asks `require` for
// must be a local `./...` file, `fs` or `child_process`: a bare package name
// would let a registry squatter put native code in the process.
const assert = require('node:assert/strict')
const { test } = require('node:test')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')

const packages = [
  { directory: path.join(__dirname, '..'), binaryName: 'sdk-auth-node' },
  { directory: path.join(__dirname, '..', '..', 'sdk-auth-oauth-node'), binaryName: 'sdk-auth-oauth-node' },
]

// scripts/release/platforms.mjs: the eight release targets and their file suffix.
const TARGETS = [
  { platform: 'win32', arch: 'x64', suffix: 'win32-x64-msvc' },
  { platform: 'win32', arch: 'arm64', suffix: 'win32-arm64-msvc' },
  { platform: 'darwin', arch: 'x64', suffix: 'darwin-x64' },
  { platform: 'darwin', arch: 'arm64', suffix: 'darwin-arm64' },
  { platform: 'linux', arch: 'x64', libc: 'gnu', suffix: 'linux-x64-gnu' },
  { platform: 'linux', arch: 'x64', libc: 'musl', suffix: 'linux-x64-musl' },
  { platform: 'linux', arch: 'arm64', libc: 'gnu', suffix: 'linux-arm64-gnu' },
  { platform: 'linux', arch: 'arm64', libc: 'musl', suffix: 'linux-arm64-musl' },
]

const OTHERS = []
for (const platform of ['win32', 'darwin', 'linux', 'freebsd', 'android', 'sunos', 'aix', 'openbsd']) {
  for (const arch of ['x64', 'arm64', 'arm', 'ia32', 'riscv64', 'ppc64', 's390x', 'loong64', 'mips']) {
    for (const libc of platform === 'linux' ? ['gnu', 'musl'] : [undefined]) OTHERS.push({ platform, arch, libc })
  }
}

function run(source, { platform, arch, libc }) {
  const asked = []
  const missing = (id) => Object.assign(new Error(`Cannot find module '${id}'`), { code: 'MODULE_NOT_FOUND' })
  const fakeRequire = (id) => {
    asked.push(id)
    if (id === 'fs') {
      return {
        readFileSync: () => {
          if (libc === undefined) throw new Error('ENOENT')
          return libc === 'musl' ? 'musl ldd' : 'GNU ldd'
        },
      }
    }
    if (id === 'child_process') return { execSync: () => (libc === 'musl' ? 'musl libc' : 'glibc') }
    throw missing(id)
  }
  fakeRequire.resolve = (id) => {
    asked.push(id)
    throw missing(id)
  }
  const sandbox = {
    require: fakeRequire,
    module: { exports: {} },
    process: { platform, arch, env: {}, config: { variables: {} }, versions: {} },
    __dirname: '/nonexistent',
    console,
    Error,
  }
  let thrown
  try {
    vm.runInNewContext(source, sandbox, { timeout: 5_000 })
  } catch (error) {
    thrown = error
  }
  return { asked, thrown }
}

const allowed = (id) => id === 'fs' || id === 'child_process' || /^\.\/[\w.-]+$/u.test(id)

for (const { directory, binaryName } of packages) {
  const source = fs.readFileSync(path.join(directory, 'index.js'), 'utf8')

  test(`${binaryName}: the loader asks for its own file on each release target`, () => {
    for (const target of TARGETS) {
      const { asked, thrown } = run(source, target)
      const label = `${target.platform}-${target.arch}${target.libc ? `-${target.libc}` : ''}`
      assert.ok(thrown, `${label}: nothing may load without a binary`)
      assert.match(String(thrown.message), /Cannot find native binding/u, label)
      assert.ok(asked.includes(`./${binaryName}.${target.suffix}.node`), `${label}: asked ${asked.join(', ')}`)
      for (const id of asked) assert.ok(allowed(id), `${label}: unexpected specifier ${id}`)
    }
  })

  test(`${binaryName}: no platform or architecture reaches a package name`, () => {
    for (const target of OTHERS) {
      const { asked } = run(source, target)
      for (const id of asked) {
        assert.ok(allowed(id), `${target.platform}-${target.arch}-${target.libc}: unexpected specifier ${id}`)
      }
    }
  })
}
