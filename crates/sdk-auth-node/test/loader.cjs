'use strict'
// The loaders of both native packages, run on copies outside the repository so
// no built binary or installed platform package can satisfy them.
const assert = require('node:assert/strict')
const { spawnSync } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const packages = [
  path.join(__dirname, '..'),
  path.join(__dirname, '..', '..', 'sdk-auth-oauth-node'),
]

function load(directory, env = {}) {
  const result = spawnSync(
    process.execPath,
    [
      '-e',
      `try { require(${JSON.stringify(path.join(directory, 'loader.cjs'))}); console.log('{}') }
       catch (error) { console.log(JSON.stringify({ code: error.code, message: error.message })) }`,
    ],
    { encoding: 'utf8', env: { ...process.env, NAPI_RS_NATIVE_LIBRARY_PATH: '', ...env } },
  )
  assert.equal(result.status, 0, result.stderr)
  return JSON.parse(result.stdout)
}

for (const source of packages) {
  const name = require(path.join(source, 'package.json')).name
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'sdk-auth-loader-'))
  try {
    fs.copyFileSync(path.join(source, 'loader.cjs'), path.join(directory, 'loader.cjs'))
    fs.copyFileSync(path.join(source, 'index.js'), path.join(directory, 'index.js'))

    const missing = load(directory)
    assert.equal(missing.code, 'SDK_AUTH_NATIVE_BINDING_MISSING', `${name}: ${missing.message}`)
    assert.match(missing.message, /npm run build --workspace/)
    assert.match(missing.message, /See docs\/TROUBLESHOOTING\.md in the repository\.$/)

    // A binary that exists but cannot load, as when a shared library is absent.
    const broken = path.join(directory, 'broken.node')
    fs.writeFileSync(broken, 'not a shared library')
    const unloadable = load(directory, { NAPI_RS_NATIVE_LIBRARY_PATH: broken })
    assert.equal(unloadable.code, 'SDK_AUTH_NATIVE_BINDING_UNLOADABLE', `${name}: ${unloadable.message}`)
    assert.match(unloadable.message, /was found but did not load: /)
    assert.doesNotMatch(unloadable.message, /Prebuilt packages are not published/)
    assert.match(unloadable.message, /See docs\/TROUBLESHOOTING\.md in the repository\.$/)

    // Anything other than napi's "no binding" error passes through untouched.
    fs.writeFileSync(path.join(directory, 'index.js'), "throw new Error('index failed')")
    assert.deepEqual(load(directory), { message: 'index failed' })
  } finally {
    fs.rmSync(directory, { recursive: true, force: true })
  }
  console.log(`${name} loader: ok`)
}
