'use strict'
// The shipped loaders must not require a package under @sdk-auth/: the
// per-platform packages are not published, so a third party could register one
// of those names and have its native code loaded. scripts/release/build-native.mjs
// strips the requires napi-rs generates; this fails if one comes back.
const assert = require('node:assert/strict')
const { test } = require('node:test')
const fs = require('node:fs')
const path = require('node:path')

const root = path.join(__dirname, '..', '..', '..')
const packages = [path.join(root, 'crates', 'sdk-auth-node'), path.join(root, 'crates', 'sdk-auth-oauth-node')]

for (const directory of packages) {
  const manifest = require(path.join(directory, 'package.json'))
  test(`${manifest.name} ships no @sdk-auth/ platform require`, () => {
    assert.ok(manifest.files.includes('index.js'))
    const source = fs.readFileSync(path.join(directory, 'index.js'), 'utf8')
    assert.doesNotMatch(source, /require\(\s*[`'"]@sdk-auth\//u)
    assert.doesNotMatch(source, /resolveCandidate\(\s*[`'"]@sdk-auth\//u)
    assert.match(source, /NAPI_RS_NATIVE_LIBRARY_PATH/u)
    assert.match(source, /require\('\.\/[\w-]+\.[\w-]+\.node'\)/u)
  })
}

test('the strip script is idempotent and refuses a shape it does not know', async () => {
  const { stripPlatformRequires } = await import(
    require('node:url').pathToFileURL(path.join(root, 'scripts', 'release', 'strip-platform-requires.mjs')).href
  )
  for (const directory of packages) {
    const source = fs.readFileSync(path.join(directory, 'index.js'), 'utf8')
    const again = stripPlatformRequires(source, directory)
    assert.equal(again.removed, 0)
    assert.equal(again.source, source)
  }
  assert.throws(
    () => stripPlatformRequires("try {\n  require('@sdk-auth/node-linux-x64-gnu')\n} catch {}\n", 'sample'),
    /sample/u,
  )
})
