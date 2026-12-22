'use strict'
// The package declares `exports`: its root is the loader, which turns a
// missing or unloadable binary into a typed error, and the generated
// `index.js` is not reachable by name. A file inside the package resolves the
// package by its own name (self-reference), so this runs without node_modules.
const assert = require('node:assert/strict')
const { join } = require('node:path')
const { test } = require('node:test')

const root = join(__dirname, '..')

test('the package root resolves to the loader', () => {
  assert.equal(require.resolve('@sdk-auth/oauth-node'), join(root, 'loader.cjs'))
})

test('deep imports of the generated index.js are not exported', () => {
  for (const specifier of ['@sdk-auth/oauth-node/index.js', '@sdk-auth/oauth-node/index', '@sdk-auth/oauth-node/loader.cjs']) {
    assert.throws(() => require.resolve(specifier), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' }, specifier)
  }
})

test('package.json stays reachable for tooling', () => {
  assert.equal(require.resolve('@sdk-auth/oauth-node/package.json'), join(root, 'package.json'))
})
