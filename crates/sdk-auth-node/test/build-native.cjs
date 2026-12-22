'use strict'
// scripts/release/build-native.mjs runs napi without a shell: an argument that
// holds a space or a shell metacharacter must reach it as one argv entry.
const assert = require('node:assert/strict')
const { test } = require('node:test')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { pathToFileURL } = require('node:url')

test('every argument reaches napi as one argv entry', async () => {
  const { runNapi, napiCli } = await import(
    pathToFileURL(path.join(__dirname, '..', '..', '..', 'scripts', 'release', 'build-native.mjs')).href
  )
  assert.ok(fs.existsSync(napiCli()), 'the installed @napi-rs/cli bin exists')
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'sdk-auth-napi-'))
  try {
    const cli = path.join(directory, 'fake-napi.cjs')
    fs.writeFileSync(cli, 'process.stdout.write(JSON.stringify(process.argv.slice(2)))\n')
    const args = ['--features', 'two words', '--cfg', 'a&b;c$(d)', '', '"quoted"']
    const result = runNapi(args, { cli, stdio: 'pipe', encoding: 'utf8' })
    assert.equal(result.status, 0, result.stderr)
    assert.deepEqual(JSON.parse(result.stdout), ['build', '--platform', '--release', ...args])
  } finally {
    fs.rmSync(path.join(directory, 'fake-napi.cjs'), { force: true })
    fs.rmdirSync(directory)
  }
})
