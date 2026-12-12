const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes } = require('node:crypto');
const { mkdtemp, rm, rmdir } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { NodeAuthService, migrateSqlite } = require(process.env.SDK_AUTH_NODE_BINDING || '..');

// Session presets: aal1 (default) takes remember-me, aal2 and aal3 ignore it, and a
// time outside the preset fails at construction with MISCONFIGURED naming the option.
async function exercise(database) {
  migrateSqlite(database);
  const options = {
    sqlitePath: database,
    activeKeyId: 'test-only',
    vaultKeys: [{ keyId: 'test-only', material: randomBytes(32) }],
  };
  const open = async (extra, check) => {
    const service = new NodeAuthService({ ...options, ...extra });
    try { await check(service); } finally { await service.close(); }
  };
  await open({}, (service) => assert.equal(service.rememberMeAvailable(), true));
  await open({ sessionPreset: 'custom', idleTimeoutSeconds: 0 }, (service) => assert.equal(service.rememberMeAvailable(), true));
  await open({ sessionPreset: 'aal2' }, (service) => assert.equal(service.rememberMeAvailable(), false));
  await open({ sessionPreset: 'aal3', sessionTtlSeconds: 3600, idleTimeoutSeconds: 600 }, (service) => assert.equal(service.rememberMeAvailable(), false));

  const refused = [
    [{ sessionPreset: 'aal4' }, /MISCONFIGURED:.*sessionPreset/],
    [{ sessionPreset: 'aal2', rememberMeTtlSeconds: 43200 }, /MISCONFIGURED:.*SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS/],
    [{ sessionPreset: 'aal2', sessionTtlSeconds: 86401 }, /MISCONFIGURED:.*SDK_AUTH_SESSION_TTL_SECONDS/],
    [{ sessionPreset: 'aal3', idleTimeoutSeconds: 901 }, /MISCONFIGURED:.*SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS/],
    [{ idleTimeoutSeconds: 0 }, /MISCONFIGURED:.*SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS/],
  ];
  for (const [extra, pattern] of refused) {
    assert.throws(() => new NodeAuthService({ ...options, ...extra }), pattern, JSON.stringify(extra));
  }
  // The message never carries the value.
  assert.throws(() => new NodeAuthService({ ...options, sessionPreset: 'aal2', sessionTtlSeconds: 86401 }), (error) => !/86401/.test(String(error.message)));
}

if (process.argv[2] === '--fixture-child') {
  exercise(process.argv[3]).catch((error) => { console.error(error); process.exitCode = 1; });
} else {
  test('session presets: remember-me and the limits of each level', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'sdk-auth-session-preset-'));
    const database = join(directory, 'auth.db');
    try {
      await promisify(execFile)(process.execPath, [__filename, '--fixture-child', database], { timeout: 120_000 });
    } finally {
      for (const suffix of ['', '-wal', '-shm']) await rm(database + suffix, { force: true });
      await rmdir(directory);
    }
  });
}
