const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes, randomUUID } = require('node:crypto');
const { mkdtemp, rm, rmdir } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { NodeAuthService, migrateSqlite } = require(process.env.SDK_AUTH_NODE_BINDING || '..');

// The attack-signal counters: a closed set of series, all at zero at the
// start, one step per event, and no label carrying what the caller typed.
const value = (counters, name, labels = {}) =>
  counters.find(
    (counter) =>
      counter.name === name &&
      Object.keys(labels).length === Object.keys(counter.labels).length &&
      Object.entries(labels).every(([key, wanted]) => counter.labels[key] === wanted),
  )?.value;

async function exercise(database) {
  migrateSqlite(database);
  const service = new NodeAuthService({
    sqlitePath: database,
    activeKeyId: 'test-only',
    vaultKeys: [{ keyId: 'test-only', material: randomBytes(32) }],
  });
  try {
    const before = service.securityCounters();
    assert.ok(before.length > 0 && before.length < 60, `${before.length} series`);
    assert.ok(before.every((counter) => counter.value === 0));
    assert.ok(before.every((counter) => counter.name.endsWith('_total')));

    const realm = randomUUID();
    const email = 'maria.silva@example.com';
    const password = 'Correct-Horse-Battery-9';
    const user = await service.register(realm, email, password);
    await service.verifyEmail(realm, user.verificationToken);
    await assert.rejects(service.login(realm, email, 'Wrong-Horse-Battery-7', false));
    await assert.rejects(service.login(realm, 'canary.nobody@example.com', 'Wrong-Horse-Battery-7', false));
    const login = await service.login(realm, email, password, false);
    assert.equal(login.kind, 'authenticated');

    const after = service.securityCounters();
    assert.equal(value(after, 'sdk_auth_login_failures_total', { method: 'password' }), 2);
    assert.equal(value(after, 'sdk_auth_refresh_token_reuse_total'), 0);
    assert.equal(after.length, before.length);

    const rotated = await service.refresh(realm, login.authentication.refreshToken);
    assert.ok(rotated.accessToken);
    await assert.rejects(service.refresh(realm, login.authentication.refreshToken));
    assert.equal(value(service.securityCounters(), 'sdk_auth_refresh_token_reuse_total'), 1);

    // Nothing the caller typed becomes a name, a label or a value.
    const text = JSON.stringify(service.securityCounters());
    for (const canary of ['maria', 'canary', 'nobody', '@', 'Horse']) {
      assert.ok(!text.includes(canary), `${canary} in the counters`);
    }
  } finally {
    await service.close();
  }
}

if (process.argv[2] === '--fixture-child') {
  exercise(process.argv[3]).catch((error) => { console.error(error); process.exitCode = 1; });
} else {
  test('securityCounters counts attack signals with closed labels', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'sdk-auth-security-counters-'));
    const database = join(directory, 'auth.db');
    try {
      // A child process releases the SQLite handles on exit, before Windows cleanup.
      await promisify(execFile)(process.execPath, [__filename, '--fixture-child', database], { timeout: 60_000 });
    } finally {
      for (const suffix of ['', '-wal', '-shm']) await rm(database + suffix, { force: true });
      await rmdir(directory);
    }
  });
}
