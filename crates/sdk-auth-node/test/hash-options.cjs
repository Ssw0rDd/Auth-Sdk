const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes, randomUUID } = require('node:crypto');
const { mkdtemp, rm, rmdir } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { NodeAuthService, migrateSqlite } = require(process.env.SDK_AUTH_NODE_BINDING || '..');

// Options that reach the native service from the BFF: the hashing pool and the
// session floor. Out-of-range values must be refused at construction.
async function exercise(database) {
  migrateSqlite(database);
  const options = {
    sqlitePath: database,
    activeKeyId: 'test-only',
    vaultKeys: [{ keyId: 'test-only', material: randomBytes(32) }],
  };
  for (const extra of [{ maxConcurrentHashes: 0 }, { maxConcurrentHashes: 257 }]) {
    assert.throws(() => new NodeAuthService({ ...options, ...extra }), /maxConcurrentHashes/);
  }
  assert.throws(() => new NodeAuthService({ ...options, loginFailureFloorMs: 5001 }), /loginFailureFloorMs/);
  for (const limit of [9, 101]) {
    assert.throws(() => new NodeAuthService({ ...options, loginMaxConsecutiveFailures: limit }), /loginMaxConsecutiveFailures/);
  }
  // Only a root key signs the device tokens that let the owner past the limit.
  assert.throws(() => new NodeAuthService({ ...options, loginMaxConsecutiveFailures: 100 }), /device token key/);
  for (const extra of [{ hashQueueTimeoutMs: 99 }, { hashQueueTimeoutMs: 30001 }]) {
    assert.throws(() => new NodeAuthService({ ...options, ...extra }), /hashQueueTimeoutMs/);
  }
  assert.throws(() => new NodeAuthService({ ...options, sessionIssuedAfter: 'yesterday' }), /sessionIssuedAfter/);
  const ahead = new Date(Date.now() + 10 * 60_000).toISOString();
  assert.throws(() => new NodeAuthService({ ...options, sessionIssuedAfter: ahead }), /more than 5 minutes/);

  const realm = randomUUID();
  const password = 'a strong native hash options password';
  const limited = new NodeAuthService({ ...options, maxConcurrentHashes: 1, hashQueueTimeoutMs: 5000 });
  let token;
  try {
    const user = await limited.register(realm, 'floor@example.test', password);
    await limited.verifyEmail(realm, user.verificationToken);
    const login = await limited.login(realm, 'floor@example.test', password, false);
    assert.equal(login.kind, 'authenticated');
    token = login.authentication.accessToken;
    assert.equal(typeof await limited.validateAccess(realm, token), 'string');
    assert.equal(login.authentication.deviceToken, undefined);
  } finally {
    await limited.close();
  }
  // Strangers on ten networks reach the limit; the browser that signed in does not.
  const rooted = new NodeAuthService({
    sqlitePath: database,
    vaultKeys: options.vaultKeys,
    rootKeys: [{ generation: 1, material: randomBytes(32) }],
    activeGeneration: 1,
    loginMaxConsecutiveFailures: 10,
    loginFailureFloorMs: 0,
  });
  try {
    const login = (secret, network, deviceToken) =>
      rooted.login(realm, 'floor@example.test', secret, false, { networkHash: network }, undefined, deviceToken);
    const { authentication } = await login(password, 'home');
    assert.match(authentication.deviceToken, /^[A-Za-z0-9_-]{64}$/);
    const refreshed = await rooted.refresh(realm, authentication.refreshToken);
    assert.equal(refreshed.deviceToken, undefined);
    // Up to 6 from anywhere in 15 minutes, then the account slows down: the
    // limit itself is proved in login_ceiling.rs, with a clock.
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await assert.rejects(login('wrong password', `botnet-${attempt}`), /INVALID_CREDENTIALS/);
    }
    assert.equal((await login(password, 'home', authentication.deviceToken)).kind, 'authenticated');
  } finally {
    await rooted.close();
  }
  // A floor a few minutes ahead is accepted and rejects every earlier session.
  const floored = new NodeAuthService({ ...options, sessionIssuedAfter: new Date(Date.now() + 120_000).toISOString() });
  try {
    await assert.rejects(floored.validateAccess(realm, token), /SESSION_REVOKED/);
  } finally {
    await floored.close();
  }
}

if (process.argv[2] === '--fixture-child') {
  exercise(process.argv[3]).catch((error) => { console.error(error); process.exitCode = 1; });
} else {
  test('hashing pool and session floor options are validated and applied', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'sdk-auth-hash-options-'));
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
