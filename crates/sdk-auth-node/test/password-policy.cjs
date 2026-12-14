const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes, randomUUID } = require('node:crypto');
const { mkdtemp, rm, rmdir } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { NodeAuthService, migrateSqlite } = require(process.env.SDK_AUTH_NODE_BINDING || '..');

// The password policy the BFF reaches through the binding: `checkPassword`
// answers before any breach lookup, with one reason from a closed set and
// nothing of the password or the words it matched.
// The whole message is the code and the reason: nothing else is appended.
const message = (reason) => `INVALID_INPUT:password_rejected:${reason}`;
const refused = (reason) => (error) => error.message === message(reason);

async function exercise(database) {
  migrateSqlite(database);
  const options = {
    sqlitePath: database,
    activeKeyId: 'test-only',
    vaultKeys: [{ keyId: 'test-only', material: randomBytes(32) }],
  };
  for (const extra of [{ passwordMinLength: 7 }, { passwordMinLength: 65 }]) {
    assert.throws(
      () => new NodeAuthService({ ...options, ...extra }),
      (error) => /^MISCONFIGURED:passwordMinLength/.test(error.message) && !error.message.includes('65'),
    );
  }
  for (const words of [Array(101).fill('orbit'), ['zq'], ['zq'.repeat(33)]]) {
    assert.throws(
      () => new NodeAuthService({ ...options, passwordContextWords: words }),
      (error) => /^MISCONFIGURED:passwordContextWords/.test(error.message) && !error.message.includes('zq'),
    );
  }
  // The check after a sign-in runs in the Rust server: the binding has no
  // breach source, so it refuses a policy that asks for it, and accepts
  // `off`. Names are case-sensitive and the days 1 to 90.
  for (const extra of [{ compromisedPassword: 'on' }, { compromisedPassword: 'FLAG' }]) {
    assert.throws(
      () => new NodeAuthService({ ...options, ...extra }),
      (error) => error.message === 'MISCONFIGURED:compromisedPassword must be require_change, flag or off',
    );
  }
  for (const compromisedPassword of ['require_change', 'flag']) {
    assert.throws(
      () => new NodeAuthService({ ...options, compromisedPassword }),
      (error) =>
        error.message ===
        'MISCONFIGURED:the Node binding has no breach source; the sign-in check runs in the Rust server',
    );
  }
  for (const breachRecheckDays of [0, 91]) {
    assert.throws(
      () => new NodeAuthService({ ...options, breachRecheckDays }),
      (error) => error.message === 'MISCONFIGURED:breachRecheckDays must be 1 to 90',
    );
  }
  for (const extra of [{ compromisedPassword: 'off', breachRecheckDays: 1 }, { breachRecheckDays: 90 }]) {
    await new NodeAuthService({ ...options, ...extra }).close();
  }

  const realm = randomUUID();
  const email = 'maria.silva@example.com';
  const strong = 'Correct-Horse-Battery-9';
  const plain = new NodeAuthService(options);
  try {
    await assert.rejects(plain.checkPassword(realm, null, 'Vq3-mZt9'), refused('too_short'));
  } finally {
    await plain.close();
  }
  const loose = new NodeAuthService({ ...options, passwordMinLength: 8 });
  try {
    assert.equal(await loose.checkPassword(realm, null, 'Vq3-mZt9'), undefined);
  } finally {
    await loose.close();
  }

  const service = new NodeAuthService({ ...options, passwordContextWords: ['Orbit'], appName: 'Acme Cloud' });
  try {
    const cases = [
      [null, 'Vq3-mZt9-Hw', 'too_short'],
      [null, 'Tq9-mZw3-'.repeat(15), 'too_long'],
      [null, 'a'.repeat(20), 'pattern'],
      [email, 'maria.silva2026', 'context'],
      [null, 'Orbit-2024!!', 'context'],
      [null, 'ACME-CLOUD-7', 'context'],
    ];
    for (const [address, password, reason] of cases) {
      await assert.rejects(service.checkPassword(realm, address, password), (error) => {
        assert.equal(error.message, message(reason));
        for (const secret of [password, 'maria', 'silva', 'orbit', 'acme']) {
          assert.ok(!error.message.toLowerCase().includes(secret.toLowerCase()), `${reason} leaked ${secret}`);
        }
        return true;
      });
    }
    // Without the email only the words of the service and the host apply.
    assert.equal(await service.checkPassword(realm, null, 'maria.silva2026'), undefined);
    assert.equal(await service.checkPassword(realm, email, strong), undefined);

    // The mutations apply the same policy.
    await assert.rejects(service.register(realm, email, 'maria.silva2026'), refused('context'));
    const user = await service.register(realm, email, strong);
    await service.verifyEmail(realm, user.verificationToken);
    const reset = await service.requestPasswordResetDelivery(realm, email);
    assert.ok(reset?.token, 'a reset token for the verified account');
    await assert.rejects(service.resetPassword(realm, reset.token, 'short'), refused('too_short'));
    await assert.rejects(service.resetPassword(realm, reset.token, 'Maria_Silva-2024!'), refused('context'));
    // The refusals left the link usable.
    await service.resetPassword(realm, reset.token, 'Another-Strong-Pass-77');
    const login = await service.login(realm, email, 'Another-Strong-Pass-77', false);
    assert.equal(login.kind, 'authenticated');
    const access = await service.inspectAccess(realm, login.authentication.accessToken);
    assert.equal(access.passwordChangeRequired, false);
  } finally {
    await service.close();
  }
}

if (process.argv[2] === '--fixture-child') {
  exercise(process.argv[3]).catch((error) => { console.error(error); process.exitCode = 1; });
} else {
  test('checkPassword and the password options reach the native policy', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'sdk-auth-password-policy-'));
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
