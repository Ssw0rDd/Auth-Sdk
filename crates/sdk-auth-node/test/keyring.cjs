const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createHmac, hkdfSync, randomBytes, randomUUID } = require('node:crypto');
const { mkdtemp, rm, rmdir } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { NodeAuthService, migrateSqlite, parseKeyring } = require(process.env.SDK_AUTH_NODE_BINDING || '..');

// The root key through the binding: which options it replaces, a root that
// takes over a vault key in use, and the keyring document.
const negative = require('../../../security/vectors/keyring-v1-negative.json');

/** The code `steps` time steps from now: one step is accepted once. */
function totp(seed, steps) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...seed.replace(/=+$/, '')].map((char) => alphabet.indexOf(char).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(Array.from({ length: Math.floor(bits.length / 8) }, (_, i) => parseInt(bits.slice(i * 8, i * 8 + 8), 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + steps));
  const digest = createHmac('sha1', key).update(counter).digest();
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

async function exercise(database) {
  migrateSqlite(database);
  const root = randomBytes(32);
  const rootKeys = [{ generation: 1, material: root }];
  const vaultKeys = [{ keyId: 'auth-v1', material: randomBytes(32) }];
  const legacy = { sqlitePath: database, activeKeyId: 'auth-v1', vaultKeys };
  const standby = { ...legacy, rootKeys, activeGeneration: 0 };
  const active = { sqlitePath: database, rootKeys, activeGeneration: 1 };
  const mode = 'existing_users_only';

  const noActive = 'activeKeyId, naming one of vaultKeys, is required unless a root key is active';
  const standbyLost = 'is required while the root key is on standby; restore the key in use';
  const rootId = 'root:N key identifiers belong to keys derived from a root key';
  const refusals = [
    [{ ...active, rootKeys: undefined }, 'activeGeneration and lookupGeneration need rootKeys'],
    [{ ...legacy, lookupGeneration: 1 }, 'activeGeneration and lookupGeneration need rootKeys'],
    [{ ...active, activeGeneration: undefined }, 'activeGeneration is required with rootKeys (0 while the vault keys stay active)'],
    [{ ...active, activeGeneration: 2 }, 'rootKeys: '],
    [{ ...active, activeGeneration: 32768 }, 'activeGeneration must be 0 or one of the rootKeys'],
    // 65537 is 1 in 16 bits: a wrapped number would pick a real generation.
    [{ ...active, activeGeneration: 65537 }, 'activeGeneration must be 0 or one of the rootKeys'],
    [{ ...active, lookupGeneration: 0 }, 'lookupGeneration must be one of the rootKeys'],
    [{ ...active, rootKeys: [] }, 'rootKeys: '],
    [{ ...active, rootKeys: [{ generation: 0, material: root }] }, 'rootKeys: a generation is 1 to 32767'],
    [{ ...active, rootKeys: [...rootKeys, ...rootKeys] }, 'rootKeys: '],
    [{ ...active, rootKeys: [{ generation: 1, material: root.subarray(1) }] }, 'rootKeys: '],
    [{ ...active, rootKeys: [{ generation: 1, material: Buffer.alloc(32) }] }, 'rootKeys: '],
    [{ ...active, rootKeys: [{ generation: 1, material: Buffer.from([...Array(32).keys()]) }] }, 'rootKeys: '],
    [{ ...active, activeKeyId: 'auth-v1', vaultKeys }, 'activeKeyId must be absent while a root key is active'],
    [{ ...standby, activeKeyId: undefined }, `activeKeyId, naming one of vaultKeys, ${standbyLost}`],
    [{ ...standby, vaultKeys: undefined }, `activeKeyId, naming one of vaultKeys, ${standbyLost}`],
    // A root on standby never seals, not even by name.
    [{ ...standby, activeKeyId: 'root:1' }, `activeKeyId, naming one of vaultKeys, ${standbyLost}`],
    [{ ...standby, activeKeyId: 'root:1', vaultKeys: [] }, `activeKeyId, naming one of vaultKeys, ${standbyLost}`],
    [{ ...legacy, activeKeyId: 'auth-v2' }, noActive],
    [{ sqlitePath: database }, noActive],
    [{ ...active, vaultKeys: [{ keyId: 'auth-v1', material: root }] }, 'vaultKeys must differ from every root key'],
    [{ ...active, vaultKeys: [{ keyId: 'root:1', material: randomBytes(32) }] }, rootId],
    [{ ...active, emailOtp: { mode, pepper: root } }, 'emailOtp.pepper must differ from every root key'],
    [{ ...standby, emailOtp: { mode } }, `emailOtp.pepper ${standbyLost}`],
    [{ ...legacy, emailOtp: { mode } }, 'emailOtp.pepper is required unless a root key is active'],
  ];
  const forms = [root.toString('base64'), root.toString('hex'), [...root].join(',')];
  for (const [index, [options, message]] of refusals.entries()) {
    assert.throws(
      () => new NodeAuthService(options),
      (error) => error.message.startsWith(`MISCONFIGURED:${message}`) && !forms.some((form) => String(error.stack).includes(form)),
      `case ${index}`,
    );
  }
  // The same rules before a connection: no address is contacted.
  const postgres = { ...active, sqlitePath: undefined, databaseUrl: 'not-a-postgres-url' };
  const redisRateLimit = { redisUrl: 'not-a-redis-url' };
  const connect = async (options) => NodeAuthService.connectPostgres(options);
  await assert.rejects(connect({ ...postgres, activeKeyId: 'auth-v1' }), /^Error: MISCONFIGURED:activeKeyId must be absent/);
  await assert.rejects(
    connect({ ...postgres, ...legacy, rootKeys: undefined, activeGeneration: undefined, redisRateLimit }),
    /^Error: MISCONFIGURED:redisRateLimit\.privacyKey is required unless a root key is active/,
  );
  await assert.rejects(connect({ ...postgres, redisRateLimit: { ...redisRateLimit, privacyKey: root } }), /privacyKey must differ/);
  await assert.rejects(connect({ ...postgres, redisRateLimit }), (error) => !/privacyKey|root/.test(error.message));

  const realm = randomUUID();
  const password = 'a strong native account test password';
  const using = async (options, work) => {
    const service = new NodeAuthService(options);
    try {
      return await work(service);
    } finally {
      await service.close();
    }
  };
  const enroll = (options, email) =>
    using(options, async (service) => {
      const user = await service.register(realm, email, password);
      await service.verifyEmail(realm, user.verificationToken);
      const { authentication } = await service.login(realm, email, password, false);
      const enrollment = await service.beginTotpEnrollment(realm, authentication.accessToken, password, 'Example test');
      const code = totp(enrollment.base32Secret, 0);
      await service.confirmTotpEnrollment(realm, authentication.accessToken, enrollment.enrollmentId, code, false);
      return enrollment.base32Secret;
    });
  const signIn = (options, email, seed) =>
    using(options, async (service) => {
      const pending = await service.login(realm, email, password, false);
      assert.equal(pending.kind, 'second_factor_required');
      return service.completeLogin(realm, pending.challengeToken, 'totp', totp(seed, 1), false);
    });

  // The root seals from now on, and the key it replaced still opens.
  const old = await enroll(legacy, 'old@example.test');
  assert.ok((await signIn({ ...active, vaultKeys }, 'old@example.test', old)).accessToken);
  const fresh = await enroll({ ...active, vaultKeys }, 'new@example.test');
  await assert.rejects(signIn(legacy, 'new@example.test', fresh));
  // On standby it opens what an active instance sealed, and seals nothing.
  assert.ok((await signIn(standby, 'new@example.test', fresh)).accessToken);
  const waiting = await enroll(standby, 'waiting@example.test');
  assert.ok((await signIn(legacy, 'waiting@example.test', waiting)).accessToken);

  // The pepper left out is the one every host derives from the same root.
  const pepper = new Uint8Array(hkdfSync('sha256', root, 'sdk-auth/root/v1', 'sdk-auth/v1/email-otp', 32));
  const email = 'code@example.test';
  await using(legacy, async (service) => {
    const user = await service.register(realm, email, password);
    await service.verifyEmail(realm, user.verificationToken);
  });
  const sent = await using({ ...active, emailOtp: { mode } }, (service) => service.requestEmailOtp(realm, email));
  assert.ok(sent?.code);
  const completed = await using({ ...legacy, emailOtp: { mode, pepper } }, (service) =>
    service.completeEmailOtp(realm, email, sent.code, false));
  assert.ok(completed.accessToken);

  // Two generations: the first keeps finding codes while the second seals.
  const second = { generation: 2, material: randomBytes(32) };
  const rotating = { ...active, rootKeys: [...rootKeys, second], activeGeneration: 2, lookupGeneration: 1 };
  const again = await using({ ...rotating, emailOtp: { mode } }, (service) => service.requestEmailOtp(realm, email));
  assert.ok(again?.code);
  const found = await using({ ...active, emailOtp: { mode } }, (service) =>
    service.completeEmailOtp(realm, email, again.code, false));
  assert.ok(found.accessToken);

  // Passwords sealed to their account: every stored one first, then nothing else counts.
  const days = (count) => new Date(Date.now() + count * 86_400_000).toISOString();
  const transition = { ...rotating, passwordSeal: 'accept-legacy', passwordSealUntil: days(30) };
  const sealing = { ...rotating, passwordSeal: 'require' };
  for (const options of [
    { ...transition, passwordSealUntil: undefined },
    { ...transition, passwordSealUntil: days(-1) },
    { ...transition, passwordSealUntil: days(91) },
    { ...sealing, passwordSealUntil: days(30) },
    { ...sealing, passwordSeal: 'on' },
    { ...standby, passwordSeal: 'require' },
    { ...legacy, passwordSeal: 'require' },
  ]) {
    assert.throws(() => new NodeAuthService(options), /^Error: MISCONFIGURED:.*seal/i);
  }
  const enter = (options) => using(options, async (service) => (await service.login(realm, email, password, false)).kind);
  await assert.rejects(enter(sealing), /INVALID_CREDENTIALS/);
  const reseal = (options) => using(options, (service) => service.resealPasswords(realm));
  assert.deepEqual(await reseal(rotating), { moved: 0, unopened: 0, unsealed: 0 });
  const stored = (await reseal(sealing)).unsealed;
  assert.ok(stored >= 4);
  assert.deepEqual(await reseal(transition), { moved: stored, unopened: 0, unsealed: 0 });
  assert.deepEqual(await reseal(transition), { moved: 0, unopened: 0, unsealed: 0 });
  assert.equal(await enter(sealing), 'authenticated');
  assert.equal(await enter(rotating), 'authenticated');
  // The generation they are sealed under cannot be left out.
  assert.throws(() => new NodeAuthService(active), /MISCONFIGURED:root key generation 2 is missing/);
  assert.throws(() => new NodeAuthService(legacy), /MISCONFIGURED:root key generation 2 is missing/);
}

test('a keyring document comes back as numbers, states and bytes', () => {
  const [first, second, third] = [randomBytes(32), randomBytes(32), randomBytes(32)];
  const key = (generation, material) => ({ generation, material: material.toString('base64') });
  const document = { format: 1, active: 2, lookup: 1, keys: [key(3, third), key(1, first), key(2, second)] };
  const keyring = parseKeyring(JSON.stringify(document));
  assert.equal(keyring.active, 2);
  assert.equal(keyring.lookup, 1);
  assert.deepEqual(keyring.keys.map(({ generation, state }) => [generation, state]), [[1, 'retired'], [2, 'active'], [3, 'standby']]);
  for (const [index, material] of [first, second, third].entries()) {
    assert.ok(keyring.keys[index].material instanceof Uint8Array);
    assert.deepEqual(Buffer.from(keyring.keys[index].material), material);
  }
  const waiting = parseKeyring(JSON.stringify({ format: 1, active: 0, keys: [key(1, first)] }));
  assert.deepEqual([waiting.active, waiting.lookup, waiting.keys[0].state], [0, 0, 'standby']);
});

test('a refused keyring document is never quoted', () => {
  assert.ok(negative.cases.length > 20);
  for (const { name, document, error: expected } of negative.cases) {
    assert.throws(() => parseKeyring(document), { message: `MISCONFIGURED:${expected}` }, name);
  }
});

if (process.argv[2] === '--fixture-child') {
  exercise(process.argv[3]).catch((error) => { console.error(error); process.exitCode = 1; });
} else {
  test('a root key replaces the vault key, the pepper and the privacy key', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'sdk-auth-keyring-'));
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
