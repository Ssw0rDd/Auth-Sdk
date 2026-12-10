const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createHmac, randomBytes, randomUUID } = require('node:crypto');
const { mkdtemp, rm, rmdir } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { NodeAuthService, migrateSqlite } = require(process.env.SDK_AUTH_NODE_BINDING || '..');

function totp(seed) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...seed.replace(/=+$/, '')].map((char) => alphabet.indexOf(char).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(Array.from({ length: Math.floor(bits.length / 8) }, (_, i) => parseInt(bits.slice(i * 8, i * 8 + 8), 2)));
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = createHmac('sha1', key).update(counter).digest();
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

async function exercise(database) {
  let service;
  try {
    migrateSqlite(database);
    const vaultKey = randomBytes(32);
    const options = { sqlitePath: database, activeKeyId: 'test-only', vaultKeys: [{ keyId: 'test-only', material: vaultKey }] };
    service = new NodeAuthService(options);
    const realm = randomUUID();
    const password = 'a strong native account test password';
    const register = async (email) => {
      const user = await service.register(realm, email, password);
      await service.verifyEmail(realm, user.verificationToken);
      const login = await service.login(realm, email, password, false);
      assert.equal(login.kind, 'authenticated');
      return login.authentication.accessToken;
    };
    const token = await register('owner@example.test');
    const foreign = await register('other@example.test');
    // Server-side OAuth claims only: browser data never reaches this binding.
    // Neither provider name nor a matching email establishes local ownership.
    for (const providerId of ['discord', 'google']) {
      const identity = { realmId: realm, providerId, issuer: `https://${providerId}.example.test`,
        subject: 'durable-subject', email: `${providerId}@example.test`, emailVerified: false, rememberMe: false };
      assert.equal((await service.beginVerifiedFederatedLogin(identity)).kind, 'registration_required');
      assert.equal((await service.beginVerifiedFederatedLogin({
        ...identity, emailVerified: true, emailEvidence: 'provider_verified',
      })).kind, 'registration_required');
      const verified = await service.beginVerifiedFederatedLogin({
        ...identity, emailVerified: true, emailEvidence: 'authoritative',
      });
      assert.equal(verified.kind, 'authenticated');
      assert.equal((await service.inspectAccess(realm, verified.authentication.accessToken)).emailVerified, true);
      const known = await service.beginVerifiedFederatedLogin({ ...identity, email: 'untrusted-change@example.test' });
      assert.equal(known.kind, 'authenticated');
      const stored = await service.inspectAccess(realm, known.authentication.accessToken);
      assert.equal(stored.email, identity.email);
      assert.equal(stored.emailVerified, true); // Stored verified email, not today's provider attribute.
      const collision = { ...identity, subject: 'another-subject', email: 'owner@example.test' };
      assert.equal((await service.beginVerifiedFederatedLogin(collision)).kind, 'registration_required');
      assert.equal((await service.beginVerifiedFederatedLogin({
        ...collision, emailVerified: true, emailEvidence: 'authoritative',
      })).kind, 'link_required');
    }
    const link = await service.beginVerifiedFederatedLogin({
      realmId: realm, providerId: 'google', issuer: 'https://accounts.google.com',
      subject: 'unlink-subject', email: 'owner@example.test', emailVerified: true,
      emailEvidence: 'authoritative', rememberMe: false,
    });
    assert.equal(link.kind, 'link_required');
    const linked = await service.completeFederatedLink(realm, token, link.linkToken, { kind: 'password', password });
    assert.equal(linked.revokedAt ?? null, null);
    const identities = await service.listFederatedIdentities(realm, token);
    assert.equal(identities.length, 1);
    assert.equal(identities[0].subject, 'unlink-subject');
    assert.equal(identities[0].identityId, linked.identityId);
    assert.equal(identities[0].verifiedEmail, 'owner@example.test');
    assert.equal((await service.listFederatedIdentities(realm, foreign)).length, 0);
    const unlinked = await service.unlinkFederatedIdentity(realm, token, 'https://accounts.google.com', 'unlink-subject', { kind: 'password', password });
    assert.equal(unlinked.userId, linked.userId);
    assert.equal(typeof unlinked.revokedAt, 'string');
    assert.equal((await service.listFederatedIdentities(realm, token)).length, 0);
    const afterUnlink = await service.beginVerifiedFederatedLogin({
      realmId: realm, providerId: 'google', issuer: 'https://accounts.google.com',
      subject: 'unlink-subject', email: 'owner@example.test', emailVerified: true,
      emailEvidence: 'authoritative', rememberMe: false,
    });
    assert.equal(afterUnlink.kind, 'link_required');
    const social = await service.beginVerifiedFederatedLogin({
      realmId: realm, providerId: 'github', issuer: 'https://github.com',
      subject: '424242', email: 'social-only@example.test', emailVerified: true,
      emailEvidence: 'authoritative', rememberMe: false,
    });
    assert.equal(social.kind, 'authenticated');
    await assert.rejects(
      service.unlinkFederatedIdentity(realm, social.authentication.accessToken, 'https://github.com', '424242', { kind: 'current_mfa_session' }),
      /PERMISSION_DENIED|fresh MFA proof/,
    );
    const stillSocial = await service.beginVerifiedFederatedLogin({
      realmId: realm, providerId: 'github', issuer: 'https://github.com',
      subject: '424242', emailVerified: false, rememberMe: false,
    });
    assert.equal(stillSocial.kind, 'authenticated');
    assert.deepEqual(await service.accountSecurity(realm, token), { emailVerified: true, hasPassword: true, mfaEnabled: false });
    assert.equal((await service.inspectAccess(realm, token)).emailVerified, true);
    const owned = await service.listSessions(realm, token);
    const other = await service.listSessions(realm, foreign);
    assert.equal(owned.sessions.length, 1);
    assert.equal(owned.sessions[0].current, true);
    assert.deepEqual(await service.revokeSession(realm, token, other.sessions[0].id), { revoked: false, current: false });
    await assert.rejects(service.listSessions(randomUUID(), token));
    const enrollment = await service.beginTotpEnrollment(realm, token, password, 'Example test');
    const activation = await service.confirmTotpEnrollment(realm, token, enrollment.enrollmentId, totp(enrollment.base32Secret), true);
    const pending = await service.login(realm, 'owner@example.test', password, false);
    assert.equal(pending.kind, 'second_factor_required');
    const replacement = 'a different secure native test password';
    await assert.rejects(service.changePassword(realm, token, password, replacement), /SECOND_FACTOR_INVALID/);
    await service.changePassword(realm, token, password, replacement, 'recovery_code', activation.recoveryCodes[0]);
    await assert.rejects(service.validateAccess(realm, token));
    await assert.rejects(service.completeLogin(realm, pending.challengeToken, 'recovery_code', activation.recoveryCodes[1], false));
    assert.equal((await service.accountSecurity(realm, foreign)).hasPassword, true);
    const fresh = await service.login(realm, 'owner@example.test', replacement, false);
    assert.equal(fresh.kind, 'second_factor_required');
    const authenticated = await service.completeLogin(realm, fresh.challengeToken, 'recovery_code', activation.recoveryCodes[2], false);
    assert.equal((await service.accountSecurity(realm, authenticated.accessToken)).mfaEnabled, true);
    const page = await service.listSessions(realm, authenticated.accessToken);
    assert.equal(page.sessions.length, 1);
    await assert.rejects(async () => {
      new NodeAuthService({ ...options, sessionIssuedAfter: 'not-a-date' });
    }, /MISCONFIGURED:sessionIssuedAfter/);
    await assert.rejects(async () => {
      new NodeAuthService({ ...options, sessionIssuedAfter: new Date(Date.now() + 3_600_000).toISOString() });
    }, /MISCONFIGURED:sessionIssuedAfter/);
    for (const [option, value] of [['maxConcurrentHashes', 0], ['maxConcurrentHashes', 257], ['hashQueueTimeoutMs', 99], ['hashQueueTimeoutMs', 30_001]]) {
      await assert.rejects(async () => {
        new NodeAuthService({ ...options, [option]: value });
      }, new RegExp(`MISCONFIGURED:${option}`));
    }
    const bounded = new NodeAuthService({ ...options, maxConcurrentHashes: 2, hashQueueTimeoutMs: 500 });
    try {
      assert.equal(typeof await bounded.validateAccess(realm, authenticated.accessToken), 'string');
    } finally {
      await bounded.close();
    }
    const open = new NodeAuthService({ ...options, sessionIssuedAfter: new Date(Date.now() - 86_400_000).toISOString() });
    try {
      assert.equal(typeof await open.validateAccess(realm, authenticated.accessToken), 'string');
    } finally {
      await open.close();
    }
    const blocked = new NodeAuthService({ ...options, sessionIssuedAfter: new Date(Date.now() + 120_000).toISOString() });
    try {
      await assert.rejects(blocked.validateAccess(realm, authenticated.accessToken), /SESSION_REVOKED/);
    } finally {
      await blocked.close();
    }
  } finally {
    if (service) await service.close();
  }
}

if (process.argv[2] === '--fixture-child') {
  exercise(process.argv[3]).catch((error) => { console.error(error); process.exitCode = 1; });
} else {
  test('native account security, OAuth verification, ownership and pre-change MFA challenge invalidation', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'sdk-auth-account-test-'));
    const database = join(directory, 'account.db');
    try {
      // N-API's SQLite handle lives until object destruction. The owned child
      // releases it on exit, before Windows cleanup; no GC timing dependency.
      await promisify(execFile)(process.execPath, [__filename, '--fixture-child', database], { timeout: 30_000 });
    } finally {
      // Only exact files created by this test; no recursive removal.
      for (const suffix of ['', '-wal', '-shm']) await rm(database + suffix, { force: true });
      await rmdir(directory);
    }
  });
}
