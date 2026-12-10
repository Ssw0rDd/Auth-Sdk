const assert = require("node:assert/strict");
const { createHmac, randomUUID } = require("node:crypto");
const { tmpdir } = require("node:os");
const { join } = require("node:path");

const { NodeAuthService, migrateSqlite } = require(process.env.SDK_AUTH_NODE_BINDING || "..");

async function main() {
  const database = join(tmpdir(), `sdk-auth-node-${randomUUID()}.db`);
  const realmId = randomUUID();
  const migration = migrateSqlite(database);
  assert.equal(migration.to, 14);
  const service = new NodeAuthService({
    sqlitePath: database,
    activeKeyId: "smoke-v1",
    vaultKeys: [{ keyId: "smoke-v1", material: Buffer.alloc(32, 0x5a) }],
    webauthnRealms: [
      {
        realmId,
        rpId: "example.com",
        rpName: "SDK Auth Smoke",
        origins: ["https://login.example.com"],
      },
    ],
  });
  assert.equal(service.postgresPoolStatus(), null);
  assert.equal(typeof service.beginPasskeyLogin, "function");
  assert.equal(typeof service.startAuthFlow, "function");

  const flow = await service.startAuthFlow(realmId, "sign_in", [
    { kind: "identify" },
    {
      kind: "verify_primary",
      methods: [
        { kind: "password" },
        { kind: "federated", providerId: "google" },
      ],
    },
  ]);
  assert.equal(flow.intent, "sign_in");
  assert.equal(flow.status, "pending");
  assert.equal(flow.revision, 0);
  assert.deepEqual(flow.currentStep, { kind: "identify" });
  assert.equal((await service.getAuthFlow(realmId, flow.id)).id, flow.id);
  assert.equal(await service.getAuthFlow(randomUUID(), flow.id), null);

  const identified = await service.advanceAuthFlow(
    realmId,
    flow.id,
    flow.revision,
    "identify",
  );
  assert.equal(identified.revision, 1);
  assert.equal(identified.currentStep.kind, "verify_primary");
  await assert.rejects(
    service.advanceAuthFlow(realmId, flow.id, 0, "verify_primary"),
    /CONFLICT/u,
  );
  const cancelled = await service.cancelAuthFlow(
    realmId,
    flow.id,
    identified.revision,
  );
  assert.equal(cancelled.status, "cancelled");
  assert.equal(cancelled.currentStep, undefined);
  assert.deepEqual(cancelled.remainingSteps, []);
  await assert.rejects(
    service.cancelAuthFlow(realmId, flow.id, cancelled.revision),
    /TOKEN_REUSED/u,
  );

  const registration = await service.register(
    realmId,
    "node@example.com",
    "correct horse battery staple",
  );

  await service.verifyEmail(realmId, registration.verificationToken);
  const outcome = await service.login(
    realmId,
    "NODE@example.com",
    "correct horse battery staple",
    false,
    { name: "node smoke test", networkHash: "test:local" },
    null,
  );
  assert.equal(outcome.kind, "authenticated");
  const authentication = outcome.authentication;
  assert.ok(authentication);
  assert.equal(
    await service.validateAccess(realmId, authentication.accessToken),
    registration.userId,
  );

  const passwordFlow = await service.startAuthFlow(realmId, "sign_in", [
    { kind: "verify_primary", methods: [{ kind: "password" }] },
  ]);
  const flowLogin = await service.loginInFlow(
    realmId, "node@example.com", "correct horse battery staple", false,
    passwordFlow.id, passwordFlow.revision,
  );
  assert.equal(flowLogin.kind, "authenticated");
  assert.equal((await service.getAuthFlow(realmId, passwordFlow.id)).status, "completed");
  assert.equal(
    await service.validateAccess(realmId, flowLogin.authentication.accessToken),
    registration.userId,
  );

  const enrollment = await service.beginTotpEnrollment(
    realmId,
    authentication.accessToken,
    "correct horse battery staple",
    "SDK Auth Smoke",
  );
  const activation = await service.confirmTotpEnrollment(
    realmId,
    authentication.accessToken,
    enrollment.enrollmentId,
    totp(enrollment.base32Secret),
    false,
  );
  const flowRecoveryCode = activation.recoveryCodes.pop();
  assert.equal(typeof flowRecoveryCode, "string");
  const mfaFlow = await service.startAuthFlow(realmId, "sign_in", [
    { kind: "verify_primary", methods: [{ kind: "password" }] },
    { kind: "verify_second_factor", methods: ["recovery_code"] },
  ]);
  const flowChallenge = await service.loginInFlow(
    realmId, "node@example.com", "correct horse battery staple", false,
    mfaFlow.id, mfaFlow.revision,
  );
  assert.equal(flowChallenge.kind, "second_factor_required");
  assert.deepEqual(flowChallenge.methods, ["recovery_code"]);
  assert.equal((await service.getAuthFlow(realmId, mfaFlow.id)).revision, 1);
  await assert.rejects(
    service.completeLogin(realmId, flowChallenge.challengeToken, "recovery_code", flowRecoveryCode, false),
    /SECOND_FACTOR_INVALID/u,
  );
  const flowAuthentication = await service.completeLoginInFlow(
    realmId, flowChallenge.challengeToken, "recovery_code", flowRecoveryCode,
    false, mfaFlow.id, 1,
  );
  assert.equal((await service.getAuthFlow(realmId, mfaFlow.id)).status, "completed");
  assert.equal(
    await service.validateAccess(realmId, flowAuthentication.accessToken),
    registration.userId,
  );
  const proofs = activation.recoveryCodes.values();
  const admin = () => ({
    realmId,
    accessToken: authentication.accessToken,
    password: "correct horse battery staple",
    proofKind: "recovery_code",
    secondFactor: proofs.next().value,
  });

  await service.bootstrapIam(admin());
  const account = await service.createServiceAccount(
    admin(),
    "node-smoke-worker",
    "N-API contract test",
  );
  const applicationRole = () =>
    service.reconcileApplicationRole(
      admin(),
      "document_reader",
      "Document reader",
      "Read-only document access",
      [{ key: "documents:read", description: "Read documents" }],
      "service_account",
      account.id,
    );
  const reconciled = await applicationRole();
  const retried = await applicationRole();
  assert.equal(reconciled.role.id, retried.role.id);
  assert.deepEqual(
    reconciled.permissions.map(({ id }) => id),
    retried.permissions.map(({ id }) => id),
  );
  const key = await service.createApiKey(
    admin(),
    "service_account",
    account.id,
    "node-smoke-key",
    ["documents:read"],
    1,
  );
  const grant = await service.authorize(
    realmId,
    "api_key",
    key.credential,
    "documents:read",
  );
  assert.equal(grant.principalKind, "service_account");
  assert.equal(grant.principalId, account.id);
  assert.equal(
    (await service.listApiKeys(admin(), "service_account", account.id)).length,
    1,
  );
  assert.equal(await service.revokeApiKey(admin(), key.key.id), true);
  await assert.rejects(
    service.authorize(
      realmId,
      "api_key",
      key.credential,
      "documents:read",
    ),
  );

  await service.logout(realmId, authentication.accessToken);
  await assert.rejects(
    service.validateAccess(realmId, authentication.accessToken),
  );

  const minimum = service.minimumPurgeRetentionSeconds();
  assert.ok(minimum >= 3600);
  await assert.rejects(service.purgeExpired(60, 100));
  const purged = await service.purgeExpired(minimum, 100);
  for (const field of ["sessions", "tokens", "challenges", "attempts"]) {
    assert.equal(typeof purged[field], "number");
  }
  await service.close();
}

function totp(base32Secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const character of base32Secret.replace(/=+$/u, "")) {
    const value = alphabet.indexOf(character.toUpperCase());
    assert.notEqual(value, -1);
    bits += value.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let offset = 0; offset + 8 <= bits.length; offset += 8) {
    bytes.push(Number.parseInt(bits.slice(offset, offset + 8), 2));
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const digest = createHmac("sha1", Buffer.from(bytes)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    (digest[offset + 1] << 16) |
    (digest[offset + 2] << 8) |
    digest[offset + 3];
  return String(binary % 1_000_000).padStart(6, "0");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
