const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHmac, randomBytes, randomUUID } = require("node:crypto");
const { mkdtempSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");

const { NodeAuthService, migrateSqlite } = require(
  process.env.SDK_AUTH_NODE_BINDING || "..",
);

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
  const binary = ((digest[offset] & 0x7f) << 24)
    | (digest[offset + 1] << 16)
    | (digest[offset + 2] << 8)
    | digest[offset + 3];
  return String(binary % 1_000_000).padStart(6, "0");
}

async function main(database) {
  let service;
  try {
    assert.equal(migrateSqlite(database).to, 14);
    const realmId = randomUUID();
    service = new NodeAuthService({
      sqlitePath: database,
      activeKeyId: "flow-test",
      vaultKeys: [{ keyId: "flow-test", material: Buffer.alloc(32, 0x53) }],
    });
    const registered = await service.register(
      realmId, "flow@example.test", "correct horse battery staple",
    );
    await service.verifyEmail(realmId, registered.verificationToken);

    const passwordFlow = await service.startAuthFlow(realmId, "sign_in", [
      { kind: "verify_primary", methods: [{ kind: "password" }] },
    ]);
    const password = await service.loginInFlow(
      realmId, "flow@example.test", "correct horse battery staple", false,
      passwordFlow.id, 0,
    );
    assert.equal(password.kind, "authenticated");
    assert.equal((await service.getAuthFlow(realmId, passwordFlow.id)).status, "completed");
    assert.equal(
      await service.validateAccess(realmId, password.authentication.accessToken),
      registered.userId,
    );

    const retryFlow = await service.startAuthFlow(realmId, "sign_in", [
      { kind: "verify_primary", methods: [{ kind: "password" }] },
    ]);
    const retryKey = randomBytes(32).toString("base64url");
    const retryPasswordRequest = {
      realmId, email: "flow@example.test", password: "correct horse battery staple",
      rememberMe: false, flowId: retryFlow.id, expectedRevision: 0, retryKey,
    };
    const first = await service.loginInFlowIdempotent(retryPasswordRequest);
    const repeated = await service.loginInFlowIdempotent(retryPasswordRequest);
    assert.equal(first.kind, "authenticated");
    assert.equal(repeated.kind, "authenticated");
    assert.equal(repeated.authentication.accessToken, first.authentication.accessToken);
    assert.equal(repeated.authentication.refreshToken, first.authentication.refreshToken);
    await assert.rejects(
      service.loginInFlowIdempotent({ ...retryPasswordRequest, password: "wrong password" }),
      /CONFLICT/u,
    );
    await service.close();
    service = new NodeAuthService({
      sqlitePath: database,
      activeKeyId: "flow-test",
      vaultKeys: [{ keyId: "flow-test", material: Buffer.alloc(32, 0x53) }],
    });
    const recoveredPassword = await service.loginInFlowIdempotent(retryPasswordRequest);
    assert.equal(recoveredPassword.authentication.accessToken, first.authentication.accessToken);

    const enrollment = await service.beginTotpEnrollment(
      realmId, password.authentication.accessToken,
      "correct horse battery staple", "SDK Auth Flow Test",
    );
    const activation = await service.confirmTotpEnrollment(
      realmId, password.authentication.accessToken,
      enrollment.enrollmentId, totp(enrollment.base32Secret), false,
    );
    const recovery = activation.recoveryCodes[0];
    const mfaFlow = await service.startAuthFlow(realmId, "sign_in", [
      { kind: "verify_primary", methods: [{ kind: "password" }] },
      { kind: "verify_second_factor", methods: ["recovery_code"] },
    ]);
    const pending = await service.loginInFlow(
      realmId, "flow@example.test", "correct horse battery staple", false,
      mfaFlow.id, 0,
    );
    assert.equal(pending.kind, "second_factor_required");
    assert.deepEqual(pending.methods, ["recovery_code"]);
    assert.equal((await service.getAuthFlow(realmId, mfaFlow.id)).revision, 1);
    await assert.rejects(
      service.completeLogin(
        realmId, pending.challengeToken, "recovery_code", recovery, false,
      ),
      /SECOND_FACTOR_INVALID/u,
    );
    await assert.rejects(
      service.completeLoginInFlow(
        realmId, pending.challengeToken, "recovery_code", recovery,
        false, randomUUID(), 1,
      ),
      /SECOND_FACTOR_INVALID/u,
    );
    const completed = await service.completeLoginInFlow(
      realmId, pending.challengeToken, "recovery_code", recovery,
      false, mfaFlow.id, 1,
    );
    assert.equal((await service.getAuthFlow(realmId, mfaFlow.id)).status, "completed");
    assert.equal(await service.validateAccess(realmId, completed.accessToken), registered.userId);
    await assert.rejects(
      service.completeLoginInFlow(
        realmId, pending.challengeToken, "recovery_code", recovery,
        false, mfaFlow.id, 1,
      ),
      /SECOND_FACTOR_INVALID/u,
    );

    const retryMfaFlow = await service.startAuthFlow(realmId, "sign_in", [
      { kind: "verify_primary", methods: [{ kind: "password" }] },
      { kind: "verify_second_factor", methods: ["recovery_code"] },
    ]);
    const retryPasswordKey = randomBytes(32).toString("base64url");
    const retryMfaPasswordRequest = {
      ...retryPasswordRequest, flowId: retryMfaFlow.id, retryKey: retryPasswordKey,
    };
    const retryPending = await service.loginInFlowIdempotent(retryMfaPasswordRequest);
    assert.equal(retryPending.kind, "second_factor_required");
    const retryPendingAgain = await service.loginInFlowIdempotent(retryMfaPasswordRequest);
    assert.equal(retryPendingAgain.challengeToken, retryPending.challengeToken);
    const retryMfaKey = randomBytes(32).toString("base64url");
    const retryRecovery = activation.recoveryCodes[1];
    const retryMfaRequest = {
      realmId, challengeToken: retryPending.challengeToken,
      proofKind: "recovery_code", proof: retryRecovery,
      flowId: retryMfaFlow.id, expectedRevision: 1, retryKey: retryMfaKey,
    };
    const retryCompleted = await service.completeLoginInFlowIdempotent(retryMfaRequest);
    const retryCompletedAgain = await service.completeLoginInFlowIdempotent(retryMfaRequest);
    assert.equal(retryCompletedAgain.accessToken, retryCompleted.accessToken);
    assert.equal(retryCompletedAgain.refreshToken, retryCompleted.refreshToken);
    assert.equal(await service.validateAccess(realmId, retryCompleted.accessToken), registered.userId);
    await assert.rejects(
      service.completeLoginInFlowIdempotent({ ...retryMfaRequest, proof: "different-proof" }),
      /CONFLICT/u,
    );
    await service.close();
    service = new NodeAuthService({
      sqlitePath: database,
      activeKeyId: "flow-test",
      vaultKeys: [{ keyId: "flow-test", material: Buffer.alloc(32, 0x53) }],
    });
    await assert.rejects(
      service.loginInFlowIdempotent(retryPasswordRequest),
      /TOKEN_REUSED/u,
    );
    const recoveredMfa = await service.completeLoginInFlowIdempotent(retryMfaRequest);
    assert.equal(recoveredMfa.accessToken, retryCompleted.accessToken);

    const plain = await service.register(
      realmId, "plain@example.test", "another correct horse battery",
    );
    await service.verifyEmail(realmId, plain.verificationToken);
    const oneStep = [{ kind: "verify_primary", methods: [{ kind: "password" }] }];
    const plainFlow = await service.startAuthFlow(realmId, "sign_in", oneStep);
    const conditionalFlow = await service.startAuthFlow(realmId, "sign_in", oneStep);
    const beforePassword = await service.getAuthFlow(realmId, conditionalFlow.id);
    assert.equal(
      beforePassword.remainingSteps.some((step) => step.kind === "verify_second_factor"),
      false,
    );
    const plainLogin = await service.loginInFlow(
      realmId, "plain@example.test", "another correct horse battery", false,
      plainFlow.id, 0,
    );
    assert.equal(plainLogin.kind, "authenticated");
    assert.equal((await service.getAuthFlow(realmId, plainFlow.id)).status, "completed");

    const conditionalKey = randomBytes(32).toString("base64url");
    await assert.rejects(
      service.loginInFlowIdempotent({
        realmId, email: "flow@example.test", password: "wrong password",
        rememberMe: false, flowId: conditionalFlow.id, expectedRevision: 0,
        retryKey: randomBytes(32).toString("base64url"),
      }),
      /INVALID_CREDENTIALS/u,
    );
    const stillHidden = await service.getAuthFlow(realmId, conditionalFlow.id);
    assert.equal(stillHidden.revision, 0);
    assert.equal(
      stillHidden.remainingSteps.some((step) => step.kind === "verify_second_factor"),
      false,
    );
    const conditionalPassword = {
      realmId, email: "flow@example.test", password: "correct horse battery staple",
      rememberMe: false, flowId: conditionalFlow.id, expectedRevision: 0,
      retryKey: conditionalKey,
    };
    const conditionalPending = await service.loginInFlowIdempotent(conditionalPassword);
    const conditionalPendingAgain = await service.loginInFlowIdempotent(conditionalPassword);
    assert.equal(conditionalPending.kind, "second_factor_required");
    assert.equal(conditionalPendingAgain.challengeToken, conditionalPending.challengeToken);
    assert.ok(conditionalPending.methods.includes("recovery_code"));
    const afterPassword = await service.getAuthFlow(realmId, conditionalFlow.id);
    assert.equal(afterPassword.currentStep.kind, "verify_second_factor");
    assert.ok(activation.recoveryCodes.length > 2);
    const conditionalRecovery = activation.recoveryCodes[2];
    const conditionalMfaKey = randomBytes(32).toString("base64url");
    const conditionalMfaRequest = {
      realmId, challengeToken: conditionalPending.challengeToken,
      proofKind: "recovery_code", proof: conditionalRecovery,
      flowId: conditionalFlow.id, expectedRevision: 1, retryKey: conditionalMfaKey,
    };
    const conditionalDone = await service.completeLoginInFlowIdempotent(conditionalMfaRequest);
    const conditionalDoneAgain = await service.completeLoginInFlowIdempotent(conditionalMfaRequest);
    assert.equal(conditionalDoneAgain.accessToken, conditionalDone.accessToken);
    assert.equal(conditionalDoneAgain.refreshToken, conditionalDone.refreshToken);
    assert.equal(
      await service.validateAccess(realmId, conditionalDone.accessToken),
      registered.userId,
    );
    assert.equal((await service.getAuthFlow(realmId, conditionalFlow.id)).status, "completed");
  } finally {
    if (service) await service.close();
  }
}

if (process.argv[2] === "--child") {
  main(process.argv[3]).catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
} else {
  const directory = mkdtempSync(join(tmpdir(), "sdk-auth-node-flow-"));
  try {
    const child = spawnSync(process.execPath, [__filename, "--child", join(directory, "auth.db")], {
      stdio: "inherit",
      env: process.env,
    });
    if (child.error) throw child.error;
    process.exitCode = child.status ?? 1;
  } finally {
    // SQLite releases the file on child-process exit, including on Windows.
    rmSync(directory, { recursive: true, force: true });
  }
}
