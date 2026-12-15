const assert = require("node:assert/strict")
const { spawnSync } = require("node:child_process")
const { randomUUID } = require("node:crypto")
const { mkdtempSync, rmSync } = require("node:fs")
const { tmpdir } = require("node:os")
const { join } = require("node:path")

const { NodeAuthService, migrateSqlite } = require(
  process.env.SDK_AUTH_NODE_BINDING || "..",
)

async function main(database) {
  let service
  try {
    migrateSqlite(database)
    const realmId = randomUUID()
    service = new NodeAuthService({
      sqlitePath: database,
      activeKeyId: "delivery-test",
      vaultKeys: [{ keyId: "delivery-test", material: Buffer.alloc(32, 0x61) }],
      emailOtp: { mode: "existing_users_only", pepper: Buffer.alloc(32, 0x33) },
    })
    const stored = "Alice@case-sensitive.example"
    const lookup = "alice@case-sensitive.example"
    const registered = await service.register(
      realmId,
      stored,
      "correct horse battery staple",
    )
    const verification = await service.requestEmailVerificationDelivery(realmId, lookup)
    assert.equal(verification.recipientEmail, stored)
    assert.notEqual(verification.recipientEmail, lookup)
    const legacyVerification = await service.requestEmailVerification(realmId, lookup)
    assert.equal(legacyVerification.recipientEmail, stored)
    await service.verifyEmail(realmId, legacyVerification.token)
    assert.equal(await service.requestEmailVerificationDelivery(realmId, lookup), null)
    const reset = await service.requestPasswordResetDelivery(realmId, lookup)
    assert.equal(reset.recipientEmail, stored)
    const legacyReset = await service.requestPasswordReset(realmId, lookup)
    assert.equal(legacyReset.recipientEmail, stored)
    const otp = await service.requestEmailOtpDelivery(realmId, lookup)
    assert.equal(otp.recipientEmail, stored)
    const legacyOtp = await service.requestEmailOtp(realmId, lookup)
    assert.equal(legacyOtp.recipientEmail, stored)
    assert.equal(await service.requestPasswordResetDelivery(realmId, "missing@case-sensitive.example"), null)
  } finally {
    if (service) await service.close()
  }
}

if (process.argv[2] === "--child") {
  main(process.argv[3]).catch((error) => {
    console.error(error)
    process.exitCode = 1
  })
} else {
  const directory = mkdtempSync(join(tmpdir(), "sdk-auth-node-delivery-"))
  try {
    const child = spawnSync(process.execPath, [__filename, "--child", join(directory, "auth.db")], {
      stdio: "inherit",
      env: process.env,
    })
    if (child.error) throw child.error
    process.exitCode = child.status ?? 1
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}
