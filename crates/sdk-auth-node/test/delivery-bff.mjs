import { spawnSync } from "node:child_process"
import { randomUUID } from "node:crypto"
import { mkdtempSync, rmSync } from "node:fs"
import { createRequire } from "node:module"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createNodeEmailOtpBackend, createNodePasswordResetBackend, createNodeRegistrationBackend } from "../../../packages/bff/dist/node.js"

const require = createRequire(import.meta.url)
const { NodeAuthService, migrateSqlite } = require(
  process.env.SDK_AUTH_NODE_BINDING || "..",
)

async function main(database) {
  migrateSqlite(database)
  const realmId = randomUUID()
  const service = new NodeAuthService({
    sqlitePath: database,
    activeKeyId: "delivery-bff",
    vaultKeys: [{ keyId: "delivery-bff", material: Buffer.alloc(32, 0x62) }],
    emailOtp: { mode: "existing_users_only", pepper: Buffer.alloc(32, 0x33) },
  })
  const sent = []
  try {
    const stored = "Alice@case-sensitive.example"
    const lookup = "alice@case-sensitive.example"
    const registration = createNodeRegistrationBackend({
      realmId,
      service,
      deliverVerification: async (payload) => {
        sent.push(payload.email)
      },
    })
    await registration.register({
      email: stored,
      password: "correct horse battery staple",
    })
    await registration.requestEmailVerification({ email: lookup })
    const reset = createNodePasswordResetBackend({
      realmId,
      service,
      deliverReset: async (payload) => {
        sent.push(payload.email)
      },
    })
    await reset.request({ email: lookup })
    const otp = createNodeEmailOtpBackend({
      realmId,
      service,
      deliverEmailOtp: async (payload) => {
        sent.push(payload.email)
      },
    })
    await otp.request({ email: lookup })
    if (sent.some((email) => email === lookup) || sent.some((email) => email !== stored)) {
      throw new Error("delivery used a non-stored address")
    }
    if (sent.length < 3) throw new Error("expected stored-address deliveries")
  } finally {
    await service.close()
  }
}

if (process.argv[2] === "--child") {
  main(process.argv[3]).catch((error) => {
    console.error(error)
    process.exitCode = 1
  })
} else {
  const directory = mkdtempSync(join(tmpdir(), "sdk-auth-node-delivery-bff-"))
  try {
    const child = spawnSync(process.execPath, [import.meta.filename, "--child", join(directory, "auth.db")], {
      stdio: "inherit",
      env: process.env,
    })
    if (child.error) throw child.error
    process.exitCode = child.status ?? 1
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}
