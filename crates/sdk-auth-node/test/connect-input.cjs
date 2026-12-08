const assert = require("node:assert/strict");
const { resolve } = require("node:path");

const binding = process.env.SDK_AUTH_NODE_BINDING
  ? resolve(process.env.SDK_AUTH_NODE_BINDING)
  : "..";
const { NodeAuthService } = require(binding);

async function main() {
  for (const material of [Buffer.alloc(32, 0x11), new Uint8Array(32).fill(0x22)]) {
    const connection = NodeAuthService.connectPostgres({
      databaseUrl: "not-a-postgres-url",
      activeKeyId: "test-only",
      vaultKeys: [{ keyId: "test-only", material }],
      emailOtp: { mode: "existing_users_only", pepper: new Uint8Array(32).fill(0x33) },
      redisRateLimit: {
        redisUrl: "not-a-redis-url",
        privacyKey: new Uint8Array(32).fill(0x44),
      },
    });
    assert.equal(typeof connection.then, "function");
    await assert.rejects(connection);
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.name : "UnknownError");
  process.exitCode = 1;
});
