const assert = require("node:assert/strict");

const { NodeAuthService, migratePostgres } = require(process.env.SDK_AUTH_NODE_BINDING || "..");

async function main() {
  const databaseUrl = process.env.TEST_DATABASE_URL;
  if (!databaseUrl) throw new Error("TEST_DATABASE_URL is required");
  const migration = await migratePostgres(databaseUrl, true);
  assert.equal(migration.to, 14);
  const service = await NodeAuthService.connectPostgres({
    databaseUrl,
    allowInsecureLocalhost: true,
    activeKeyId: "lifecycle-v1",
    vaultKeys: [{ keyId: "lifecycle-v1", material: Buffer.alloc(32, 0x31) }],
  });

  const open = service.postgresPoolStatus();
  assert.ok(open);
  assert.equal(open.closed, false);
  assert.ok(open.size >= 1);
  assert.ok(open.idle <= open.size);
  assert.ok(open.size <= open.max);

  await service.close();
  const closed = service.postgresPoolStatus();
  assert.ok(closed);
  assert.equal(closed.closed, true);
  assert.equal(closed.size, 0);
  await service.close();
}

main().catch((error) => {
  console.error(error instanceof Error ? error.name : "UnknownError");
  process.exitCode = 1;
});
