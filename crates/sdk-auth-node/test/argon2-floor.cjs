const assert = require('node:assert/strict');
const { test } = require('node:test');
const { randomBytes } = require('node:crypto');
const { mkdtemp, readFile, rm, rmdir } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { NodeAuthService, migrateSqlite } = require(process.env.SDK_AUTH_NODE_BINDING || '..');

// The shared vectors of security/conformance/argon2-floor.json: the Argon2id
// costs the OWASP equivalence table accepts. A rejected cost must fail at
// construction with MISCONFIGURED. An accepted one is built only up to 64 MiB:
// the constructor hashes once, and the 1 GiB ceiling vector is for the Rust suite.
const VECTORS = join(__dirname, '..', '..', '..', 'security', 'conformance', 'argon2-floor.json');
const BUILD_LIMIT_KIB = 65_536;

async function exercise(database) {
  migrateSqlite(database);
  const options = {
    sqlitePath: database,
    activeKeyId: 'test-only',
    vaultKeys: [{ keyId: 'test-only', material: randomBytes(32) }],
  };
  const vectors = JSON.parse(await readFile(VECTORS, 'utf8'));
  assert.ok(vectors.length > 0);
  let built = 0;
  for (const vector of vectors) {
    const argon2 = { memoryKib: vector.memory_kib, iterations: vector.iterations, parallelism: vector.parallelism };
    if (!vector.accepted) {
      assert.throws(() => new NodeAuthService({ ...options, argon2 }), /MISCONFIGURED:.*OWASP equivalence table/, vector.name);
    } else if (vector.memory_kib <= BUILD_LIMIT_KIB) {
      const service = new NodeAuthService({ ...options, argon2 });
      await service.close();
      built += 1;
    }
  }
  assert.ok(built > 0);
  // No cost named: the default engine.
  await new NodeAuthService(options).close();
}

if (process.argv[2] === '--fixture-child') {
  exercise(process.argv[3]).catch((error) => { console.error(error); process.exitCode = 1; });
} else {
  test('argon2 option: the shared vectors hold at construction', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'sdk-auth-argon2-floor-'));
    const database = join(directory, 'auth.db');
    try {
      // A child process releases the SQLite handles on exit, before Windows cleanup.
      await promisify(execFile)(process.execPath, [__filename, '--fixture-child', database], { timeout: 120_000 });
    } finally {
      for (const suffix of ['', '-wal', '-shm']) await rm(database + suffix, { force: true });
      await rmdir(directory);
    }
  });
}
