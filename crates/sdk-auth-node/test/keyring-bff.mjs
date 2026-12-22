// The root key from the environment to the built BFF and the real binding:
// `createSdkAuthFromEnv` loads the package the way a host does, by import.
import assert from "node:assert/strict"
import { randomBytes, randomUUID } from "node:crypto"
import { mkdtempSync, rmSync } from "node:fs"
import { spawnSync } from "node:child_process"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createSdkAuthFromEnv } from "../../../packages/bff/dist/env.js"

const ORIGIN = "https://app.example.com"
const EMAIL = "root@example.com"
const PASSWORD = "a long and unique passphrase 42"

function memoryBlobs() {
  const values = new Map()
  return {
    putIfAbsent: async (key, value) => !values.has(key) && Boolean(values.set(key, value)),
    set: async (key, value) => void values.set(key, value),
    get: async (key) => values.get(key) ?? null,
    getAndDelete: async (key) => {
      const value = values.get(key) ?? null
      values.delete(key)
      return value
    },
    delete: async (key) => void values.delete(key),
    runExclusive: async (_key, operation) => operation(),
  }
}

async function main(database) {
  const native = await import("../loader.cjs")
  assert.equal(typeof native.parseKeyring, "function", "parseKeyring is a named export for import()")
  const key = () => randomBytes(32).toString("base64")
  const [first, second] = [key(), key()]
  const blobs = memoryBlobs()
  const codes = []
  const tokens = []
  const base = { SDK_AUTH_SQLITE_PATH: database, SDK_AUTH_PUBLIC_ORIGIN: ORIGIN, SDK_AUTH_REALM_ID: randomUUID(), SDK_AUTH_BREACH_CHECK: "off" }
  const legacy = {
    SDK_AUTH_VAULT_KEY_B64: key(),
    SDK_AUTH_BFF_KEY_B64: key(),
    SDK_AUTH_BFF_INDEX_KEY_B64: key(),
    SDK_AUTH_NETWORK_HASH_KEY_B64: key(),
    SDK_AUTH_EMAIL_OTP_KEY_B64: key(),
  }
  const root = { SDK_AUTH_ROOT_KEY_B64: first, SDK_AUTH_ROOT_KEY_GENERATION: "1" }
  const document = (active, extra = {}) => ({
    SDK_AUTH_KEYRING: JSON.stringify({ format: 1, active, ...extra, keys: [{ generation: 1, material: first }, { generation: 2, material: second }] }),
  })

  const using = async (env, work) => {
    const auth = await createSdkAuthFromEnv({ ...base, ...env }, {
      native,
      blobs,
      migrate: true,
      fetchClientAddress: () => "203.0.113.7",
      deliverVerification: async ({ token }) => void tokens.push(token),
      deliverEmailOtp: async ({ code }) => void codes.push(code),
    })
    try {
      return await work(auth)
    } finally {
      await auth.close()
    }
  }
  const get = (auth, path, cookie = "") => auth.handler(new Request(`${ORIGIN}${path}`, { headers: { cookie } }))
  const jar = (response) => response.headers.getSetCookie().map((line) => line.split(";", 1)[0]).join("; ")
  const post = async (auth, path, body, held = "") => {
    const csrf = await get(auth, "/auth/csrf")
    const { csrfToken } = await csrf.json()
    return auth.handler(new Request(`${ORIGIN}${path}`, {
      method: "POST",
      headers: { origin: ORIGIN, "content-type": "application/json", "x-csrf-token": csrfToken, cookie: [jar(csrf), held].filter(Boolean).join("; ") },
      body: JSON.stringify(body),
    }))
  }
  const signIn = async (auth) => {
    const response = await post(auth, "/auth/password", { email: EMAIL, password: PASSWORD })
    assert.equal(response.status, 204)
    return jar(response)
  }
  const signedIn = async (auth, cookie) => (await (await get(auth, "/auth/session", cookie)).json()).authenticated

  const old = await using(legacy, async (auth) => {
    const user = await auth.service.register(base.SDK_AUTH_REALM_ID, EMAIL, PASSWORD)
    await auth.service.verifyEmail(base.SDK_AUTH_REALM_ID, user.verificationToken)
    return signIn(auth)
  })
  // The document on standby, then the root active: nobody signs in again.
  const waiting = await using({ ...legacy, ...document(0) }, async (auth) => {
    assert.equal(await signedIn(auth, old), true)
    return signIn(auth)
  })
  await using({ ...legacy, ...root }, async (auth) => {
    assert.equal(await signedIn(auth, old), true)
    assert.equal(await signedIn(auth, waiting), true)
  })
  // The root alone, then a rotation that still finds what it stored.
  const alone = await using(root, async (auth) => {
    const cookie = await signIn(auth)
    assert.equal(await signedIn(auth, cookie), true)
    return cookie
  })
  await using(document(2, { lookup: 1 }), async (auth) => {
    assert.equal(await signedIn(auth, alone), true)
    assert.equal(await signedIn(auth, await signIn(auth)), true)
  })
  await using(document(2), async (auth) => assert.equal(await signedIn(auth, alone), false))

  // The binding's own refusal reaches the operator under the variable's name.
  await assert.rejects(using({ SDK_AUTH_KEYRING: "{}" }, async () => undefined), (error) =>
    error.variable === "SDK_AUTH_KEYRING" && !error.message.includes("MISCONFIGURED"))
  await assert.rejects(using({ ...document(0) }, async () => undefined), /SDK_AUTH_VAULT_KEY_B64: is required while the root key is on standby/)
}

if (process.argv[2] === "--child") {
  main(process.argv[3]).catch((error) => {
    console.error(error)
    process.exitCode = 1
  })
} else {
  // A child process releases the SQLite handles on exit, before Windows cleanup.
  const directory = mkdtempSync(join(tmpdir(), "sdk-auth-node-keyring-bff-"))
  try {
    const child = spawnSync(process.execPath, [import.meta.filename, "--child", join(directory, "auth.db")], { stdio: "inherit" })
    if (child.error) throw child.error
    process.exitCode = child.status ?? 1
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}
