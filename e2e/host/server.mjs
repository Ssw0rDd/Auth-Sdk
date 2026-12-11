// Serves the host page and one auth backend on a single loopback origin.
// E2E_TARGET picks the backend behind `/auth/*`:
//   ts    the TypeScript BFF over the native binding (SQLite in a temp dir);
//   rust  the `sdk-auth-server` binary (SQLite in a temp dir), reached through
//         a reverse proxy, with e-mail delivered by signed webhook.
// Development only: `/__mail/take` hands the test the verification token a real
// app would mail.
import { execFileSync, spawn } from 'node:child_process'
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, request as httpRequest } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = fileURLToPath(new URL('.', import.meta.url))
const root = resolve(here, '../..')
const target = process.env.E2E_TARGET ?? 'ts'
if (target !== 'ts' && target !== 'rust') throw new Error(`E2E_TARGET must be ts or rust, got ${target}`)
const port = Number(process.env.E2E_PORT ?? (target === 'ts' ? 4317 : 4318))
// E2E_TLS=1 serves https with a throwaway self-signed certificate: WebAuthn
// accepts only https origins, so the passkey run needs it.
const tls = process.env.E2E_TLS === '1'
const origin = `${tls ? 'https' : 'http'}://localhost:${port}`
const realmId = '0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e'
const directory = mkdtempSync(join(tmpdir(), 'sdk-auth-e2e-'))
let certificate
if (tls) {
  const keyFile = join(directory, 'key.pem')
  const certFile = join(directory, 'cert.pem')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' })
  certificate = { key: readFileSync(keyFile), cert: readFileSync(certFile) }
}
const key = () => randomBytes(32).toString('base64')

/** email -> verification tokens not yet taken. */
const mailbox = new Map()
function deliver(email, token, type = 'email_verification') {
  const slot = `${type}:${email}`
  mailbox.set(slot, [...(mailbox.get(slot) ?? []), token])
}

const cleanups = []
let authHandler

// A test may say which network it comes from with `x-e2e-client`; without it, the TCP peer.
// This host stands in for the outermost proxy, so the header is honoured here and nowhere else.
const testClient = (req) => {
  const given = req.headers['x-e2e-client']
  return typeof given === 'string' && given !== '' ? given : req.socket.remoteAddress
}
const networkKey = randomBytes(32)

if (target === 'ts') {
  const bff = (name) => import(pathToFileURL(join(root, 'packages/bff/dist', name)).href)
  const [{ MemoryBrowserSessionStore, MemoryOAuthTransactionStore, MemoryPendingFlowStore, createAuthBff, networkHash }, node, adapters] =
    await Promise.all([bff('index.js'), bff('node.js'), bff('adapters.js')])
  const binding = resolve(root, process.env.SDK_AUTH_E2E_NODE_BINDING ?? 'crates/sdk-auth-node/index.js')
  const native = createRequire(import.meta.url)(binding)
  const sqlitePath = join(directory, 'auth.db')
  native.migrateSqlite(sqlitePath)
  const service = new native.NodeAuthService({
    sqlitePath,
    activeKeyId: 'e2e',
    vaultKeys: [{ keyId: 'e2e', material: randomBytes(32) }],
    ...(tls ? { webauthnRealms: [{ realmId, rpId: 'localhost', rpName: 'SDK-Auth e2e', origins: [origin] }] } : {}),
  })
  const resetBackend = node.createNodePasswordResetBackend({
    realmId,
    service,
    deliverReset: async ({ email, token }) => deliver(email, token, 'password_reset'),
  })
  const auth = createAuthBff({
    publicOrigin: origin,
    ...(tls ? {} : { allowInsecureLoopback: true }),
    providers: {},
    ...(tls ? { passkeyRpId: 'localhost', passkeys: node.createNodePasskeyBackend({ realmId, service }) } : {}),
    management: node.createNodeAccountManagementBackend({ realmId, service, totpIssuer: 'SDK-Auth e2e' }),
    backend: node.createNodeAuthBackend({ realmId, service }),
    registration: node.createNodeRegistrationBackend({
      realmId,
      service,
      deliverVerification: async ({ email, token }) => deliver(email, token),
    }),
    passwordReset: resetBackend,
    // The network of each request, as a production BFF reports it.
    device: async (request) => ({
      networkHash: await networkHash(request.headers.get(adapters.CLIENT_ADDRESS_HEADER) ?? 'unknown', networkKey),
    }),
    transactions: new MemoryOAuthTransactionStore(),
    sessions: new MemoryBrowserSessionStore(),
    pendingFlows: new MemoryPendingFlowStore(),
  })
  authHandler = adapters.toNodeHandler(auth, { publicOrigin: origin, clientAddress: testClient })
  cleanups.push(() => service.close?.())
} else {
  const binary = process.env.SDK_AUTH_E2E_SERVER_BIN
  if (!binary) throw new Error('SDK_AUTH_E2E_SERVER_BIN must point at the sdk-auth-server binary')
  const webhookSecret = `whsec_${Buffer.alloc(32, 9).toString('base64')}`
  const signatureValid = (id, timestamp, body, header) => {
    const expected = createHmac('sha256', Buffer.from(webhookSecret.slice('whsec_'.length), 'base64'))
      .update(`${id}.${timestamp}.${body}`)
      .digest()
    const fresh = Math.abs(Date.now() / 1000 - Number(timestamp)) < 300
    return (
      fresh &&
      header.split(' ').some((entry) => {
        if (!entry.startsWith('v1,')) return false
        const candidate = Buffer.from(entry.slice(3), 'base64')
        return candidate.length === expected.length && timingSafeEqual(candidate, expected)
      })
    )
  }
  const hook = createHttpServer((req, res) => {
    const chunks = []
    req.on('data', (chunk) => chunks.push(chunk))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      const h = req.headers
      if (!signatureValid(String(h['webhook-id'] ?? ''), String(h['webhook-timestamp'] ?? ''), body, String(h['webhook-signature'] ?? ''))) {
        return void res.writeHead(401).end()
      }
      const letter = JSON.parse(body)
      if (letter.type === 'email_verification' || letter.type === 'password_reset') {
        deliver(letter.recipient, letter.token, letter.type)
      }
      res.writeHead(204).end()
    })
  })
  await new Promise((done) => hook.listen(0, '127.0.0.1', done))
  const webhook = `http://127.0.0.1:${hook.address().port}/hooks/sdk-auth`
  cleanups.push(() => new Promise((done) => hook.close(() => done())))

  const env = {}
  for (const [name, value] of Object.entries(process.env)) {
    if (value !== undefined && !name.startsWith('SDK_AUTH_')) env[name] = value
  }
  Object.assign(env, {
    SDK_AUTH_STORE: 'sqlite',
    SDK_AUTH_SQLITE_PATH: join(directory, 'auth.db'),
    SDK_AUTH_VAULT_KEY_B64: key(),
    SDK_AUTH_PUBLIC_ORIGIN: origin,
    SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST: '1',
    SDK_AUTH_REALM_ID: realmId,
    SDK_AUTH_BFF_KEY_B64: key(),
    SDK_AUTH_BFF_INDEX_KEY_B64: key(),
    SDK_AUTH_NETWORK_HASH_KEY_B64: key(),
    // This host is the one proxy in front: it writes X-Forwarded-For (below).
    SDK_AUTH_TRUSTED_PROXY_HOPS: '1',
    SDK_AUTH_LISTEN_ADDR: '127.0.0.1:0',
    SDK_AUTH_ADMIN_ADDR: 'off',
    SDK_AUTH_DELIVERY_WEBHOOK_URL: webhook,
    SDK_AUTH_DELIVERY_WEBHOOK_SECRET: webhookSecret,
    SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST: '1',
    // The journey must not reach the Pwned Passwords API.
    SDK_AUTH_BREACH_CHECK: 'off',
    SDK_AUTH_TOTP_ISSUER: 'SDK-Auth e2e',
    SDK_AUTH_LOG: 'info',
    SDK_AUTH_LOG_JSON: '1',
  })
  const child = spawn(binary, ['serve'], { env, stdio: ['ignore', 'ignore', 'pipe'] })
  const listen = await new Promise((done, fail) => {
    let pending = ''
    let log = ''
    const timer = setTimeout(() => fail(new Error(`sdk-auth-server did not start:\n${log}`)), 60_000)
    child.on('error', fail)
    child.on('exit', (code) => fail(new Error(`sdk-auth-server exited with ${code}:\n${log}`)))
    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (chunk) => {
      log += chunk
      pending += chunk
      const lines = pending.split('\n')
      pending = lines.pop() ?? ''
      for (const line of lines) {
        try {
          const fields = JSON.parse(line).fields
          if (fields?.message === 'sdk-auth-server ready') {
            clearTimeout(timer)
            done(String(fields.listen))
          }
        } catch {
          // Not a JSON line.
        }
      }
    })
  })
  const [upstreamHost, upstreamPort] = listen.split(':')
  child.removeAllListeners('exit')
  cleanups.push(() => child.kill())
  // A reverse proxy: every header, the browser's Origin and cookies included,
  // reaches the server untouched; Host names the upstream and X-Forwarded-For
  // carries the client's address.
  authHandler = (req, res) => {
    const upstream = httpRequest(
      {
        host: upstreamHost,
        port: Number(upstreamPort),
        method: req.method,
        path: req.url,
        // Like a proxy that is trusted: what the client wrote in X-Forwarded-For is replaced.
        headers: { ...req.headers, host: listen, 'x-forwarded-for': testClient(req) },
      },
      (reply) => {
        res.writeHead(reply.statusCode ?? 502, reply.headers)
        reply.pipe(res)
      },
    )
    upstream.on('error', () => res.writeHead(502).end())
    req.pipe(upstream)
  }
}

const files = {
  '/': ['host/index.html', 'text/html; charset=utf-8'],
  '/app.js': ['.build/app.js', 'text/javascript; charset=utf-8'],
  '/theme.css': ['.build/theme.css', 'text/css; charset=utf-8'],
}

const server = (tls ? (handler) => createHttpsServer(certificate, handler) : createHttpServer)((req, res) => {
  const url = new URL(req.url ?? '/', origin)
  if (url.pathname.startsWith('/auth/')) return void authHandler(req, res)
  if (url.pathname === '/__mail/take') {
    const email = url.searchParams.get('email') ?? ''
    const type = url.searchParams.get('type') ?? 'email_verification'
    const token = (mailbox.get(`${type}:${email}`) ?? []).shift()
    res.setHeader('content-type', 'application/json')
    res.statusCode = token === undefined ? 404 : 200
    return void res.end(JSON.stringify(token === undefined ? {} : { token }))
  }
  const page = /^[/](headless|headless-fetch)[/]/u.exec(url.pathname)
  if (page !== null) {
    const asset = url.pathname.endsWith('/main.js')
    res.setHeader('content-type', asset ? 'text/javascript; charset=utf-8' : 'text/html; charset=utf-8')
    res.setHeader('cache-control', 'no-store')
    return void res.end(readFileSync(join(here, '..', '.build', page[1], asset ? 'main.js' : 'index.html')))
  }
  const file = files[url.pathname]
  if (file === undefined) {
    res.statusCode = 404
    return void res.end()
  }
  res.setHeader('content-type', file[1])
  res.setHeader('cache-control', 'no-store')
  res.end(readFileSync(join(here, '..', file[0])))
})

async function stop() {
  server.closeAllConnections()
  for (const cleanup of cleanups) await cleanup()
  await new Promise((done) => server.close(() => done()))
  try {
    rmSync(directory, { recursive: true, force: true })
  } catch {
    // Windows keeps the SQLite file locked while the owner is alive.
  }
  process.exit(0)
}
process.on('SIGINT', stop)
process.on('SIGTERM', stop)

server.listen(port, '127.0.0.1', () => console.log(`e2e host (${target}) listening on ${origin}`))
