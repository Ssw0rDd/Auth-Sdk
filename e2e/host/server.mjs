// Serves the host page and the real BFF (over the native binding, SQLite in a
// temp dir) on one loopback origin. Development only: the mail endpoint hands
// verification tokens to the test, which a real app never does.
import { randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = fileURLToPath(new URL('.', import.meta.url))
const root = resolve(here, '../..')
const port = Number(process.env.E2E_PORT ?? 4317)
const origin = `http://localhost:${port}`
const realmId = '0192f0c4-5b1e-7c4a-9d2e-3f4a5b6c7d8e'
/** Words the host forbids inside passwords (the "service" context). */
const contextWords = ['acmecorp']

const bff = (name) => import(pathToFileURL(join(root, 'packages/bff/dist', name)).href)
const [{ MemoryBrowserSessionStore, MemoryOAuthTransactionStore, MemoryPendingFlowStore, createAuthBff }, node, adapters] =
  await Promise.all([bff('index.js'), bff('node.js'), bff('adapters.js')])

const binding = resolve(root, process.env.SDK_AUTH_E2E_NODE_BINDING ?? 'crates/sdk-auth-node/index.js')
const native = createRequire(import.meta.url)(binding)
const directory = mkdtempSync(join(tmpdir(), 'sdk-auth-e2e-'))
const sqlitePath = join(directory, 'auth.db')
native.migrateSqlite(sqlitePath)
const service = new native.NodeAuthService({
  sqlitePath,
  activeKeyId: 'e2e',
  vaultKeys: [{ keyId: 'e2e', material: randomBytes(32) }],
  passwordContextWords: contextWords,
})

/** email -> verification tokens not yet taken. */
const mailbox = new Map()
const auth = createAuthBff({
  publicOrigin: origin,
  allowInsecureLoopback: true,
  providers: {},
  backend: node.createNodeAuthBackend({ realmId, service }),
  registration: node.createNodeRegistrationBackend({
    realmId,
    service,
    deliverVerification: async ({ email, token }) => {
      mailbox.set(email, [...(mailbox.get(email) ?? []), token])
    },
  }),
  transactions: new MemoryOAuthTransactionStore(),
  sessions: new MemoryBrowserSessionStore(),
  pendingFlows: new MemoryPendingFlowStore(),
})
const handle = adapters.toNodeHandler(auth, { publicOrigin: origin })

const files = {
  '/': ['host/index.html', 'text/html; charset=utf-8'],
  '/app.js': ['.build/app.js', 'text/javascript; charset=utf-8'],
  '/theme.css': ['.build/theme.css', 'text/css; charset=utf-8'],
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? '/', origin)
  if (url.pathname.startsWith('/auth/')) return void handle(req, res)
  if (url.pathname === '/__mail/take') {
    const email = url.searchParams.get('email') ?? ''
    const token = (mailbox.get(email) ?? []).shift()
    res.setHeader('content-type', 'application/json')
    res.statusCode = token === undefined ? 404 : 200
    return void res.end(JSON.stringify(token === undefined ? {} : { token }))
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

function stop() {
  server.closeAllConnections()
  server.close(() => {
    void service.close?.()
    try {
      rmSync(directory, { recursive: true, force: true })
    } catch {
      // Windows keeps the SQLite file locked while the native service is alive.
    }
    process.exit(0)
  })
}
process.on('SIGINT', stop)
process.on('SIGTERM', stop)

server.listen(port, '127.0.0.1', () => console.log(`e2e host listening on ${origin}`))
