import { readFile } from 'node:fs/promises'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { serve } from '@hono/node-server'
import { serveStatic } from '@hono/node-server/serve-static'
import { Hono } from 'hono'
import { honoHandler } from '@sdk-auth/bff/adapters'
import { createSdkAuthFromEnv } from '@sdk-auth/bff/env'

// Reads .env. Development only: a real app emails the link and never logs a token.
const peers = new WeakMap() // request -> socket address, for the lock after failures; behind a proxy, use what it reports
const auth = await createSdkAuthFromEnv(process.env, {
  migrate: true,
  fetchClientAddress: (request) => peers.get(request),
  deliverVerification: ({ email, token }) => console.log(`verify ${email}: http://localhost:4401/#verify=${token}`),
})
const vendor = dirname(fileURLToPath(import.meta.resolve('@sdk-auth/browser'))) // served as built: no bundler
const app = new Hono()
  .all('/auth/*', (c) => (peers.set(c.req.raw, c.env.incoming.socket.remoteAddress), honoHandler(auth.handler)(c)))
  .get('/vendor/:file', async (c) => new Response(await readFile(join(vendor, basename(c.req.param('file')))),
    { headers: { 'content-type': 'text/javascript' } }))
  .use('*', serveStatic({ root: './public' }))
serve({ fetch: app.fetch, port: 4401 }, () => console.log('http://localhost:4401'))
