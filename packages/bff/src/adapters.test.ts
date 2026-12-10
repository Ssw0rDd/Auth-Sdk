import { createServer, request as httpRequest, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'

import { CLIENT_ADDRESS_HEADER, honoHandler, nextRouteHandlers, originalRequest, toNodeHandler, type FetchHandler } from './adapters.js'

const ORIGIN = 'https://app.example.com'

interface Echo {
  url: string
  method: string
  body: string
  host: string | null
  client: string | null
  cookie: string | null
}

const echo: FetchHandler = async (request) => {
  const payload: Echo = {
    url: request.url,
    method: request.method,
    body: await request.text(),
    host: request.headers.get('host'),
    client: request.headers.get(CLIENT_ADDRESS_HEADER),
    cookie: request.headers.get('cookie'),
  }
  const headers = new Headers({ 'content-type': 'application/json' })
  headers.append('set-cookie', '__Host-a=1; Path=/; Secure; HttpOnly')
  headers.append('set-cookie', '__Host-b=2; Path=/; Secure; HttpOnly')
  return new Response(JSON.stringify(payload), { status: 201, headers })
}

const servers: Server[] = []

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))))
})

async function listen(
  handler: (request: IncomingMessage, response: import('node:http').ServerResponse) => void | Promise<void>,
): Promise<number> {
  const server = createServer((request, response) => void handler(request, response))
  servers.push(server)
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  return (server.address() as AddressInfo).port
}

interface Reply {
  status: number
  headers: IncomingMessage['headers']
  body: string
}

function call(port: number, options: { method?: string; path: string; headers?: Record<string, string>; body?: string }): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const outgoing = httpRequest(
      { host: '127.0.0.1', port, method: options.method ?? 'GET', path: options.path, headers: options.headers },
      (response) => {
        let body = ''
        response.setEncoding('utf8')
        response.on('data', (chunk: string) => (body += chunk))
        response.on('end', () => resolve({ status: response.statusCode ?? 0, headers: response.headers, body }))
      },
    )
    outgoing.on('error', reject)
    if (options.body !== undefined) outgoing.write(options.body)
    outgoing.end()
  })
}

describe('toNodeHandler', () => {
  it('builds the URL from the public origin, forwards the body and every cookie', async () => {
    const port = await listen(toNodeHandler(echo, { publicOrigin: ORIGIN }))
    const reply = await call(port, {
      method: 'POST',
      path: '/auth/login?x=1',
      headers: { host: 'evil.example', 'content-type': 'application/json', cookie: 'a=1' },
      body: '{"email":"a@example.com"}',
    })
    expect(reply.status).toBe(201)
    const payload = JSON.parse(reply.body) as Echo
    expect(payload.url).toBe('https://app.example.com/auth/login?x=1')
    expect(payload.method).toBe('POST')
    expect(payload.body).toBe('{"email":"a@example.com"}')
    expect(payload.cookie).toBe('a=1')
    expect(reply.headers['set-cookie']).toEqual([
      '__Host-a=1; Path=/; Secure; HttpOnly',
      '__Host-b=2; Path=/; Secure; HttpOnly',
    ])
  })

  it('replaces a client-supplied address header with the TCP peer', async () => {
    const port = await listen(toNodeHandler(echo, { publicOrigin: ORIGIN }))
    const reply = await call(port, { path: '/auth/session', headers: { [CLIENT_ADDRESS_HEADER]: '203.0.113.9' } })
    expect((JSON.parse(reply.body) as Echo).client).toBe('127.0.0.1')

    const custom = await listen(toNodeHandler(echo, { publicOrigin: ORIGIN, clientAddress: () => undefined }))
    const hidden = await call(custom, { path: '/auth/session', headers: { [CLIENT_ADDRESS_HEADER]: '203.0.113.9' } })
    expect((JSON.parse(hidden.body) as Echo).client).toBeNull()
  })

  it('refuses oversized bodies, absolute-form targets and pre-parsed bodies', async () => {
    const port = await listen(toNodeHandler(echo, { publicOrigin: ORIGIN, maxBodyBytes: 8 }))
    const tooLarge = await call(port, { method: 'POST', path: '/auth/login', body: '0123456789' })
    expect(tooLarge.status).toBe(413)
    const absolute = await call(port, { path: 'http://evil.example/auth/login' })
    expect(absolute.status).toBe(400)

    const parsed = await listen((request, response) => {
      Object.assign(request, { body: {} })
      return toNodeHandler(echo, { publicOrigin: ORIGIN })(request, response)
    })
    const failed = await call(parsed, { method: 'POST', path: '/auth/login', body: '{}' })
    expect(failed.status).toBe(500)

    // The adapter's own answers carry the BFF's static security headers.
    for (const reply of [tooLarge, absolute, failed]) {
      expect(reply.headers).toMatchObject({
        'cache-control': 'no-store, max-age=0',
        'content-security-policy': "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        'content-type': 'application/json; charset=utf-8',
        'cross-origin-opener-policy': 'same-origin',
        'cross-origin-resource-policy': 'same-origin',
        'permissions-policy': 'camera=(), geolocation=(), microphone=(), payment=(), usb=()',
        pragma: 'no-cache',
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
      })
    }
  })

  it('uses the mount-independent originalUrl and passes errors to next', async () => {
    const port = await listen((request, response) => {
      Object.assign(request, { originalUrl: '/auth/session', url: '/session' })
      return toNodeHandler(echo, { publicOrigin: ORIGIN })(request, response)
    })
    expect((JSON.parse((await call(port, { path: '/session' })).body) as Echo).url).toBe(
      'https://app.example.com/auth/session',
    )

    let forwarded: unknown
    const failing = await listen((request, response) =>
      toNodeHandler(() => Promise.reject(new Error('boom')), { publicOrigin: ORIGIN })(request, response, (error) => {
        forwarded = error
        response.statusCode = 502
        response.end()
      }),
    )
    expect((await call(failing, { path: '/auth/session' })).status).toBe(502)
    expect(forwarded).toBeInstanceOf(Error)
  })

  it('rejects an origin with a path', () => {
    expect(() => toNodeHandler(echo, { publicOrigin: 'https://app.example.com/auth' })).toThrow(TypeError)
  })
})

describe('fetch-native adapters', () => {
  it('pass the request through unchanged', async () => {
    const request = new Request('https://app.example.com/auth/session')
    const handlers = nextRouteHandlers(echo)
    expect((await handlers.GET(request)).status).toBe(201)
    expect((await honoHandler(echo)({ req: { raw: request.clone() } })).status).toBe(201)
  })

  it('let the host find the request it passed in, even after the forged header made a copy', async () => {
    const seen: Request[] = []
    const spy: FetchHandler = async (request) => { seen.push(request); return new Response(null, { status: 204 }) }
    const plain = new Request('https://app.example.com/auth/session')
    const forged = new Request('https://app.example.com/auth/session', { headers: { [CLIENT_ADDRESS_HEADER]: '203.0.113.9' } })
    await nextRouteHandlers(spy).GET(plain)
    await nextRouteHandlers(spy).GET(forged)
    await honoHandler(spy)({ req: { raw: forged } })
    expect(seen[0]).toBe(plain)
    expect(seen[1]).not.toBe(forged)
    expect(seen[1]?.headers.has(CLIENT_ADDRESS_HEADER)).toBe(false)
    expect([originalRequest(seen[0]!), originalRequest(seen[1]!), originalRequest(seen[2]!)]).toEqual([plain, forged, forged])
    expect(originalRequest(seen[1]!)).toBe(forged)
    const stranger = new Request('https://app.example.com/')
    expect(originalRequest(stranger)).toBe(stranger)
  })

  it('discard the client address header a client wrote, keeping the rest of the request', async () => {
    const forged = () => new Request('https://app.example.com/auth/password', {
      method: 'POST',
      headers: { [CLIENT_ADDRESS_HEADER]: '203.0.113.9', cookie: 'a=1' },
      body: 'payload',
    })
    for (const response of [
      await nextRouteHandlers(echo).POST(forged()),
      await honoHandler(echo)({ req: { raw: forged() } }),
    ]) {
      const seen = (await response.json()) as Echo
      expect(seen.client).toBeNull()
      expect(seen.cookie).toBe('a=1')
      expect(seen.body).toBe('payload')
      expect(seen.method).toBe('POST')
    }
  })
})
