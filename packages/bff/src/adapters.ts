/**
 * Thin adapters from the BFF's Fetch handler to common servers.
 *
 * - Next.js (App Router), Hono, Bun, Deno and Cloudflare speak Fetch already:
 *   use {@link nextRouteHandlers}, {@link honoHandler} or the handler itself.
 * - Express, Fastify and `node:http` use {@link toNodeHandler}.
 *
 * The request URL is always built from the configured public origin, never
 * from the `Host` header, so a forged host cannot change cookie scope or
 * redirect targets.
 */
import type { IncomingMessage, ServerResponse } from 'node:http'

/** A Fetch handler, such as `createAuthBff(...)` or `runtime.fetch`. */
export type FetchHandler = (request: Request) => Promise<Response>

/**
 * Request header that carries the client address computed by
 * {@link toNodeHandler}. That adapter discards any value the client sent
 * under this name first; {@link nextRouteHandlers} and {@link honoHandler}
 * do the same. A handler called with a raw Fetch `Request` has no such
 * guarantee: a `device` hook must not trust the header there.
 */
export const CLIENT_ADDRESS_HEADER = 'x-sdk-auth-client-address'

export interface NodeHandlerOptions {
  /** Same value as the BFF's `publicOrigin`, e.g. `https://app.example.com`. */
  publicOrigin: string
  /** Largest accepted request body. Default 1 MiB. */
  maxBodyBytes?: number
  /**
   * The client address to expose under {@link CLIENT_ADDRESS_HEADER}.
   * Default: the TCP peer (`req.socket.remoteAddress`). Behind a proxy,
   * return the address your trusted proxy reports, never a raw
   * `x-forwarded-for` the client can write.
   */
  clientAddress?: (request: IncomingMessage) => string | undefined
}

type NodeRequest = IncomingMessage & { originalUrl?: string; body?: unknown }
type NextFunction = (error?: unknown) => void

const DEFAULT_MAX_BODY = 1024 * 1024
const BODYLESS = new Set(['GET', 'HEAD'])

/**
 * Wraps a Fetch handler as `(req, res, next?)` for Express, Fastify
 * (`reply.hijack()`, then pass `request.raw` and `reply.raw`) and
 * `node:http`.
 *
 * Mount it before any body parser: a body that was already consumed cannot
 * be forwarded, and the adapter refuses it instead of guessing.
 */
export function toNodeHandler(
  handler: FetchHandler,
  options: NodeHandlerOptions,
): (request: IncomingMessage, response: ServerResponse, next?: NextFunction) => Promise<void> {
  const origin = new URL(options.publicOrigin)
  if (origin.origin !== options.publicOrigin.replace(/\/$/u, '') || origin.pathname !== '/') {
    throw new TypeError('publicOrigin must be an origin such as https://app.example.com')
  }
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new TypeError('maxBodyBytes must be a positive integer')
  }
  const clientAddress = options.clientAddress ?? ((request: IncomingMessage) => request.socket.remoteAddress)

  return async (rawRequest, response, next) => {
    const request = rawRequest as NodeRequest
    try {
      const path = request.originalUrl ?? request.url ?? '/'
      if (!path.startsWith('/') || path.startsWith('//')) {
        send(response, 400, { error: 'invalid_request' })
        return
      }
      const method = (request.method ?? 'GET').toUpperCase()
      if (request.body !== undefined && !BODYLESS.has(method)) {
        throw new TypeError('mount the SDK-Auth handler before body parsers')
      }
      const body = BODYLESS.has(method) ? undefined : await readBody(request, maxBodyBytes)
      if (body === 'too_large') {
        send(response, 413, { error: 'invalid_request' })
        return
      }
      const init: RequestInit = { method, headers: toHeaders(request, clientAddress(request)) }
      if (body !== undefined && body.length > 0) init.body = body
      const fetchRequest = new Request(new URL(path, origin), init)
      await writeResponse(response, await handler(fetchRequest), method)
    } catch (error) {
      if (next !== undefined) {
        next(error)
        return
      }
      if (!response.headersSent) send(response, 500, { error: 'temporarily_unavailable' })
      else response.destroy()
    }
  }
}

function toHeaders(request: IncomingMessage, address: string | undefined): Headers {
  const headers = new Headers()
  for (const [name, value] of Object.entries(request.headers)) {
    if (name.startsWith(':') || name === CLIENT_ADDRESS_HEADER || value === undefined) continue
    if (Array.isArray(value)) {
      for (const item of value) headers.append(name, item)
    } else {
      headers.set(name, value)
    }
  }
  if (address !== undefined && address.length > 0 && address.length <= 64) {
    headers.set(CLIENT_ADDRESS_HEADER, address)
  }
  return headers
}

async function readBody(request: IncomingMessage, limit: number): Promise<Uint8Array<ArrayBuffer> | 'too_large'> {
  const declared = Number(request.headers['content-length'] ?? '0')
  if (Number.isFinite(declared) && declared > limit) return 'too_large'
  const chunks: Uint8Array[] = []
  let size = 0
  for await (const chunk of request) {
    const bytes = typeof chunk === 'string' ? new TextEncoder().encode(chunk) : (chunk as Uint8Array)
    size += bytes.length
    if (size > limit) return 'too_large'
    chunks.push(bytes)
  }
  const body = new Uint8Array(size)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.length
  }
  return body
}

async function writeResponse(response: ServerResponse, fetchResponse: Response, method: string): Promise<void> {
  response.statusCode = fetchResponse.status
  const cookies = fetchResponse.headers.getSetCookie()
  fetchResponse.headers.forEach((value, name) => {
    if (name !== 'set-cookie') response.setHeader(name, value)
  })
  if (cookies.length > 0) response.setHeader('set-cookie', cookies)
  const body = method === 'HEAD' ? new Uint8Array() : new Uint8Array(await fetchResponse.arrayBuffer())
  response.end(body)
}

/**
 * The static headers of every BFF response (`securityHeaders` in index.ts),
 * for the answers this adapter gives on its own. Tests pin both lists to the
 * same values. HSTS depends on the BFF's configuration, so it is left out.
 */
const SECURITY_HEADERS: Record<string, string> = {
  'cache-control': 'no-store, max-age=0',
  'content-security-policy': "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'permissions-policy': 'camera=(), geolocation=(), microphone=(), payment=(), usb=()',
  pragma: 'no-cache',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
}

function send(response: ServerResponse, status: number, body: Record<string, string>): void {
  response.statusCode = status
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) response.setHeader(name, value)
  response.setHeader('content-type', 'application/json; charset=utf-8')
  response.end(JSON.stringify(body))
}

/**
 * Route handlers for a Next.js App Router catch-all, e.g.
 * `app/auth/[...sdk]/route.ts`: `export const { GET, POST } = nextRouteHandlers(bff)`.
 * Set `export const runtime = 'nodejs'` when the backend uses the native binding.
 */
export function nextRouteHandlers(handler: FetchHandler): Record<'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS', FetchHandler> {
  const route: FetchHandler = (request) => handler(withoutClientAddress(request))
  return { GET: route, HEAD: route, POST: route, PUT: route, PATCH: route, DELETE: route, OPTIONS: route }
}

/** Hono: `app.all('/auth/*', honoHandler(bff))`. */
export function honoHandler(handler: FetchHandler): (context: { req: { raw: Request } }) => Promise<Response> {
  return (context) => handler(withoutClientAddress(context.req.raw))
}

const ORIGINAL = new WeakMap<Request, Request>()

/** The request the host handed to the adapter, before the client's address header was dropped. */
export function originalRequest(request: Request): Request {
  return ORIGINAL.get(request) ?? request
}

/** The client address header is ours to set; whatever arrived under that name came from the client. */
function withoutClientAddress(request: Request): Request {
  if (!request.headers.has(CLIENT_ADDRESS_HEADER)) return request
  const headers = new Headers(request.headers)
  headers.delete(CLIENT_ADDRESS_HEADER)
  const clean = new Request(request, { headers })
  ORIGINAL.set(clean, request)
  return clean
}
