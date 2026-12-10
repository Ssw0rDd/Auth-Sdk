import { afterEach, describe, expect, it, vi } from 'vitest'

import { BrowserAuthClient, BrowserAuthError, isBrowserAuthError } from './index.js'
import type { BrowserAuthClientOptions } from './index.js'

const csrfToken = 'csrf_0123456789abcdefghijklmnopqrstuvwxyzABCDEF'

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })
}

/** Never answers; fails like a real fetch when its signal aborts. */
function hang(init: RequestInit | undefined): Promise<Response> {
  return new Promise((_resolve, reject) => {
    init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')), { once: true })
  })
}

function client(fetcher: typeof fetch, extra: Partial<BrowserAuthClientOptions> = {}): BrowserAuthClient {
  return new BrowserAuthClient({ baseUrl: 'https://app.example.com/auth', fetch: fetcher, ...extra })
}

async function failure(promise: Promise<unknown>): Promise<BrowserAuthError> {
  try {
    await promise
  } catch (error) {
    expect(error).toBeInstanceOf(BrowserAuthError)
    return error as BrowserAuthError
  }
  throw new Error('expected a rejection')
}

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('caller cancellation', () => {
  it('rejects with aborted before any request when the signal is already aborted', async () => {
    const fetcher = vi.fn(async () => json({ authenticated: false }))
    const error = await failure(client(fetcher).session({ signal: AbortSignal.abort() }))
    expect(error.code).toBe('aborted')
    expect(error.status).toBe(0)
    expect(isBrowserAuthError(error, 'aborted')).toBe(true)
    expect(fetcher).not.toHaveBeenCalled()
  })

  it('tells an abort during the request apart from a network failure', async () => {
    const seen: Array<AbortSignal | null | undefined> = []
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      seen.push(init?.signal)
      return hang(init)
    })
    const controller = new AbortController()
    const pending = failure(client(fetcher).session({ signal: controller.signal }))
    controller.abort()
    expect((await pending).code).toBe('aborted')
    expect(seen[0]?.aborted).toBe(true)

    const offline = vi.fn(async () => {
      throw new TypeError('Failed to fetch')
    })
    expect((await failure(client(offline).session({ signal: new AbortController().signal }))).code).toBe('network_error')
  })

  it('aborts a mutation while it waits for the CSRF token, without failing other callers', async () => {
    let releaseCsrf: (response: Response) => void = () => {}
    const posts: string[] = []
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/csrf')) return new Promise<Response>((resolve) => (releaseCsrf = resolve))
      posts.push(String(input))
      return new Response(null, { status: 204 })
    })
    const auth = client(fetcher)
    const controller = new AbortController()
    const cancelled = failure(auth.logout({ signal: controller.signal }))
    const patient = auth.requestPasswordReset({ email: 'owner@example.com' })
    controller.abort()
    expect((await cancelled).code).toBe('aborted')
    releaseCsrf(json({ csrfToken }))
    await expect(patient).resolves.toBeUndefined()
    expect(posts).toEqual(['https://app.example.com/auth/password/reset/request'])
  })

  it('cancels a mutation in flight and never repeats it', async () => {
    const posts: RequestInit[] = []
    const fetcher = vi.fn(async (input: RequestInit | URL | string, init?: RequestInit) => {
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      posts.push(init ?? {})
      return hang(init)
    })
    const controller = new AbortController()
    const pending = failure(client(fetcher).logout({ signal: controller.signal }))
    await vi.waitFor(() => expect(posts).toHaveLength(1))
    controller.abort()
    expect((await pending).code).toBe('aborted')
    expect(posts).toHaveLength(1)
  })

  it('honors the signal in the lazily loaded account methods', async () => {
    const early = vi.fn(async () => json({}))
    expect((await failure(client(early).sessions(undefined, { signal: AbortSignal.abort() }))).code).toBe('aborted')
    expect(early).not.toHaveBeenCalled()

    const controller = new AbortController()
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => hang(init))
    const pending = failure(client(fetcher).passkeys({ signal: controller.signal }))
    await vi.waitFor(() => expect(fetcher).toHaveBeenCalled())
    controller.abort()
    expect((await pending).code).toBe('aborted')

    const mutating = new AbortController()
    const calls: Array<AbortSignal | null | undefined> = []
    const posting = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      calls.push(init?.signal)
      return hang(init)
    })
    const revoking = failure(client(posting).revokeSession('018fae96-497a-7b00-8000-000000000001', { signal: mutating.signal }))
    await vi.waitFor(() => expect(calls).toHaveLength(1))
    mutating.abort()
    expect((await revoking).code).toBe('aborted')
    expect(calls[0]?.aborted).toBe(true)
  })
})

describe('timeoutMs', () => {
  it('fails a request that never answers with network_error, 30 s by default', async () => {
    vi.useFakeTimers()
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => hang(init))
    const pending = failure(client(fetcher).session())
    await vi.advanceTimersByTimeAsync(29_999)
    expect(vi.getTimerCount()).toBe(1)
    await vi.advanceTimersByTimeAsync(2)
    expect((await pending).code).toBe('network_error')
  })

  it('uses the configured limit, and 0 turns it off', async () => {
    vi.useFakeTimers()
    const short = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => hang(init))
    const limited = failure(client(short, { timeoutMs: 50 }).session())
    await vi.advanceTimersByTimeAsync(51)
    expect((await limited).code).toBe('network_error')

    let answer: (response: Response) => void = () => {}
    const slow = vi.fn(async () => new Promise<Response>((resolve) => (answer = resolve)))
    const unlimited = client(slow, { timeoutMs: 0 }).session()
    expect(vi.getTimerCount()).toBe(0)
    await vi.advanceTimersByTimeAsync(3_600_000)
    answer(json({ authenticated: false }))
    await expect(unlimited).resolves.toEqual({ authenticated: false })
  })

  it('clears its timer once the response arrives', async () => {
    vi.useFakeTimers()
    const fetcher = vi.fn(async () => json({ authenticated: false }))
    await client(fetcher).session()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('refuses a negative or non-finite limit', () => {
    for (const timeoutMs of [-1, Number.NaN, Number.POSITIVE_INFINITY, 2_147_483_648, 1e12]) {
      expect(() => client(vi.fn(), { timeoutMs })).toThrow('timeoutMs')
    }
    expect(() => client(vi.fn(), { timeoutMs: 2_147_483_647 })).not.toThrow()
  })
})

/** Headers arrive at once; the body never ends (until the fetch's own signal aborts it, like a real one). */
const stalledBody = (init: RequestInit | undefined, status = 200) =>
  new Response(new ReadableStream({ start() {} }), { status, headers: { 'content-type': 'application/json' } })

describe('the body is under the signal and the timeout', () => {
  it('rejects with aborted soon after the caller aborts a body that never ends', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => stalledBody(init))
    const controller = new AbortController()
    const startedAt = performance.now()
    const pending = failure(client(fetcher, { timeoutMs: 0 }).session({ signal: controller.signal }))
    setTimeout(() => controller.abort(), 50)
    expect((await pending).code).toBe('aborted')
    expect(performance.now() - startedAt).toBeLessThan(1_000)
  })

  it('times out a body that never ends as network_error', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => stalledBody(init))
    const startedAt = performance.now()
    const error = await failure(client(fetcher, { timeoutMs: 80 }).session())
    expect(error.code).toBe('network_error')
    expect(performance.now() - startedAt).toBeLessThan(1_000)
  })

  it('still reads a normal body, an empty one and a 204', async () => {
    const auth = client(vi.fn(async (input: RequestInfo | URL) =>
      String(input).endsWith('/csrf') ? json({ csrfToken }) : new Response(null, { status: 204 })))
    await expect(auth.logout()).resolves.toBeUndefined()
    await expect(client(vi.fn(async () => json({ authenticated: false }))).session()).resolves.toEqual({ authenticated: false })
  })
})

describe('error codes from the wire', () => {
  it('reads only the codes the BFF sends; every client-side code becomes request_failed', async () => {
    for (const code of ['aborted', 'network_error', 'ceremony_cancelled', 'invalid_response', 'passkey_unavailable', 'made_up']) {
      const fetcher = vi.fn(async () => json({ error: code }, 500))
      const error = await failure(client(fetcher).session())
      expect(error.code, code).toBe('request_failed')
      expect(error.status).toBe(500)
    }
    const known = vi.fn(async () => json({ error: 'rate_limited' }, 429))
    expect((await failure(client(known).session())).code).toBe('rate_limited')
  })
})

describe('retryAfter', () => {
  const retry = async (status: number, header: string | null) => {
    const fetcher = vi.fn(async () =>
      json({ error: status === 429 ? 'rate_limited' : 'temporarily_unavailable' }, status, header === null ? {} : { 'retry-after': header }),
    )
    return failure(client(fetcher).session())
  }

  it('carries whole seconds from a 429 or 503', async () => {
    expect((await retry(429, '30')).retryAfter).toBe(30)
    expect((await retry(503, '120')).retryAfter).toBe(120)
    expect((await retry(429, ' 7 ')).retryAfter).toBe(7)
    expect((await retry(429, '0')).retryAfter).toBe(1)
    expect((await retry(429, '3600')).retryAfter).toBe(3_600)
    const error = await retry(429, '30')
    expect(error.code).toBe('rate_limited')
    expect(error.status).toBe(429)
  })

  it('caps an enormous value at 3600', async () => {
    expect((await retry(429, '3601')).retryAfter).toBe(3_600)
    expect((await retry(503, '99999999999')).retryAfter).toBe(3_600)
    expect((await retry(503, '9'.repeat(20))).retryAfter).toBe(3_600)
  })

  it('is undefined when absent or not a plain number of seconds', async () => {
    expect((await retry(429, null)).retryAfter).toBeUndefined()
    for (const header of ['', 'soon', '-5', '1.5', '1e3', '+9', '0x10', 'Wed, 21 Oct 2099 07:28:00 GMT', '9'.repeat(21)]) {
      expect((await retry(503, header)).retryAfter, header).toBeUndefined()
    }
  })

  it('is ignored for other statuses and kept when the body is not JSON', async () => {
    const bad = vi.fn(async () => json({ error: 'invalid_request' }, 400, { 'retry-after': '30' }))
    expect((await failure(client(bad).session())).retryAfter).toBeUndefined()

    const proxy = vi.fn(async () => new Response('busy', { status: 503, headers: { 'retry-after': '15' } }))
    const error = await failure(client(proxy).session())
    expect(error.code).toBe('request_failed')
    expect(error.retryAfter).toBe(15)
  })

  it('is undefined on errors the client raises itself', () => {
    expect(new BrowserAuthError(0, 'network_error').retryAfter).toBeUndefined()
  })
})

describe('no automatic retry', () => {
  it('sends a mutation once when the network fails', async () => {
    const posts: string[] = []
    const fetcher = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      posts.push(String(input))
      throw new TypeError('Failed to fetch')
    })
    expect((await failure(client(fetcher).register({ email: 'owner@example.com', password: 'correct horse battery' }))).code).toBe('network_error')
    expect(posts).toHaveLength(1)
  })

  it('sends a GET once when the network fails', async () => {
    const fetcher = vi.fn(async () => {
      throw new TypeError('Failed to fetch')
    })
    expect((await failure(client(fetcher).session())).code).toBe('network_error')
    expect(fetcher).toHaveBeenCalledTimes(1)
  })

  it('sends a mutation once when the server answers 503', async () => {
    const posts: string[] = []
    const fetcher = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith('/csrf')) return json({ csrfToken })
      posts.push(String(input))
      return json({ error: 'temporarily_unavailable' }, 503, { 'retry-after': '2' })
    })
    const error = await failure(client(fetcher).logout())
    expect(error.retryAfter).toBe(2)
    expect(posts).toHaveLength(1)
  })
})

describe('account chunk', () => {
  it('reads a chunk that fails to load as network_error, every time', async () => {
    vi.resetModules()
    vi.doMock('./account.js', () => {
      throw new Error('chunk 404')
    })
    try {
      const { BrowserAuthClient: Fresh, BrowserAuthError: FreshError } = await import('./index.js')
      const auth = new Fresh({ baseUrl: 'https://app.example.com/auth', fetch: vi.fn() })
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const error = await auth.passkeys().catch((e: unknown) => e)
        expect(error).toBeInstanceOf(FreshError)
        expect((error as BrowserAuthError).code).toBe('network_error')
      }
    } finally {
      vi.doUnmock('./account.js')
    }
  })
})
