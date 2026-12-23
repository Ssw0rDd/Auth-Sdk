/**
 * The calls the guards (guards.ts) make to third-party services, loaded on
 * their first use so a BFF without a guard does not ship them in its main
 * chunk.
 */
import type { HumanVerificationInput } from './guards.js'

/** Turnstile or hCaptcha `siteverify` for a token of valid length. */
export async function siteVerifyToken(
  fetcher: typeof fetch,
  endpoint: string,
  timeoutMs: number,
  secret: string,
  checkAction: boolean,
  input: HumanVerificationInput,
): Promise<boolean> {
  const response = await fetcher(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ secret, response: input.token }).toString(),
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  })
  if (!response.ok) throw new Error('human verification unavailable')
  const body: unknown = await response.json()
  if (body === null || typeof body !== 'object') throw new Error('human verification unavailable')
  const result = body as { success?: unknown; hostname?: unknown; action?: unknown }
  if (result.success !== true) return false
  if (result.hostname !== input.hostname) return false
  return !checkAction || result.action === input.action
}

/** Reads a body, aborting the stream as soon as it passes `limit` bytes. */
async function readCapped(response: Response, limit: number): Promise<string> {
  if (response.body === null) return ''
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let received = 0
  let text = ''
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    received += value.byteLength
    if (received > limit) {
      await reader.cancel().catch(() => undefined)
      throw new Error('breach source unavailable')
    }
    text += decoder.decode(value, { stream: true })
  }
  return text + decoder.decode()
}

/** Pwned Passwords range lookup: only five hex characters of the SHA-1 leave the server. */
export async function isPwnedPassword(
  fetcher: typeof fetch,
  endpoint: string,
  timeoutMs: number,
  minimumCount: number,
  password: string,
): Promise<boolean> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password)))
  const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase()
  const response = await fetcher(`${endpoint}${hex.slice(0, 5)}`, {
    headers: { 'add-padding': 'true' },
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  })
  if (!response.ok) throw new Error('breach source unavailable')
  const text = await readCapped(response, 262_144)
  // A real answer is a list of `<35 hex>:<count>` lines (hundreds, with
  // padding). Anything else, such as a proxy's block page, is an outage.
  const suffix = hex.slice(5)
  let lines = 0
  let hits = -1
  for (const line of text.split('\n')) {
    // One trailing CR is a line ending; any other space is not, as in the Rust parser.
    const entry = line.endsWith('\r') ? line.slice(0, -1) : line
    if (entry === '') continue
    if (!/^[0-9A-F]{35}:\d{1,10}$/u.test(entry)) throw new Error('breach source unavailable')
    lines += 1
    if (entry.slice(0, 35) === suffix) hits = Number.parseInt(entry.slice(36), 10)
  }
  if (lines === 0) throw new Error('breach source unavailable')
  return hits >= 0 && hits >= minimumCount
}
