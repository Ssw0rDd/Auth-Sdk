/**
 * The body of `verifyWebhook` (webhooks.ts), loaded on its first call so a
 * BFF that never receives webhooks does not ship it in its main chunk. It
 * imports nothing at run time, so the main chunk stays one chunk.
 */
import type { SdkAuthWebhookEvent, VerifyWebhookOptions } from './webhooks.js'

/** The parsed event, or null when the webhook does not verify. */
export async function verifySignedWebhook(options: VerifyWebhookOptions): Promise<SdkAuthWebhookEvent | null> {
  const id = header(options.headers, 'webhook-id')
  const timestamp = header(options.headers, 'webhook-timestamp')
  const signature = header(options.headers, 'webhook-signature')
  if (id === null || timestamp === null || signature === null || id.length > 256 || !/^\d{1,12}$/u.test(timestamp)) {
    return null
  }
  const tolerance = options.toleranceSeconds ?? 300
  // NaN would make every timestamp comparison false and switch the check off.
  if (!Number.isInteger(tolerance) || tolerance < 0 || tolerance > 3_600) {
    throw new TypeError('toleranceSeconds must be an integer from 0 to 3600')
  }
  const clock = (options.now ?? Date.now)()
  if (!Number.isFinite(clock)) throw new TypeError('now() must return a finite number')
  const now = Math.floor(clock / 1_000)
  if (Math.abs(now - Number(timestamp)) > tolerance) return null

  const body = typeof options.body === 'string' ? new TextEncoder().encode(options.body) : options.body
  const prefix = new TextEncoder().encode(`${id}.${timestamp}.`)
  const signed = new Uint8Array(prefix.length + body.length)
  signed.set(prefix)
  signed.set(body, prefix.length)

  const candidates = signature
    .split(' ')
    .slice(0, 16)
    .filter((entry) => entry.startsWith('v1,'))
    .map((entry) => decodeBase64(entry.slice(3)))
    .filter((value): value is Uint8Array<ArrayBuffer> => value !== null)
  for (const secret of options.secrets) {
    const raw = decodeBase64(secret.startsWith('whsec_') ? secret.slice(6) : secret)
    if (raw === null || raw.length < 24) continue
    const key = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify'])
    for (const candidate of candidates) {
      if (await crypto.subtle.verify('HMAC', key, candidate, signed)) return parseEvent(body, id)
    }
  }
  return null
}

function parseEvent(body: Uint8Array, id: string): SdkAuthWebhookEvent | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(new TextDecoder().decode(body))
  } catch {
    return null
  }
  if (parsed === null || typeof parsed !== 'object') return null
  const event = parsed as Partial<SdkAuthWebhookEvent>
  if (event.id !== id || typeof event.type !== 'string' || typeof event.realm_id !== 'string' ||
    typeof event.user_id !== 'string' || typeof event.created_at !== 'string' ||
    event.data === null || typeof event.data !== 'object') {
    return null
  }
  return event as SdkAuthWebhookEvent
}

function header(headers: VerifyWebhookOptions['headers'], name: string): string | null {
  if (headers instanceof Headers) return headers.get(name)
  const value = headers[name] ?? headers[name.toLowerCase()]
  if (Array.isArray(value)) return value.length === 1 ? (value[0] ?? null) : null
  return value ?? null
}

function decodeBase64(value: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/u.test(value)) return null
  try {
    return Uint8Array.from(atob(value), (char) => char.charCodeAt(0))
  } catch {
    return null
  }
}
