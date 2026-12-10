/**
 * Verifies a webhook sent by the SDK's dispatcher (Standard Webhooks format):
 * `webhook-id`, `webhook-timestamp` and `webhook-signature` headers, HMAC-SHA256
 * over `"{id}.{timestamp}.{body}"` with a `whsec_` secret.
 *
 * Pass the raw body exactly as received; a re-serialized JSON object does not
 * verify. Deduplicate on the returned `id`: delivery is at-least-once.
 */

export interface SdkAuthWebhookEvent {
  id: string
  type: string
  realm_id: string
  user_id: string
  created_at: string
  data: Record<string, unknown>
}

export interface VerifyWebhookOptions {
  /** One or more `whsec_<base64>` secrets (current and previous while rotating). */
  secrets: readonly string[]
  /** Raw request headers. */
  headers: Headers | Record<string, string | string[] | undefined>
  /** Raw request body. */
  body: string | Uint8Array
  /** Allowed clock skew, in seconds. Default 300. */
  toleranceSeconds?: number
  /** Injectable clock, in milliseconds. */
  now?: () => number
}

export class WebhookVerificationError extends Error {
  constructor() {
    super('webhook verification failed')
    this.name = 'WebhookVerificationError'
  }
}

/** Resolves the parsed event, or rejects with {@link WebhookVerificationError}. */
export async function verifyWebhook(options: VerifyWebhookOptions): Promise<SdkAuthWebhookEvent> {
  const id = header(options.headers, 'webhook-id')
  const timestamp = header(options.headers, 'webhook-timestamp')
  const signature = header(options.headers, 'webhook-signature')
  if (id === null || timestamp === null || signature === null || id.length > 256 || !/^\d{1,12}$/u.test(timestamp)) {
    throw new WebhookVerificationError()
  }
  const tolerance = options.toleranceSeconds ?? 300
  const now = Math.floor((options.now ?? Date.now)() / 1_000)
  if (Math.abs(now - Number(timestamp)) > tolerance) throw new WebhookVerificationError()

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
  throw new WebhookVerificationError()
}

function parseEvent(body: Uint8Array, id: string): SdkAuthWebhookEvent {
  let parsed: unknown
  try {
    parsed = JSON.parse(new TextDecoder().decode(body))
  } catch {
    throw new WebhookVerificationError()
  }
  if (parsed === null || typeof parsed !== 'object') throw new WebhookVerificationError()
  const event = parsed as Partial<SdkAuthWebhookEvent>
  if (event.id !== id || typeof event.type !== 'string' || typeof event.realm_id !== 'string' ||
    typeof event.user_id !== 'string' || typeof event.created_at !== 'string' ||
    event.data === null || typeof event.data !== 'object') {
    throw new WebhookVerificationError()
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
