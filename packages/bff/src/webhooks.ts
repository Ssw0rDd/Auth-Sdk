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
  /** Allowed clock skew, in seconds: an integer from 0 to 3600, else `TypeError`. Default 300. */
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
  // Loaded on first use: a BFF that never receives webhooks never pays for it.
  const event = await (await import('./webhook-signature.js')).verifySignedWebhook(options)
  if (event === null) throw new WebhookVerificationError()
  return event
}
