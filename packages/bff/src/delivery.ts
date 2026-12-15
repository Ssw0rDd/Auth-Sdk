/** Out-of-band messages the BFF sends without waiting for them. */
export type DeliveryKind =
  | 'email_verification'
  | 'password_reset'
  | 'password_reset_code'
  | 'email_otp'
  | 'email_change'
  | 'email_change_revert'
  | 'account_restore'

/**
 * Receives a failed background delivery. The error comes from the host's own
 * delivery function and may carry the recipient address: route it to a
 * private log or a retry queue, never to the browser.
 */
export type DeliveryErrorHandler = (error: unknown, context: { kind: DeliveryKind }) => void

/**
 * Starts a delivery without awaiting it.
 *
 * A delivery runs only when the account exists, so awaiting it would make
 * the response slower for real accounts and reveal which addresses are
 * registered. The caller answers immediately; failures go to `onError`, and
 * `cleanup` (when given) retires whatever the message would have redeemed.
 */
export function dispatchDelivery(
  kind: DeliveryKind,
  send: () => Promise<void>,
  onError: DeliveryErrorHandler | undefined,
  cleanup?: () => Promise<void>,
): void {
  void (async () => {
    try {
      await send()
    } catch (error) {
      try {
        if (cleanup !== undefined) await cleanup()
      } catch {
        // The record expires on its own; the delivery error is the one to report.
      }
      try {
        ;(onError ?? defaultDeliveryError)(error, { kind })
      } catch {
        // A faulty handler must not become an unhandled rejection.
      }
    }
  })()
}

function defaultDeliveryError(_error: unknown, context: { kind: DeliveryKind }): void {
  // The error may contain the recipient address, so only the kind is logged.
  console.error(`[sdk-auth/bff] background ${context.kind} delivery failed; set onDeliveryError to handle it`)
}
