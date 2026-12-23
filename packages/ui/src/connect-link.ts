import type { LinkProof, LinkSubmitDetail, SdkAuthLink } from './auth-link.js'
import { isProof, run, type Failure } from './connect-shared.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/** Client surface the link screen needs; `@sdk-auth/browser` satisfies it. */
export interface TokenBlindLinkClient {
  session(): Promise<{ authenticated: boolean }>
  completeFederatedLink(proof: LinkProof): Promise<void>
  cancelPendingFlow(): Promise<void>
}

export interface ConnectAuthLinkOptions {
  /** Replaces the link failure text, code-specific ones included; unset uses the locale catalog. */
  errorMessage?: string
  /** Called after the identity was linked; the pending cookie is already cleared. */
  onLinked?: () => void | Promise<void>
  /** Called after the user declined; the pending link was cancelled server-side. */
  onCancelled?: () => void | Promise<void>
}

/**
 * Drives the post-callback account-link screen. Checks for a browser session
 * first so the component knows whether to ask the host for sign-in or for proof.
 */
export function connectAuthLink(
  element: SdkAuthLink,
  client: TokenBlindLinkClient,
  options: ConnectAuthLinkOptions = {},
): () => void {
  const errorMessage: Failure = { key: 'link.error', override: options.errorMessage }
  const onSubmit: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isLinkSubmitDetail(detail)) return
    void run(element, errorMessage, async () => {
      await client.completeFederatedLink(detail.proof)
      await options.onLinked?.()
    })
  }
  const onCancel: EventListener = () => {
    if (element.busy) return
    void run(element, 'link.error.cancel', async () => {
      await client.cancelPendingFlow()
      await options.onCancelled?.()
    })
  }
  element.addEventListener('sdk-auth:link-submit', onSubmit)
  element.addEventListener('sdk-auth:link-cancel', onCancel)
  void run(element, 'link.error.session', async () => {
    const session = await client.session()
    element.requireSignIn = !session.authenticated
  })
  return () => {
    element.removeEventListener('sdk-auth:link-submit', onSubmit)
    element.removeEventListener('sdk-auth:link-cancel', onCancel)
  }
}

function isLinkSubmitDetail(value: unknown): value is LinkSubmitDetail {
  return value !== null && typeof value === 'object' && isProof((value as { proof?: unknown }).proof)
}
