import { PROVIDER_PATTERN } from './core.js'

const OBSERVED_GET = [
  '/csrf', '/capabilities', '/flow', '/account/security', '/sessions', '/mfa/trusted-devices',
  '/passkeys', '/identities', '/session', '/account-pair', '/oauth/{provider}/callback',
]
const OBSERVED_POST = [
  '/flow', '/flow/password', '/flow/mfa', '/flow/cancel', '/password', '/password/set', '/password/change',
  '/password/reset/request', '/password/reset/complete', '/password/reset/code/request',
  '/password/reset/code/complete', '/sessions/revoke', '/sessions/revoke-others', '/logout', '/logout/all',
  '/account/email/change', '/account/email/confirm', '/account/email/revert', '/account/delete',
  '/account/restore', '/account/export', '/email-otp/request', '/email-otp/complete', '/mfa/complete',
  '/mfa/totp/enrollment/start', '/mfa/totp/replacement/start', '/mfa/totp/confirm',
  '/mfa/recovery-codes/regenerate', '/mfa/disable', '/mfa/trusted-devices/revoke', '/link/complete',
  '/passkey/login/start', '/passkey/login/complete', '/passkey/register/start',
  '/passkey/register/complete', '/passkeys/rename', '/passkeys/revoke', '/identities/unlink', '/register',
  '/email/verify', '/email/verification/request', '/oauth/{provider}/start', '/oauth/{provider}/callback',
]
/** Every route and method counted by name; a test keeps it equal to bff.yaml. */
export const OBSERVED_METHODS: ReadonlyMap<string, ReadonlySet<string>> = (() => {
  const methods = new Map<string, Set<string>>()
  const add = (method: string, routes: readonly string[]) => {
    for (const route of routes) methods.set(route, (methods.get(route) ?? new Set()).add(method))
  }
  add('GET', OBSERVED_GET)
  add('POST', OBSERVED_POST)
  methods.get('/account-pair')?.add('DELETE')
  return methods
})()

/**
 * The route model a request is counted under: `POST /auth/password`, or
 * `GET /auth/oauth/{provider}/callback` for any provider name. A path or method
 * the BFF does not serve is `unmatched`, never the attacker's text, so the set
 * of values is closed and safe as a metrics label.
 */
export function observedOperation(basePath: string, method: string, pathname: string): string {
  if (!pathname.startsWith(`${basePath}/`)) return 'unmatched'
  let route = pathname.slice(basePath.length)
  const oauth = /^\/oauth\/([^/]+)\/(start|callback)$/u.exec(route)
  if (oauth !== null && PROVIDER_PATTERN.test(oauth[1] ?? '')) route = `/oauth/{provider}/${oauth[2]}`
  return OBSERVED_METHODS.get(route)?.has(method) === true ? `${method} ${basePath}${route}` : 'unmatched'
}
