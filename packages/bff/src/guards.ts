/**
 * Optional abuse guards: human verification (Turnstile, hCaptcha or any
 * verifier) for the endpoints bots target, and a breached-password check
 * for every endpoint that sets a password.
 *
 * Both talk to third-party services from the server only. Neither sees a
 * token, a cookie or an account identifier; the breach check sends five hex
 * characters of the password's SHA-1 (k-anonymity), never the password.
 */

/** What a human-verification token is bound to. Widgets must use the same action name. */
export type HumanVerificationAction = 'register' | 'login' | 'email_otp' | 'password_reset'

export interface HumanVerificationInput {
  /** The widget's response token, from the `x-human-verification` header. */
  token: string
  action: HumanVerificationAction
  /** Hostname of the BFF's public origin. A verifier must reject tokens minted for another host. */
  hostname: string
}

export interface HumanVerifier {
  /**
   * Resolves `true` only for a valid, unused token minted for `hostname`
   * (and for `action` when the provider reports one). Resolves `false` for a
   * bad token; throws when the provider cannot be reached, so the configured
   * outage policy applies.
   */
  verify(input: HumanVerificationInput): Promise<boolean>
}

/** Remembers which networks hit a rate limit. Share one across replicas (Redis, KV). */
export interface HumanChallengeMemory {
  mark(key: string, ttlSeconds: number): Promise<void>
  has(key: string): Promise<boolean>
}

export interface HumanVerificationOptions {
  verifier: HumanVerifier
  /**
   * `after_rate_limit` (default) asks for the check only from a network that
   * was rate limited on a guarded endpoint in the last `rememberSeconds`;
   * without the `device` hook every network counts as one. `always` asks on
   * every guarded request.
   */
  require?: 'always' | 'after_rate_limit'
  /** What a verifier outage does. Default `fail_closed` (503). */
  onUnavailable?: 'fail_closed' | 'fail_open'
  /** Default 900 (15 minutes), between 60 and 86 400. */
  rememberSeconds?: number
  /** Default: in-process, bounded to 10 000 networks. */
  memory?: HumanChallengeMemory
}

export interface PasswordBreachChecker {
  /** True when the password is in a breach corpus. Throws when the source is unavailable. */
  isBreached(password: string): Promise<boolean>
}

export interface PasswordBreachOptions {
  checker: PasswordBreachChecker
  /** What an outage does. Default `allow`: the password policy of the core still applies. */
  onUnavailable?: 'allow' | 'reject'
}

/** Request header that carries the human-verification token. */
export const HUMAN_VERIFICATION_HEADER = 'x-human-verification'

const MAX_TOKEN_LENGTH = 4_096
const MAX_MEMORY_ENTRIES = 10_000

/** Bounded in-process memory; enough for one replica. */
export function memoryHumanChallengeMemory(maxEntries = MAX_MEMORY_ENTRIES): HumanChallengeMemory {
  const entries = new Map<string, number>()
  return {
    async mark(key, ttlSeconds) {
      entries.delete(key)
      if (entries.size >= maxEntries) {
        const oldest = entries.keys().next().value
        if (oldest !== undefined) entries.delete(oldest)
      }
      entries.set(key, Date.now() + ttlSeconds * 1_000)
    },
    async has(key) {
      const expiresAt = entries.get(key)
      if (expiresAt === undefined) return false
      if (expiresAt > Date.now()) return true
      entries.delete(key)
      return false
    },
  }
}

interface SiteVerifyOptions {
  /** Server-side secret of the widget. Never ship it to the browser. */
  secret: string
  /** Default: the global `fetch`. */
  fetch?: typeof fetch
  /** Default 5 000 ms. */
  timeoutMs?: number
  /** Overrides the provider's verification URL (tests, proxies). */
  endpoint?: string
}

/** Cloudflare Turnstile. Checks success, hostname and action. */
export function turnstileVerifier(options: SiteVerifyOptions): HumanVerifier {
  return siteVerify(options, 'https://challenges.cloudflare.com/turnstile/v0/siteverify', true)
}

/** hCaptcha. Checks success and hostname (hCaptcha reports no action). */
export function hcaptchaVerifier(options: SiteVerifyOptions): HumanVerifier {
  return siteVerify(options, 'https://api.hcaptcha.com/siteverify', false)
}

function siteVerify(options: SiteVerifyOptions, defaultEndpoint: string, checkAction: boolean): HumanVerifier {
  if (typeof options.secret !== 'string' || options.secret.length < 1) {
    throw new TypeError('human verifier secret is required')
  }
  const endpoint = options.endpoint ?? defaultEndpoint
  const timeoutMs = options.timeoutMs ?? 5_000
  const fetcher = options.fetch ?? globalThis.fetch
  return {
    async verify(input) {
      if (input.token.length < 1 || input.token.length > MAX_TOKEN_LENGTH) return false
      const response = await fetcher(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ secret: options.secret, response: input.token }).toString(),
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
    },
  }
}

export interface HibpOptions {
  /** Default: the global `fetch`. */
  fetch?: typeof fetch
  /** Default 3 000 ms. */
  timeoutMs?: number
  /** Breach count from which a password is refused. Default 1. */
  minimumCount?: number
  /** Default `https://api.pwnedpasswords.com/range/`. */
  endpoint?: string
}

/**
 * Have I Been Pwned "Pwned Passwords" range API with response padding.
 * Only the first five hex characters of the SHA-1 leave the server.
 */
export function hibpBreachChecker(options: HibpOptions = {}): PasswordBreachChecker {
  const endpoint = options.endpoint ?? 'https://api.pwnedpasswords.com/range/'
  const timeoutMs = options.timeoutMs ?? 3_000
  const minimumCount = Math.max(1, Math.floor(options.minimumCount ?? 1))
  const fetcher = options.fetch ?? globalThis.fetch
  return {
    async isBreached(password) {
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password)))
      const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase()
      const response = await fetcher(`${endpoint}${hex.slice(0, 5)}`, {
        headers: { 'add-padding': 'true' },
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      })
      if (!response.ok) throw new Error('breach source unavailable')
      const text = await response.text()
      if (text.length > 2_000_000) throw new Error('breach source unavailable')
      const suffix = hex.slice(5)
      for (const line of text.split('\n')) {
        const [candidate, count] = line.trim().split(':')
        if (candidate === suffix) return Number.parseInt(count ?? '0', 10) >= minimumCount
      }
      return false
    },
  }
}

/** Normalized guard settings, resolved once per BFF. */
export interface ResolvedGuards {
  human?: {
    verifier: HumanVerifier
    require: 'always' | 'after_rate_limit'
    onUnavailable: 'fail_closed' | 'fail_open'
    rememberSeconds: number
    memory: HumanChallengeMemory
  }
  breach?: { checker: PasswordBreachChecker; onUnavailable: 'allow' | 'reject' }
}

export function resolveGuards(
  human: HumanVerificationOptions | undefined,
  breach: PasswordBreachOptions | undefined,
): ResolvedGuards {
  const resolved: ResolvedGuards = {}
  if (human !== undefined) {
    const rememberSeconds = human.rememberSeconds ?? 900
    if (!Number.isInteger(rememberSeconds) || rememberSeconds < 60 || rememberSeconds > 86_400) {
      throw new TypeError('humanVerification.rememberSeconds must be an integer between 60 and 86400')
    }
    resolved.human = {
      verifier: human.verifier,
      require: human.require ?? 'after_rate_limit',
      onUnavailable: human.onUnavailable ?? 'fail_closed',
      rememberSeconds,
      memory: human.memory ?? memoryHumanChallengeMemory(),
    }
  }
  if (breach !== undefined) {
    resolved.breach = { checker: breach.checker, onUnavailable: breach.onUnavailable ?? 'allow' }
  }
  return resolved
}

/** Outcome of the human gate for one request. */
export type HumanGateOutcome = 'pass' | 'required' | 'unavailable'

export async function humanGate(
  guards: ResolvedGuards,
  action: HumanVerificationAction,
  networkKey: string,
  token: string | null,
  hostname: string,
): Promise<HumanGateOutcome> {
  const human = guards.human
  if (human === undefined) return 'pass'
  try {
    if (human.require === 'after_rate_limit' && !(await human.memory.has(networkKey))) return 'pass'
    if (token === null || token.length < 1 || token.length > MAX_TOKEN_LENGTH) return 'required'
    return (await human.verifier.verify({ token, action, hostname })) ? 'pass' : 'required'
  } catch {
    return human.onUnavailable === 'fail_open' ? 'pass' : 'unavailable'
  }
}

/** Records that `networkKey` was rate limited, so later requests need the check. */
export async function rememberRateLimited(guards: ResolvedGuards, networkKey: string): Promise<void> {
  const human = guards.human
  if (human === undefined || human.require === 'always') return
  await human.memory.mark(networkKey, human.rememberSeconds).catch(() => {})
}

/** `breached` refuses the password; `unavailable` means the source failed and the policy rejects. */
export async function passwordBreachCheck(
  guards: ResolvedGuards,
  password: string,
): Promise<'ok' | 'breached' | 'unavailable'> {
  const breach = guards.breach
  if (breach === undefined) return 'ok'
  try {
    return (await breach.checker.isBreached(password)) ? 'breached' : 'ok'
  } catch {
    return breach.onUnavailable === 'reject' ? 'unavailable' : 'ok'
  }
}
