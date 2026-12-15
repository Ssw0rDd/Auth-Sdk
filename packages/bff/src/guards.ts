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
      // Loaded on first use: the provider calls stay out of the main chunk.
      return (await import('./guard-services.js')).siteVerifyToken(
        fetcher,
        endpoint,
        timeoutMs,
        options.secret,
        checkAction,
        input,
      )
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
      return (await import('./guard-services.js')).isPwnedPassword(
        fetcher,
        endpoint,
        timeoutMs,
        minimumCount,
        password,
      )
    },
  }
}

/**
 * What one process lets the breach source see, so the BFF is no open proxy to
 * it. Per network and hour: 20 lookups (any result, counted when they start)
 * and 5 refusals as breached. In flight: 4 per network and 32 in all, so one
 * network cannot hold every place. A fifth at once from one network is its own
 * excess: it waits (`wait` 1, a 429), whatever the policy. `busy` means only that
 * the 32 are taken. Networks that cannot be told apart share one entry with no
 * hourly limit and no limit of 4: only the 32 apply to them. Nothing is cached: a
 * cache would answer faster for a password someone else tried.
 */
export interface BreachBudget {
  /**
   * Asks for a lookup. `wait` is the seconds until this network may look up
   * again (0 when it may); `busy` means the process has no place free. Otherwise call `done`
   * once the lookup ends, with whether the password was refused as breached.
   * An unknown network has no hourly limit, only the places in flight.
   */
  enter(network: string | undefined): { wait: number; busy: boolean; done(refused: boolean): void }
}

function breachBudget(): BreachBudget {
  const nets = new Map<string, { lookups: number; refusals: number; flying: number; until: number }>()
  let flying = 0
  const none = () => {}
  return {
    enter(network) {
      const now = Date.now()
      const key = network ?? ''
      let net = nets.get(key)
      // An expired entry leaves the map first: renewed in place it would keep its old place in the order.
      if (net !== undefined && net.until <= now) { nets.delete(key); net = undefined }
      if (net === undefined) {
        // Bounded: the oldest entry makes room.
        if (nets.size >= 10_000) nets.delete(nets.keys().next().value as string)
        net = { lookups: 0, refusals: 0, flying: 0, until: now + 3_600_000 }
        nets.set(key, net)
      }
      if (key !== '' && (net.refusals >= 5 || net.lookups >= 20)) {
        return { wait: Math.ceil((net.until - now) / 1000), busy: false, done: none }
      }
      // More than four at once from one network is that network's own excess: a limit, whatever the policy.
      if (key !== '' && net.flying >= 4) return { wait: 1, busy: false, done: none }
      // The process is full: the policy for a source that is down decides.
      if (flying >= 32) return { wait: 0, busy: true, done: none }
      const taken = net
      taken.flying += 1
      taken.lookups += 1
      flying += 1
      return {
        wait: 0,
        busy: false,
        done(refused) {
          taken.flying -= 1
          flying -= 1
          if (refused) taken.refusals += 1
        },
      }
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
  breach?: { checker: PasswordBreachChecker; onUnavailable: 'allow' | 'reject'; budget: BreachBudget }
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
    resolved.breach = { checker: breach.checker, onUnavailable: breach.onUnavailable ?? 'allow', budget: breachBudget() }
  }
  return resolved
}

/**
 * Outcome of the human gate for one request. When the check could not run
 * (provider down, or its code failed to load): `unavailable` if the policy
 * fails closed, `open` if it fails open.
 */
export type HumanGateOutcome = 'pass' | 'required' | 'failed' | 'unavailable' | 'open'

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
    return (await human.verifier.verify({ token, action, hostname })) ? 'pass' : 'failed'
  } catch {
    return human.onUnavailable === 'fail_open' ? 'open' : 'unavailable'
  }
}

/**
 * Records that `networkKey` was rate limited, so later requests need the
 * check. False when the memory could not record it: the check will not turn on.
 */
export async function rememberRateLimited(guards: ResolvedGuards, networkKey: string): Promise<boolean> {
  const human = guards.human
  if (human === undefined || human.require === 'always') return true
  return human.memory.mark(networkKey, human.rememberSeconds).then(
    () => true,
    () => false,
  )
}

/**
 * `breached` refuses the password. When the source could not answer (down, or
 * its code failed to load): `unavailable` if the policy rejects, `open` if it allows.
 */
export async function passwordBreachCheck(
  guards: ResolvedGuards,
  password: string,
): Promise<'ok' | 'breached' | 'unavailable' | 'open'> {
  const breach = guards.breach
  if (breach === undefined) return 'ok'
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    // A checker that never answers must not keep its place for ever: after 5 s it counts as down.
    const late = new Promise<never>((_, reject) => { timer = setTimeout(reject, 5_000) })
    return (await Promise.race([breach.checker.isBreached(password), late])) ? 'breached' : 'ok'
  } catch {
    return breach.onUnavailable === 'reject' ? 'unavailable' : 'open'
  } finally {
    clearTimeout(timer)
  }
}
