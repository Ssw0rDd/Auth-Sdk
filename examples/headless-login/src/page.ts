// The page logic. It imports one of the two files above under the name `./auth.js`
// (copy auth-client.ts or auth-fetch.ts to auth.ts), and does not care which.
import {
  completeSecondFactor, isAuthError, register, requestPasswordReset, resetPassword,
  signIn, signInWithPasskey, verifyEmail,
} from './auth.js'

type Context = 'password' | 'second-factor' | 'passkey'

/** Why a new password was refused. Say what to change; never repeat the password. */
const passwordReasons: Record<string, string> = {
  too_short: 'That password is too short. Use at least 12 characters.', // your minimum, 12 by default
  too_long: 'That password is too long. Use at most 128 characters.',
  pattern: 'That password is too easy to guess. Avoid repeats and sequences such as 1234.',
  too_common: 'That password is on a list of common passwords. Choose another.',
  context: 'That password is too close to your email address or the name of this service.',
  compromised: 'That password appeared in a known data breach. Choose another.',
}

/** Text for the person. `null` means say nothing (they cancelled). */
export function messageFor(error: unknown, context: Context): string | null {
  if (!isAuthError(error)) return 'Something went wrong. Try again.'
  switch (error.code) {
    case 'aborted':
    case 'ceremony_cancelled':
      return null
    case 'network_error':
      return 'Cannot reach the server. Check your connection and try again.'
    case 'password_rejected':
    case 'password_compromised':
      return passwordReasons[error.reason ?? ''] ?? 'That password is not accepted. Choose another.'
    case 'authentication_failed':
      // The same words whatever was wrong: never say whether the account exists.
      return context === 'second-factor' ? 'That code did not work.'
        : context === 'passkey' ? 'That passkey did not work.'
          : 'The email or password is not right.'
    case 'no_pending_challenge':
      return 'Your sign-in timed out. Start again.'
    case 'verification_failed':
      return 'That link is invalid, expired or already used. Ask for a new one.'
    case 'reset_failed':
      return 'That code is wrong or has expired.'
    case 'rate_limited':
      return 'Too many attempts. Wait a little and try again.'
    case 'request_rejected':
      return 'This page is out of date. Reload it and try again.'
    case 'temporarily_unavailable':
      return 'The service is busy. Try again in a moment.'
    case 'invalid_request':
      return 'Check the fields and try again.'
    default:
      return 'Something went wrong. Try again.'
  }
}

/** Disables the button while a request runs, or for `seconds` after a 429, with a countdown. */
async function pause(button: HTMLButtonElement, seconds: number, signal: AbortSignal): Promise<void> {
  const label = button.textContent
  button.disabled = true
  for (let left = seconds; left > 0 && !signal.aborted; left -= 1) {
    button.textContent = `Try again in ${left} s`
    await new Promise((resolve) => setTimeout(resolve, 1_000))
  }
  button.textContent = label
  button.disabled = false
}

export function wireSignIn(form: HTMLFormElement, onDone: () => void, onSecondFactor: (methods: string[]) => void): void {
  const email = form.elements.namedItem('email') as HTMLInputElement
  const password = form.elements.namedItem('password') as HTMLInputElement
  const remember = form.elements.namedItem('remember') as HTMLInputElement
  const button = form.querySelector('button[type="submit"]') as HTMLButtonElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  const cancel = new AbortController() // abort it when the page goes away

  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    password.removeAttribute('aria-invalid')
    form.setAttribute('aria-busy', 'true')
    button.disabled = true
    try {
      const outcome = await signIn(email.value, password.value, remember.checked, cancel.signal)
      password.value = '' // do not leave it in the DOM
      if (outcome.status === 'authenticated') onDone()
      else onSecondFactor(outcome.methods)
    } catch (error) {
      const text = messageFor(error, 'password')
      if (text !== null) {
        alert.textContent = text
        password.setAttribute('aria-invalid', 'true')
        password.focus() // the screen reader reads the alert, and the next keystroke is in the right place
      }
      if (isAuthError(error) && error.retryAfter !== undefined) await pause(button, error.retryAfter, cancel.signal)
    } finally {
      form.removeAttribute('aria-busy')
      button.disabled = false
    }
  })
}

export function wireSecondFactor(form: HTMLFormElement, onDone: () => void, startOver: () => void): void {
  const code = form.elements.namedItem('code') as HTMLInputElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    try {
      // A TOTP code is six digits; a recovery code is not. One field takes both.
      const method = /^\d{6}$/u.test(code.value.trim()) ? 'totp' : 'recovery_code'
      await completeSecondFactor(method, code.value.trim(), false)
      onDone()
    } catch (error) {
      if (isAuthError(error) && error.code === 'no_pending_challenge') startOver()
      alert.textContent = messageFor(error, 'second-factor') ?? ''
      code.focus()
    }
  })
}

export function wirePasskey(button: HTMLButtonElement, email: HTMLInputElement, alert: HTMLElement, onDone: () => void): void {
  button.addEventListener('click', async () => {
    alert.textContent = ''
    try {
      await signInWithPasskey(email.value, false)
      onDone()
    } catch (error) {
      alert.textContent = messageFor(error, 'passkey') ?? ''
    }
  })
}

export function wireRegister(form: HTMLFormElement, onDone: () => void): void {
  const email = form.elements.namedItem('email') as HTMLInputElement
  const password = form.elements.namedItem('password') as HTMLInputElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    password.removeAttribute('aria-invalid')
    try {
      await register(email.value, password.value)
      password.value = ''
      // The answer is the same whether or not the address already had an account.
      onDone() // show: "Check your email to confirm the address."
    } catch (error) {
      alert.textContent = messageFor(error, 'password') ?? ''
      if (isAuthError(error) && (error.code === 'password_rejected' || error.code === 'password_compromised')) {
        password.setAttribute('aria-invalid', 'true')
        password.focus()
      }
    }
  })
}

let fragmentToken: string | null | undefined

/**
 * The `token` of the link's fragment. The first call reads it and takes it out of the address bar and
 * history; every call after returns the same value, so two screens on one page can both use it.
 */
function linkToken(): string | null {
  if (fragmentToken === undefined) {
    fragmentToken = new URLSearchParams(location.hash.slice(1)).get('token')
    history.replaceState(null, '', location.pathname)
  }
  return fragmentToken
}

/** The email link is `https://app.example.com/verify#token=...`: a fragment is never sent to a server. */
export async function verifyFromLink(alert: HTMLElement, onDone: () => void): Promise<void> {
  const token = linkToken()
  if (token === null) {
    alert.textContent = 'This link is incomplete. Ask for a new one.'
    return
  }
  try {
    await verifyEmail(token)
    onDone()
  } catch (error) {
    alert.textContent = messageFor(error, 'password') ?? ''
  }
}

export function wireResetRequest(form: HTMLFormElement, onDone: () => void): void {
  const email = form.elements.namedItem('email') as HTMLInputElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    try {
      await requestPasswordReset(email.value)
      onDone() // always: "If that address has an account, we sent a link."
    } catch (error) {
      alert.textContent = messageFor(error, 'password') ?? ''
    }
  })
}

export function wireResetComplete(form: HTMLFormElement, onDone: () => void): void {
  const password = form.elements.namedItem('password') as HTMLInputElement
  const alert = form.querySelector('[role="alert"]') as HTMLElement
  const token = linkToken()
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    try {
      await resetPassword(token ?? '', password.value)
      password.value = ''
      onDone() // every session was revoked: send the person to sign in
    } catch (error) {
      alert.textContent = messageFor(error, 'password') ?? ''
      password.setAttribute('aria-invalid', 'true')
      password.focus()
    }
  })
}
