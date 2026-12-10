// Reset by an eight-digit code. Needs auth-fetch.ts: @sdk-auth/browser has no call for it yet.
// Both steps must run in the same browser: step one sets an HttpOnly selector cookie.
import { isAuthError, requestResetCode, resetWithCode } from './auth-fetch.js'
import { messageFor } from './page.js'

export function wireResetCode(request: HTMLFormElement, complete: HTMLFormElement, onDone: () => void): void {
  const email = request.elements.namedItem('email') as HTMLInputElement
  const code = complete.elements.namedItem('code') as HTMLInputElement
  const password = complete.elements.namedItem('password') as HTMLInputElement
  const alert = complete.querySelector('[role="alert"]') as HTMLElement

  request.addEventListener('submit', async (event) => {
    event.preventDefault()
    try {
      await requestResetCode(email.value)
      complete.hidden = false // always, whether or not the address has an account
      code.focus()
    } catch (error) {
      alert.textContent = messageFor(error, 'password') ?? ''
    }
  })

  complete.addEventListener('submit', async (event) => {
    event.preventDefault()
    alert.textContent = ''
    try {
      await resetWithCode(code.value.trim(), password.value)
      password.value = ''
      onDone()
    } catch (error) {
      if (isAuthError(error) && error.code === 'reset_failed') {
        alert.textContent = 'That code is wrong or has expired. After five wrong codes you need a new one.'
        code.focus()
      } else if (isAuthError(error) && error.code === 'invalid_request') {
        alert.textContent = 'Enter the eight digits, from a code requested in this browser.' // or the selector cookie is missing
      } else {
        // password_rejected keeps the code usable: only the password needs to change.
        alert.textContent = messageFor(error, 'password') ?? ''
        password.focus()
      }
    }
  })
}
