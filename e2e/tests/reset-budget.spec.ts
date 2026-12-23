import { randomBytes } from 'node:crypto'

import { expect, test } from '@playwright/test'

import { GOOD_PASSWORD, uniqueEmail } from './helpers'
import { createAccount, csrfHeaders, takeLetter } from './headless-helpers'

// Completing a reset by link spends a per-network budget (30 an hour) before any
// lookup or hashing, so one network cannot make the backend do unbounded work with
// made-up tokens. The host says which network a request comes from with
// `x-e2e-client`, the way a proxy in front of a real deployment would.
const BUDGET = 30
const NEW_PASSWORD = 'Quartz-Harbor-Violet-1284'

test('the 31st reset completion from one network is refused, and another network is not', async ({ page }) => {
  await page.goto('/')
  const origin = new URL(page.url()).origin
  const complete = async (network: string, token: string) =>
    page.request.post('/auth/password/reset/complete', {
      data: { token, newPassword: NEW_PASSWORD },
      headers: { ...(await csrfHeaders(page.request, origin)), 'x-e2e-client': network },
    })

  const noisy = '198.51.100.20'
  for (let attempt = 1; attempt <= BUDGET; attempt += 1) {
    const reply = await complete(noisy, randomBytes(32).toString('base64url'))
    expect(reply.status(), `attempt ${attempt}`).not.toBe(429)
    expect(reply.status(), `attempt ${attempt}`).toBeLessThan(500)
  }
  const refused = await complete(noisy, randomBytes(32).toString('base64url'))
  expect(refused.status()).toBe(429)
  expect(await refused.json()).toEqual({ error: 'rate_limited' })
  expect(Number(refused.headers()['retry-after'])).toBeGreaterThan(0)

  // Another network still resets a password with a real link.
  const quiet = '198.51.100.30'
  const email = uniqueEmail()
  await createAccount(page, email, GOOD_PASSWORD, origin)
  const requested = await page.request.post('/auth/password/reset/request', {
    data: { email },
    headers: { ...(await csrfHeaders(page.request, origin)), 'x-e2e-client': quiet },
  })
  expect(requested.status()).toBe(204)
  const token = await takeLetter(page.request, email, 'password_reset')
  expect((await complete(quiet, token)).status()).toBe(204)

  // And the noisy one is still refused: the other network did not reset its budget.
  expect((await complete(noisy, randomBytes(32).toString('base64url'))).status()).toBe(429)
})
