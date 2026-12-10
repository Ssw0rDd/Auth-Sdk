import { expect, test } from '@playwright/test'

import { GOOD_PASSWORD, uniqueEmail } from './helpers'
import { createAccount, csrfHeaders, post } from './headless-helpers'

// Browser route -> backend -> core, on each backend: the change route pre-checks
// the policy without the address, and the core then checks it again with the
// account's own address. A password built from that address must come back as
// `password_rejected` with the reason `context`, and nothing else of it.
test('changing to a password built from the account address names the reason context', async ({ page }) => {
  const email = uniqueEmail()
  const local = email.split('@')[0] ?? ''
  const fromAddress = `${local.toUpperCase()}____2026`
  await page.goto('/')
  const origin = new URL(page.url()).origin
  await createAccount(page, email, GOOD_PASSWORD, origin)
  expect(await post(page, '/password', { email, password: GOOD_PASSWORD }, origin)).toBe(204)

  const refused = await page.request.post('/auth/password/change', {
    data: { currentPassword: GOOD_PASSWORD, newPassword: fromAddress },
    headers: await csrfHeaders(page.request, origin),
  })
  expect(refused.status()).toBe(400)
  expect(await refused.json()).toEqual({ error: 'password_rejected', reason: 'context' })
  const body = await refused.text()
  expect(body.toLowerCase()).not.toContain(local.toLowerCase())

  // The refusal spent nothing: the current password still works for the change.
  const changed = await page.request.post('/auth/password/change', {
    data: { currentPassword: GOOD_PASSWORD, newPassword: 'Quartz-Harbor-Violet-1284' },
    headers: await csrfHeaders(page.request, origin),
  })
  expect(changed.status()).toBe(204)
})
