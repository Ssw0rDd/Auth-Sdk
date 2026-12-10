import { expect, test } from '@playwright/test'

import { GOOD_PASSWORD, fillRegistration, takeVerificationToken, uniqueEmail } from './helpers'

test('sign-up, e-mail verification, password sign-in, visible session, sign-out', async ({ page, request }) => {
  const email = uniqueEmail()

  await fillRegistration(page, email, GOOD_PASSWORD)
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page.getByRole('heading', { name: /check your email/i })).toBeVisible()

  // The verification link is a token the host mails; the BFF consumes it.
  const token = await takeVerificationToken(request, email)
  const csrf = await page.request.get('/auth/csrf')
  const csrfToken = ((await csrf.json()) as { csrfToken: string }).csrfToken
  const verified = await page.request.post('/auth/email/verify', {
    data: { token },
    headers: { 'x-csrf-token': csrfToken, origin: new URL(page.url()).origin },
  })
  expect(verified.status()).toBe(204)

  await page.goto('/#/login')
  await page.locator('sdk-auth-login').getByLabel('Email', { exact: true }).fill(email)
  await page.locator('sdk-auth-login').getByLabel('Password', { exact: true }).fill(GOOD_PASSWORD)
  await page.locator('sdk-auth-login').getByRole('button', { name: 'Sign in with password' }).click()

  await expect(page.getByRole('heading', { name: 'Signed in' })).toBeVisible()
  await expect(page.locator('#session-email')).toHaveText(email)

  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: /sign in without losing control/i })).toBeVisible()
  const session = await page.request.get('/auth/session')
  expect(await session.json()).toEqual({ authenticated: false })
})
