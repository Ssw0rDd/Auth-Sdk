import { expect, test } from '@playwright/test'

import { GOOD_PASSWORD, fillRegistration, takeVerificationToken, uniqueEmail } from './helpers'


test('registers a passkey while signed in, then signs in with it alone', async ({ page, request }) => {
  const email = uniqueEmail()
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  })

  await fillRegistration(page, email, GOOD_PASSWORD)
  await page.getByRole('button', { name: 'Create account' }).click()
  const token = await takeVerificationToken(request, email)
  const csrf = ((await (await page.request.get('/auth/csrf')).json()) as { csrfToken: string }).csrfToken
  expect(
    (await page.request.post('/auth/email/verify', { data: { token }, headers: { 'x-csrf-token': csrf, origin: new URL(page.url()).origin } })).status(),
  ).toBe(204)

  await page.goto('/#/login')
  const login = page.locator('sdk-auth-login')
  await login.getByLabel('Email', { exact: true }).fill(email)
  await login.getByLabel('Password', { exact: true }).fill(GOOD_PASSWORD)
  await login.getByRole('button', { name: 'Sign in with password' }).click()
  await expect(page.getByRole('heading', { name: 'Signed in' })).toBeVisible()

  const passkeys = page.locator('sdk-auth-passkeys')
  await passkeys.getByRole('button', { name: 'Add passkey' }).click()
  await passkeys.getByLabel('Passkey name').fill('virtual key')
  await passkeys.getByLabel('Current password').fill(GOOD_PASSWORD)
  await passkeys.getByRole('button', { name: 'Continue on the authenticator' }).click()
  await expect(passkeys.getByText('virtual key')).toBeVisible()

  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: /sign in without losing control/i })).toBeVisible()

  await login.getByLabel('Email', { exact: true }).fill(email)
  await login.getByRole('button', { name: 'Sign in with a passkey' }).click()
  await expect(page.getByRole('heading', { name: 'Signed in' })).toBeVisible()
  await expect(page.locator('#session-email')).toHaveText(email)
})
