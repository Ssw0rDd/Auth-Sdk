import { expect, test } from '@playwright/test'

import { GOOD_PASSWORD, uniqueEmail } from './helpers'
import { createAccount, pagePath } from './headless-helpers'

// WebAuthn needs https, so this runs on the ts-https host only. The passkey is
// added on the host's account screen (the example page has no account area, as
// in the guide); the example page is what signs in with it.
test('the example page signs in with a passkey added elsewhere', async ({ page }, info) => {
  const email = uniqueEmail()
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  })
  await page.goto('/#/login')
  const origin = new URL(page.url()).origin
  await createAccount(page, email, GOOD_PASSWORD, origin)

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

  await page.goto(pagePath(info))
  await page.locator('#sign-in').getByLabel('Email', { exact: true }).fill(email)
  await page.getByRole('button', { name: 'Sign in with a passkey' }).click()
  await expect(page.getByRole('heading', { name: 'You are signed in' })).toBeVisible()
  await expect(page.locator('#who')).toHaveText(email)
})

test('a dismissed passkey prompt says nothing and leaves the page on sign-in', async ({ page }, info) => {
  await page.goto(pagePath(info))
  await page.locator('#sign-in').getByLabel('Email', { exact: true }).fill(uniqueEmail())
  await page.getByRole('button', { name: 'Sign in with a passkey' }).click()
  // No authenticator answers, so the browser cancels the ceremony: the guide says to stay quiet.
  await expect(page.locator('#sign-in [role="alert"]')).toHaveText('')
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
})
