import { expect, test } from '@playwright/test'

import { fillRegistration } from './helpers'

test('a password built from the e-mail is refused with the reason, never the word found', async ({ page }) => {
  // No account is created by a refused sign-up, so a fixed address is safe to reuse.
  const email = 'maria.silva@example.com'
  await fillRegistration(page, email, 'maria.silva2026')
  await page.getByRole('button', { name: 'Create account' }).click()

  await expect(page.getByRole('alert')).toContainText('echoes your details or the service')
  const shown =
    (await page.locator('body').innerText()) +
    (await page.locator('sdk-auth-register').evaluate((el) => el.shadowRoot?.textContent ?? ''))
  expect(shown.toLowerCase()).not.toContain('maria')
  expect(shown.toLowerCase()).not.toContain('silva')
  await expect(page.getByRole('heading', { name: /check your email/i })).toHaveCount(0)
})
