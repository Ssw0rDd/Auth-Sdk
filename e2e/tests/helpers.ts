import { expect, type APIRequestContext, type Page } from '@playwright/test'
import { randomBytes } from 'node:crypto'

/** A passphrase the policy accepts: long, no context words, no runs. */
export const GOOD_PASSWORD = 'Violet-Harbor-Quartz-4821'

export function uniqueEmail(): string {
  return `e2e-${randomBytes(6).toString('hex')}@example.com`
}

export async function fillRegistration(page: Page, email: string, password: string): Promise<void> {
  await page.goto('/#/register')
  await page.locator('sdk-auth-register').getByLabel('Email', { exact: true }).fill(email)
  await page.locator('sdk-auth-register').getByLabel('Password', { exact: true }).fill(password)
  await page.locator('sdk-auth-register').getByLabel('Confirm the password').fill(password)
}

export async function takeVerificationToken(request: APIRequestContext, email: string): Promise<string> {
  let token = ''
  await expect
    .poll(
      async () => {
        const response = await request.get(`/__mail/take?email=${encodeURIComponent(email)}`)
        if (response.ok()) token = ((await response.json()) as { token: string }).token
        return response.status()
      },
      { message: `verification mail for ${email}` },
    )
    .toBe(200)
  return token
}
