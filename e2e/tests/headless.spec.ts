import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

import { GOOD_PASSWORD, uniqueEmail } from './helpers'
import { createAccount, pagePath, post, takeLetter, totp } from './headless-helpers'

// The same checks run on the example page (examples/headless-login) built with
// each flavor of its auth file, against each backend. Plain forms, no UI library.

const originOf = (page: Page): string => new URL(page.url()).origin

async function signIn(page: Page, path: string, email: string, password: string): Promise<void> {
  await page.goto(path)
  const form = page.locator('#sign-in')
  await form.getByLabel('Email', { exact: true }).fill(email)
  await form.getByLabel('Password', { exact: true }).fill(password)
  await form.getByRole('button', { name: 'Sign in', exact: true }).click()
}

test('sign-up, verification link, sign-in, session, sign-out', async ({ page, request }, info) => {
  const path = pagePath(info)
  const email = uniqueEmail()

  await page.goto(path)
  await page.getByRole('link', { name: 'Create an account' }).click()
  await page.locator('#new-email').fill(email)
  await page.locator('#new-password').fill(GOOD_PASSWORD)
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page.getByRole('heading', { name: 'Check your email' }).first()).toBeVisible()

  // The mailed link keeps the token in the fragment.
  const token = await takeLetter(request, email, 'email_verification')
  await page.goto(`${path}verify#token=${token}`)
  await expect(page.getByRole('heading', { name: 'Email confirmed' })).toBeVisible()
  expect(page.url()).not.toContain(token)

  await signIn(page, path, email, GOOD_PASSWORD)
  await expect(page.getByRole('heading', { name: 'You are signed in' })).toBeVisible()
  await expect(page.locator('#who')).toHaveText(email)
  await expect(page.locator('#password')).toHaveValue('')

  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
  expect(await (await page.request.get('/auth/session')).json()).toEqual({ authenticated: false })
})

test('a wrong password reads as the same sentence, whatever was wrong', async ({ page }, info) => {
  await signIn(page, pagePath(info), uniqueEmail(), GOOD_PASSWORD)
  await expect(page.getByRole('alert').first()).toHaveText('The email or password is not right.')
  await expect(page.locator('#password')).toHaveAttribute('aria-invalid', 'true')
})

const refusals = [
  { name: 'too short', email: 'ana.costa@example.com', password: 'Xk3-9Tq#mZw', text: 'That password is too short. Use at least 12 characters.' },
  { name: 'too long', email: 'ana.costa@example.com', password: 'Tq9-mZw3-Hv2-'.repeat(10), text: 'That password is too long. Use at most 128 characters.' },
  { name: 'a pattern', email: 'ana.costa@example.com', password: 'aaaaaaaaaaaaaaaaaaaa', text: 'That password is too easy to guess. Avoid repeats and sequences such as 1234.' },
  { name: 'too common', email: 'ana.costa@example.com', password: 'password1234567', text: 'That password is on a list of common passwords. Choose another.' },
  { name: 'the email', email: 'maria.silva@example.com', password: 'maria.silva2026', text: 'That password is too close to your email address or the name of this service.' },
]

for (const refusal of refusals) {
  test(`a password refused as ${refusal.name} says what to change and never repeats it`, async ({ page }, info) => {
    await page.goto(pagePath(info))
    await page.getByRole('link', { name: 'Create an account' }).click()
    await page.locator('#new-email').fill(refusal.email)
    await page.locator('#new-password').fill(refusal.password)
    await page.getByRole('button', { name: 'Create account' }).click()

    const alert = page.locator('#sign-up [role="alert"]')
    await expect(alert).toHaveText(refusal.text)
    await expect(page.locator('#new-password')).toHaveAttribute('aria-invalid', 'true')
    await expect(page.locator('#new-password')).toBeFocused()
    const shown = await page.locator('body').innerText()
    expect(shown).not.toContain(refusal.password)
    expect(shown.toLowerCase()).not.toContain('silva')
    await expect(page.getByRole('heading', { name: 'Check your email' }).first()).toBeHidden()
  })
}

test('a reset link sets a new password, and the old one stops working', async ({ page, request }, info) => {
  const path = pagePath(info)
  const email = uniqueEmail()
  const replacement = 'Quartz-Harbor-Violet-1284'
  await page.goto(path)
  await createAccount(page, email, GOOD_PASSWORD, originOf(page))

  await page.getByRole('link', { name: 'Forgot your password?' }).click()
  await page.locator('#forgot-email').fill(email)
  await page.getByRole('button', { name: 'Send the link' }).click()
  await expect(page.getByText('If that address has an account, we sent a link.')).toBeVisible()

  const token = await takeLetter(request, email, 'password_reset')
  await page.goto(`${path}reset#token=${token}`)
  await page.locator('#reset-password').fill(replacement)
  await page.getByRole('button', { name: 'Set the password' }).click()
  await expect(page.getByRole('heading', { name: 'Password changed' })).toBeVisible()

  await signIn(page, path, email, GOOD_PASSWORD)
  await expect(page.getByRole('alert').first()).toHaveText('The email or password is not right.')
  await signIn(page, path, email, replacement)
  await expect(page.getByRole('heading', { name: 'You are signed in' })).toBeVisible()
})

test('a second factor: the page asks for the code and signs in with it', async ({ page }, info) => {
  const path = pagePath(info)
  const email = uniqueEmail()
  await page.goto(path)
  const origin = originOf(page)
  await createAccount(page, email, GOOD_PASSWORD, origin)

  // Enrol an authenticator app through the API, then sign out.
  expect(await post(page, '/password', { email, password: GOOD_PASSWORD }, origin)).toBe(204)
  const headers = { 'x-csrf-token': ((await (await page.request.get('/auth/csrf')).json()) as { csrfToken: string }).csrfToken, origin }
  const started = await page.request.post('/auth/mfa/totp/enrollment/start', { data: { password: GOOD_PASSWORD }, headers })
  expect(started.status()).toBe(200)
  const enrollment = (await started.json()) as { enrollmentId: string; base32Secret: string }
  const confirmed = await page.request.post('/auth/mfa/totp/confirm', {
    data: { enrollmentId: enrollment.enrollmentId, code: totp(enrollment.base32Secret) },
    headers,
  })
  expect(confirmed.status()).toBe(200)
  const recovery = ((await confirmed.json()) as { recoveryCodes: string[] }).recoveryCodes
  expect(await post(page, '/logout', undefined, origin)).toBe(204)

  // A wrong code is refused with the page's own sentence.
  await signIn(page, path, email, GOOD_PASSWORD)
  await expect(page.getByRole('heading', { name: 'Enter your code' })).toBeVisible()
  await page.getByLabel('Code from your authenticator app').fill('000000')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.locator('#second-factor [role="alert"]')).toHaveText('That code did not work.')

  // A recovery code works through the same field.
  await page.getByLabel('Code from your authenticator app').fill(recovery[0] ?? '')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByRole('heading', { name: 'You are signed in' })).toBeVisible()
})

for (const [name, hash] of [['sign-in', ''], ['sign-up', '#sign-up'], ['reset request', '#forgot']] as const) {
  test(`axe finds no serious or critical violation on the ${name} screen`, async ({ page }, info) => {
    await page.goto(pagePath(info))
    if (hash !== '') await page.locator(`a[data-go="${hash.slice(1)}"]`).first().click()
    const { violations, passes } = await new AxeBuilder({ page }).analyze()
    expect(passes.length).toBeGreaterThan(10)
    const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical')
    expect(blocking.map((v) => ({ rule: v.id, nodes: v.nodes.map((n) => n.target.join(' ')) }))).toEqual([])
  })
}

test('a verification link works on a page that also wires the reset screen', async ({ page, request }, info) => {
  // Regression: wireResetComplete used to read and erase the link's fragment when it was wired.
  const path = pagePath(info)
  const email = uniqueEmail()
  await page.goto(path)
  const origin = originOf(page)
  expect(await post(page, '/register', { email, password: GOOD_PASSWORD }, origin)).toBe(204)
  const token = await takeLetter(request, email, 'email_verification')

  await page.goto(`${path}verify#token=${token}`)
  await expect(page.getByRole('heading', { name: 'Email confirmed' })).toBeVisible()
  expect(page.url()).not.toContain(token)
  await signIn(page, path, email, GOOD_PASSWORD)
  await expect(page.getByRole('heading', { name: 'You are signed in' })).toBeVisible()
})
