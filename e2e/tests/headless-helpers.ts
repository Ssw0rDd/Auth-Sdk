import { createHmac } from 'node:crypto'

import { expect, type APIRequestContext, type Page, type TestInfo } from '@playwright/test'

/** Where the page under test lives, from the project's metadata. */
export const pagePath = (info: TestInfo): string => (info.project.metadata as { path: string }).path

export async function csrfHeaders(request: APIRequestContext, origin: string): Promise<Record<string, string>> {
  const response = await request.get('/auth/csrf')
  const { csrfToken } = (await response.json()) as { csrfToken: string }
  return { 'x-csrf-token': csrfToken, origin }
}

export async function takeLetter(request: APIRequestContext, email: string, type: string): Promise<string> {
  let token = ''
  await expect
    .poll(
      async () => {
        const response = await request.get(`/__mail/take?email=${encodeURIComponent(email)}&type=${type}`)
        if (response.ok()) token = ((await response.json()) as { token: string }).token
        return response.status()
      },
      { message: `${type} mail for ${email}` },
    )
    .toBe(200)
  return token
}

/** Signs an account up and verifies it, through the API only. */
export async function createAccount(page: Page, email: string, password: string, origin: string): Promise<void> {
  expect(await post(page, '/register', { email, password }, origin)).toBe(204)
  const token = await takeLetter(page.request, email, 'email_verification')
  expect(await post(page, '/email/verify', { token }, origin)).toBe(204)
}

export async function post(page: Page, path: string, data: unknown, origin: string): Promise<number> {
  const response = await page.request.post(`/auth${path}`, { data, headers: await csrfHeaders(page.request, origin) })
  return response.status()
}

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

function base32Decode(text: string): Buffer {
  let bits = 0
  let value = 0
  const bytes: number[] = []
  for (const character of text.replace(/=+$/u, '').toUpperCase()) {
    value = (value << 5) | ALPHABET.indexOf(character)
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((value >>> bits) & 0xff)
    }
  }
  return Buffer.from(bytes)
}

/** RFC 6238 code (SHA-1, six digits, 30 s) for `secret`, `offsetSteps` steps from now. */
export function totp(base32Secret: string, offsetSteps = 0): string {
  const counter = Math.floor(Date.now() / 30_000) + offsetSteps
  const message = Buffer.alloc(8)
  message.writeBigUInt64BE(BigInt(counter))
  const digest = createHmac('sha1', base32Decode(base32Secret)).update(message).digest()
  const offset = (digest[digest.length - 1] ?? 0) & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 1_000_000).padStart(6, '0')
}
