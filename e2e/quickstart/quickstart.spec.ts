import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

import { expect, test } from '@playwright/test'

type Quickstart = { name: string; port: number; command: string[] }

const info = () => test.info().project.metadata as Quickstart
let server: ChildProcess | undefined
let output = ''
let directory = ''

const PACKAGES = ['packages/bff', 'packages/browser', 'crates/sdk-auth-node']
// An install of Next.js (about 400 MB with its compiler) takes minutes on a slow disk or network.
const INSTALL_TIMEOUT_MS = 1_500_000
const run = (command: string, args: string[], cwd: string) => {
  try {
    execFileSync(command, args, { cwd, shell: process.platform === 'win32', stdio: 'pipe', timeout: INSTALL_TIMEOUT_MS, maxBuffer: 16 << 20 })
  } catch (error) {
    const { stdout, stderr } = error as { stdout?: Buffer; stderr?: Buffer }
    throw new Error(`${command} ${args[0] ?? ''} failed in ${cwd}
${String(stderr ?? '').slice(-3_000)}${String(stdout ?? '').slice(-1_000)}`)
  }
}

/**
 * The folder the quickstart runs from: a copy of the example that installs its own
 * dependencies and the three packages from tarballs, as a user does before they are
 * published. A clean clone has nothing installed in the example, and Turbopack
 * leaves a package out of the bundle (`serverExternalPackages`) only when it sits in
 * node_modules, not when it is a symlink into the workspace.
 */
function prepare(name: string, directory: string): string {
  const source = resolve(import.meta.dirname, '../../examples', `quickstart-${name}`)
  const root = resolve(import.meta.dirname, '../..')
  const tarballs = join(directory, 'tarballs')
  const app = join(directory, 'app')
  mkdirSync(tarballs)
  for (const path of PACKAGES) run('npm', ['pack', '--ignore-scripts', '--pack-destination', tarballs], join(root, path))
  cpSync(source, app, { recursive: true, filter: (path) => !/node_modules|[\\/]\.next|\.db|\.env|package-lock/u.test(path) })
  run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', ...readdirSync(tarballs).map((file) => join(tarballs, file))], app)
  return app
}

test.beforeAll(async ({ baseURL }) => {
  test.setTimeout(INSTALL_TIMEOUT_MS + 300_000)
  const { name, command } = info()
  directory = mkdtempSync(join(tmpdir(), `sdk-auth-qs-${name}-`))
  const cwd = prepare(name, directory)
  // What the quickstart's README puts in .env, with a throwaway database.
  const origin = baseURL ?? ''
  const env = {
    ...process.env,
    SDK_AUTH_SQLITE_PATH: join(directory, 'auth.db'),
    SDK_AUTH_VAULT_KEY_B64: randomBytes(32).toString('base64'),
    SDK_AUTH_REALM_ID: randomUUID(),
    SDK_AUTH_NETWORK_HASH_KEY_B64: randomBytes(32).toString('base64'),
    SDK_AUTH_PUBLIC_ORIGIN: origin.replace('127.0.0.1', 'localhost'),
    SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST: '1',
    SDK_AUTH_BREACH_CHECK: 'off',
    NEXT_TELEMETRY_DISABLED: '1',
  }
  server = spawn(command[0]!, command.slice(1), { cwd, env, shell: process.platform === 'win32', stdio: ['ignore', 'pipe', 'pipe'] })
  const collect = (chunk: Buffer) => (output += chunk.toString())
  server.stdout?.on('data', collect)
  server.stderr?.on('data', collect)
  try {
    await expect
      .poll(async () => (await fetch(`${baseURL}/auth/csrf`).catch(() => null))?.status, { timeout: 120_000, message: 'the server did not answer' })
      .toBe(200)
  } catch (error) {
    throw new Error(`${(error as Error).message}
--- output of the server ---
${output.slice(-6_000)}`)
  }
})

test.afterEach(({}, testInfo) => {
  if (testInfo.status !== testInfo.expectedStatus) console.log(`--- output of the server ---
${output.slice(-6_000)}`)
})

test.afterAll(() => {
  if (server?.pid !== undefined) {
    if (process.platform === 'win32') spawn('taskkill', ['/pid', String(server.pid), '/t', '/f'], { stdio: 'ignore' })
    else server.kill()
  }
  // A file still locked by the process that just died is not a failure of the test.
  if (directory !== '') try { rmSync(directory, { recursive: true, force: true, maxRetries: 5 }) } catch { /* left in the temp folder */ }
})

test('sign up, verify the email, sign in and sign out', async ({ page }) => {
  const email = `qs-${Date.now()}@example.com`
  await page.goto('/')
  // The first request to a development server compiles the page and its client code.
  await expect(page.getByRole('status')).toHaveText('Signed out', { timeout: 60_000 })

  await page.getByPlaceholder('Email').fill(email)
  await page.getByPlaceholder('Password').fill('quickstart e2e passphrase 2026')
  await page.getByRole('button', { name: 'Sign up' }).click()
  await expect(page.getByRole('status')).toContainText('verify link')

  // What a real app would email: the quickstart prints the link instead.
  let link = ''
  await expect
    .poll(() => (link = output.split(/\r?\n/u).find((line) => line.startsWith(`verify ${email}: `))?.split(': ')[1] ?? ''))
    .not.toBe('')
  await page.goto('about:blank') // the link opens in a new load, as from a mail
  await page.goto(link)
  await expect(page.getByRole('status')).toHaveText('Email verified: sign in')

  await page.getByPlaceholder('Email').fill(email)
  await page.getByPlaceholder('Password').fill('quickstart e2e passphrase 2026')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('status')).toHaveText(`Signed in as ${email}`)

  await page.reload()
  await expect(page.getByRole('status')).toHaveText(`Signed in as ${email}`)
  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page.getByRole('status')).toHaveText('Signed out')
})
