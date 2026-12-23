// The last step of clone-to-login.sh: a first login through the page's origin,
// with fetch and no browser. usage: node clone-to-login-drive.mjs <origin> <backend.log>
import { readFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'

const [origin, backendLog] = process.argv.slice(2)
const email = `smoke-${randomUUID()}@example.com`
const password = 'Violet-Harbor-Quartz-4821'
const jar = new Map()

function fail(message) {
  console.error(`FAILED: ${message}`)
  process.exit(1)
}

async function call(path, init = {}) {
  const headers = { ...(init.headers ?? {}), cookie: [...jar].map(([name, value]) => `${name}=${value}`).join('; ') }
  const response = await fetch(origin + path, { ...init, headers, redirect: 'manual' })
  for (const line of response.headers.getSetCookie()) {
    const [pair] = line.split(';')
    const at = pair.indexOf('=')
    const value = pair.slice(at + 1)
    if (value === '' || /max-age=0/iu.test(line)) jar.delete(pair.slice(0, at))
    else jar.set(pair.slice(0, at), value)
  }
  return response
}

async function post(path, body) {
  const csrf = await (await call('/auth/csrf')).json()
  return call(`/auth${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-csrf-token': csrf.csrfToken, origin, 'sec-fetch-site': 'same-origin' },
    body: JSON.stringify(body),
  })
}

const page = await call('/')
const html = await page.text()
if (page.status !== 200 || !html.includes('./src/main.ts')) fail('the example page does not load ./src/main.ts')
const script = await call('/src/main.ts')
if (!(script.headers.get('content-type') ?? '').includes('javascript')) fail(`/src/main.ts is ${script.headers.get('content-type')}, not JavaScript`)

const registered = await post('/register', { email, password })
if (registered.status !== 204) fail(`sign-up answered ${registered.status}`)
let token
for (let tries = 0; tries < 40 && token === undefined; tries += 1) {
  const line = readFileSync(backendLog, 'utf8').split('\n').find((entry) => entry.startsWith(`verify ${email} #token=`))
  token = line?.split('#token=')[1]?.trim()
  if (token === undefined) await new Promise((resolve) => setTimeout(resolve, 250))
}
if (token === undefined) fail('no verification mail reached the backend log')
const verified = await post('/email/verify', { token })
if (verified.status !== 204) fail(`verification answered ${verified.status}`)
const signedIn = await post('/password', { email, password, rememberMe: false })
if (signedIn.status !== 204) fail(`sign-in answered ${signedIn.status}`)
const session = await (await call('/auth/session')).json()
if (session.authenticated !== true || session.user?.email !== email) fail(`the session is ${JSON.stringify(session)}`)
const signedOut = await post('/logout', {})
if (signedOut.status !== 204) fail(`sign-out answered ${signedOut.status}`)
const after = await (await call('/auth/session')).json()
if (after.authenticated !== false) fail('the session survived sign-out')
console.log('first login ok')
