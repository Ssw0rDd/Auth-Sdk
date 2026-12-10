// Host page for the e2e run: the real UI components wired to the real browser client.
import { BrowserAuthClient } from '@sdk-auth/browser'
import { SdkAuthLogin, connectAuthLogin, setSdkAuthLocale } from '@sdk-auth/ui/login'
import { SdkAuthRegister, connectAuthRegister } from '@sdk-auth/ui/register'
import { SdkAuthPasskeys, connectAuthPasskeys } from '@sdk-auth/ui/account/passkeys'

setSdkAuthLocale('en')
const client = new BrowserAuthClient({ baseUrl: `${window.location.origin}/auth` })

const views = {
  login: document.getElementById('login-view'),
  register: document.getElementById('register-view'),
  session: document.getElementById('session-view'),
}

function show(name) {
  for (const [key, el] of Object.entries(views)) el.hidden = key !== name
}

async function showSession() {
  const session = await client.session()
  if (!session.authenticated) {
    location.hash = '#/login'
    return
  }
  document.getElementById('session-email').textContent = session.user.email
  show('session')
}

function route() {
  if (location.hash === '#/register') show('register')
  else if (location.hash === '#/session') void showSession()
  else show('login')
}

connectAuthLogin(document.querySelector('sdk-auth-login'), client, {
  onAuthenticated: () => {
    location.hash = '#/session'
  },
})
connectAuthRegister(document.querySelector('sdk-auth-register'), client)
connectAuthPasskeys(document.querySelector('sdk-auth-passkeys'), client)

document.getElementById('logout').addEventListener('click', async () => {
  await client.logout()
  location.hash = '#/login'
})

window.addEventListener('hashchange', route)
route()
// Keep the imports from being tree-shaken: they register the custom elements.
void SdkAuthLogin
void SdkAuthRegister
void SdkAuthPasskeys
