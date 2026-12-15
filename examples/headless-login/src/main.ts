// The glue between index.html and page.ts: which screen to show, and what to do
// when a step is done. Everything about talking to the backend lives in auth.ts.
import { session, signOut } from './auth.js'
import {
  verifyFromLink, wirePasskey, wireRegister, wireResetComplete, wireResetRequest, wireSecondFactor,
  wireSignIn,
} from './page.js'

const screens = ['sign-in', 'second-factor', 'sign-up', 'check-email', 'verified', 'forgot', 'reset', 'reset-sent', 'reset-done', 'signed-in', 'link-failed'] as const
type Screen = (typeof screens)[number]

const byId = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T

function show(name: Screen): void {
  for (const id of screens) byId(id).hidden = id !== name
  byId(name).querySelector<HTMLElement>('h1')?.focus()
}

async function showSignedIn(): Promise<void> {
  const current = await session()
  if (!current.authenticated) return show('sign-in')
  byId('who').textContent = current.user.email ?? ''
  show('signed-in')
}

const signIn = byId<HTMLFormElement>('sign-in')
const secondFactor = byId<HTMLFormElement>('second-factor')
const toApp = () => void showSignedIn()

wireSignIn(signIn, toApp, () => { show('second-factor'); secondFactor.querySelector('input')?.focus() })
wireSecondFactor(secondFactor, toApp, () => show('sign-in'))
wirePasskey(
  byId<HTMLButtonElement>('passkey'),
  signIn.elements.namedItem('email') as HTMLInputElement,
  signIn.querySelector<HTMLElement>('[role="alert"]') as HTMLElement,
  toApp,
)
wireRegister(byId<HTMLFormElement>('sign-up'), () => show('check-email'))
wireResetRequest(byId<HTMLFormElement>('forgot'), () => show('reset-sent'))
// Every screen is wired on every page: verifyFromLink and wireResetComplete share one read of the
// link's fragment, so the page the link opens decides which of them is shown.
wireResetComplete(byId<HTMLFormElement>('reset'), () => show('reset-done'))

byId('sign-out').addEventListener('click', () => {
  void signOut().then(() => show('sign-in'))
})

for (const link of document.querySelectorAll<HTMLAnchorElement>('a[data-go]')) {
  link.addEventListener('click', (event) => {
    event.preventDefault()
    show(link.dataset.go as Screen)
  })
}

if (location.pathname.endsWith('/verify')) {
  // The link is /verify#token=...: only the fragment holds the token.
  void verifyFromLink(byId('link-failed-alert'), () => show('verified')).then(() => {
    if (byId('verified').hidden) show('link-failed')
  })
} else if (location.pathname.endsWith('/reset')) {
  show('reset')
} else {
  void session().then((current) => (current.authenticated ? showSignedIn() : show('sign-in')))
}
