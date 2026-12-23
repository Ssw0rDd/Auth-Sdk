'use client'
import { BrowserAuthClient, isBrowserAuthError } from '@sdk-auth/browser'
import { useEffect, useState, type FormEvent } from 'react'

const auth = new BrowserAuthClient()

export default function Page() {
  const [note, say] = useState('')
  const refresh = async () => {
    const session = await auth.session()
    say(session.authenticated ? `Signed in as ${session.user.email}` : 'Signed out')
  }
  useEffect(() => {
    const token = new URLSearchParams(location.hash.slice(1)).get('verify')
    history.replaceState(null, '', '/') // a token does not stay in the address bar
    if (token === null) void refresh()
    else auth.verifyEmail({ token }).then(() => say('Email verified: sign in'), () => say('Link expired'))
  }, [])

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.currentTarget)) as Record<string, string>
    const action = (event.nativeEvent as SubmitEvent).submitter?.getAttribute('value')
    try {
      if (action === 'signUp') { await auth.register({ email, password }); return say('Open the verify link in the server log') }
      await (action === 'signIn' ? auth.password({ email, password }) : auth.logout())
      await refresh()
    } catch (error) {
      say(isBrowserAuthError(error) ? error.code : 'error')
    }
  }

  return <form onSubmit={submit}>
    <input name="email" type="email" placeholder="Email" autoComplete="username" required />
    <input name="password" type="password" placeholder="Password" autoComplete="current-password" required />
    <button value="signUp">Sign up</button> <button value="signIn">Sign in</button>
    <button value="signOut" formNoValidate>Sign out</button>
    <p role="status">{note}</p>
  </form>
}
