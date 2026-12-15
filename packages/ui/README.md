# @sdk-auth/ui

Accessible Lit Web Components and React wrappers for SDK-Auth. The optional
forge theme uses a red/black visual system, responsive motion and reduced-motion
and forced-colors fallbacks.

```sh
npm install @sdk-auth/ui
```

```ts
import '@sdk-auth/ui'
import '@sdk-auth/ui/theme.css'
```

```html
<body class="ska-forge">
  <sdk-auth-login show-passkey show-email-otp></sdk-auth-login>
  <sdk-auth-challenge hidden></sdk-auth-challenge>
</body>
```

The forge preset (red/black, dark colour scheme, page background) is opt-in:
add `class="ska-forge"` or `data-ska-theme="forge"` to `<html>`, `<body>` or a
wrapper. Without it, `theme.css` only sets `box-sizing` and a focus ring; the
components still render with their built-in forge-coloured surfaces, and the
host keeps its own page background. Override any `--ska-*` token on the same
scope to rebrand. The tokens are typed: `import type { SdkAuthThemeToken, SdkAuthThemeOverrides } from '@sdk-auth/ui/theme-tokens'`
(types only, no JavaScript, no bundle cost). Animations use `transform`/`opacity` only and are disabled
under `prefers-reduced-motion: reduce`.

## Light and dark

The components follow `prefers-color-scheme` on their own (dark when the page
expresses no preference), with no stylesheet needed. To force one theme:

```html
<sdk-auth-login data-theme="light"></sdk-auth-login>     <!-- this element only -->
<main data-theme="dark"> <sdk-auth-register></sdk-auth-register> </main> <!-- everything inside -->
```

Which one wins, from strongest to weakest:

1. A `--ska-*` token you set (inline or by CSS, on the element or an ancestor).
   It beats every palette, so a rebrand applies to both themes.
2. `data-theme` on the component itself.
3. `data-theme` on an ancestor. This needs `@sdk-auth/ui/theme.css`, which
   turns every `[data-theme]` scope into `--ska-scheme: light|dark` (a
   component cannot read an ancestor's attribute from inside its shadow tree).
   The nearest scope wins, and `data-theme` on the component beats an ancestor.
4. `prefers-color-scheme`.

Each colour is `light-dark(light, dark)` (Chrome 123, Firefox 120, Safari 17.5
and later). The forge preset (`class="ska-forge"`) is a dark page and stays
dark; for a light page use `data-theme="light"` on a plain wrapper. Both
palettes meet WCAG 2.2 AA:
4.5:1 for text, 3:1 for control borders, the focus ring and the accent. The
tokens keep their dark-theme names in both themes (`--ska-bone` is the main text
colour, `--ska-void` the main surface), so a brand override means the same thing
in either.

### Tokens

| Token | Role | Light | Dark |
|---|---|---|---|
| `--ska-void` | page and panel surface | `#f7f4ee` | `#050608` |
| `--ska-void-lift` | raised surface (buttons, marks) | `#ffffff` | `#0b0d11` |
| `--ska-iron` | second surface (entry pane) | `#efeae1` | `#12151b` |
| `--ska-steel` | third surface, panel gradient | `#e2dcd0` | `#1c212b` |
| `--ska-coal` | warm tint (reserved for hosts) | `#fbe4e6` | `#2a1014` |
| `--ska-ember` | accent fill, checkbox, glow | `#c4172c` | `#f23a4a` |
| `--ska-flare` | accent text, links, focus ring | `#a8102a` | `#ff6a5c` |
| `--ska-bone` | main text | `#15171c` | `#f3efe8` |
| `--ska-mist` | secondary text | `#3a404a` | `#b6bcc6` |
| `--ska-ash` | muted text, hints, placeholder | `#565d69` | `#8b929e` |
| `--ska-success` | success state (reserved for hosts) | `#0a6a49` | `#4ed6a6` |
| `--ska-danger` | error text and border | `#a8101f` | `#ff7a83` |
| `--ska-control` | border of inputs and outline buttons | `#767b85` | `#6d7480` |
| `--ska-on-ember` | text on an `--ska-ember` fill | `#ffffff` | `#140406` |

`--ska-scheme` (`light` or `dark`) is set by `theme.css` for `[data-theme]`
scopes; hosts normally do not set it. The forge preset also defines `--ska-line`, `--ska-line-strong` and `--ska-glow`
(derived with `color-mix`), the shape tokens `--ska-radius` (`1.15rem`) and
`--ska-radius-sm` (`0.55rem`), the font tokens `--ska-font-display`,
`--ska-font-body` and `--ska-font-data`, and the easing tokens `--ska-ease-out`
and `--ska-ease-soft`. These do not change with the theme.

### Parts (`::part`)

Style the pieces from outside with `::part()`; the names are stable and a
`::part` rule beats the component's own styles:

```css
sdk-auth-login::part(button-primary) { border-radius: 0; }
sdk-auth-register::part(error) { font-size: 1rem; }
```

| Part | Element |
|---|---|
| `container` | the outer panel of the screen |
| `heading` | the screen's `h1`/`h2` |
| `form` | each `<form>` |
| `field` | the wrapper of a label and its control |
| `label` | a `<label>` |
| `input` | a text, e-mail, password or code input, and each `<select>` |
| `checkbox` | a checkbox |
| `button-primary` | the submit button of a form |
| `button-secondary` | any other button (providers, passkey, row actions, panel switches) |
| `link` | a button drawn as a text link ("back", "use another e-mail") |
| `error` | the error message (`role="alert"`) |

Links the host slots in (`<a slot="register">`) are the host's own elements:
style them directly. Not every screen has every part: for example,
`sdk-auth-sessions` has no `form`.

`providers` accepts up to eight validated provider IDs. Built-in presentation
is available for Google, Microsoft, GitHub, Apple, Facebook, Discord, LinkedIn
and GitLab; only configure providers that your BFF actually registered. Pass
`syncCapabilities: true` to `connectAuthLogin` and the connector asks the BFF
(`GET /capabilities`) which providers, passkeys and email OTP are installed,
then hides the rest. The host list is intersected, never extended.

`@sdk-auth/ui/identities` also ships `sdk-auth-account`, the Account Center:
one element that stacks `sdk-auth-mfa`, `sdk-auth-passkeys`,
`sdk-auth-identities` and `sdk-auth-sessions` behind a short table of
contents. `connectAuthAccount(element, client, options)` wires the four
connectors to one `@sdk-auth/browser` client, reloads linked identities when
MFA or passkeys change (the "last access method" rule spans screens) and
calls `onSignedOut` once when the browser's own session is gone. Set
`sections` (`['mfa', 'passkeys', 'identities', 'sessions']`) to show a
subset; hidden sections are not connected and the order is fixed.

The built-in marks are neutral monograms (`G`, `GH`, `MS`, …), not provider
logos: the package ships no trademarked artwork and does not claim compliance
with any provider's sign-in button guidelines. If you want the official mark,
slot it in per provider and follow that provider's branding rules yourself:

```html
<sdk-auth-login>
  <svg slot="mark-google" viewBox="0 0 48 48" aria-hidden="true">…</svg>
  <svg slot="mark-microsoft" viewBox="0 0 21 21" aria-hidden="true">…</svg>
</sdk-auth-login>
```

The slot is `mark-<provider-id>`; the mark cell is `2.15rem` square and the
monogram is the fallback when nothing is slotted. Labels stay
"Continuar com <Provider>".

The critical bundle does not embed webfonts: the theme is about 0.7 KB gzip and
uses the `--ska-font-display`, `--ska-font-body` and `--ska-font-data` tokens.
Load Syne, Manrope and IBM Plex Mono in the host if you want the reference
typography, or map those tokens to your existing brand fonts. This avoids a
roughly 126 KB gzip font payload on the login path.

Connect components to `@sdk-auth/browser`; never inject backend tokens or
provider secrets into component properties, DOM attributes or Vite variables.
React bindings are exported from `@sdk-auth/ui/react`.

For the idempotent password/MFA Flow, opt in on both connectors:

```ts
import { BrowserAuthClient } from '@sdk-auth/browser'
import {
  connectAuthLogin, connectAuthChallenge,
  type SdkAuthLogin, type SdkAuthChallenge,
} from '@sdk-auth/ui'

const auth = new BrowserAuthClient({ baseUrl: `${location.origin}/auth` })
const login = document.querySelector('sdk-auth-login') as SdkAuthLogin
const challenge = document.querySelector('sdk-auth-challenge') as SdkAuthChallenge
connectAuthLogin(login, auth, {
  mode: 'flow',
  onSecondFactorRequired: ({ methods }) => {
    challenge.methods = methods
    challenge.hidden = false
    login.hidden = true
  },
})
connectAuthChallenge(challenge, auth, { mode: 'flow' })
```

The Flow mode starts or resumes the browser-bound sign-in Flow. Its MFA
checkbox is hidden because the idempotent Flow does not enroll trusted devices.
After a page reload, call `auth.flow()` and show the challenge when its current
step is `verify_second_factor`; check `auth.session()` before treating a
completed Flow as authenticated. The Flow expiry shown to the host is an upper
bound, not a separate challenge-expiry guarantee. Hosts without the complete
idempotent BFF contract should keep the default legacy mode.

## Registration and password recovery

`@sdk-auth/ui/entry` ships `sdk-auth-register` and `sdk-auth-recovery`. Both
keep the BFF's enumeration resistance: after registering or requesting a reset
link the screen says "check your inbox" whether or not the address exists.
Password confirmation and minimum length are checked locally before any
request. The reset token comes from the URL into `connectAuthRecovery` and
never enters the component.

```ts
import { connectAuthRecovery, connectAuthRegister } from '@sdk-auth/ui/entry'

connectAuthRegister(document.querySelector('sdk-auth-register')!, auth)
connectAuthRecovery(document.querySelector('sdk-auth-recovery')!, auth, {
  token: new URLSearchParams(location.search).get('token') ?? undefined,
  onReset: () => location.assign('/login'),
})
```

## Linking an existing account after OAuth

When a provider callback finds an existing account with the same verified
email, the BFF redirects to `linkRequiredPath` with a pending-link cookie and
links nothing yet. `@sdk-auth/ui/link` ships the screen for that page:

```ts
import { connectAuthLink, type SdkAuthLink } from '@sdk-auth/ui/link'

const link = document.querySelector('sdk-auth-link') as SdkAuthLink
link.providerId = new URLSearchParams(location.search).get('provider') ?? ''
connectAuthLink(link, auth, { onLinked: () => location.assign('/account'), onCancelled: () => location.assign('/login') })
```

The connector checks `auth.session()` first. Without a browser session the
component shows the `sign-in` slot so the host can mount `sdk-auth-login`;
with one, it asks for fresh proof and calls `completeFederatedLink`. "Não ligar
agora" cancels the pending link server-side. React bindings:
`@sdk-auth/ui/link/react`.

## Linked identities

`@sdk-auth/ui/identities` ships separately so the login path does not pay for
account screens. It lists the external identities bound to the signed-in account
and asks for fresh proof before unlinking one. The BFF refuses to remove the
last access method; the connector turns that `409` into a dedicated message.

```ts
import { BrowserAuthClient } from '@sdk-auth/browser'
import { connectAuthIdentities, type SdkAuthIdentities } from '@sdk-auth/ui/identities'

const auth = new BrowserAuthClient({ baseUrl: `${location.origin}/auth` })
const identities = document.querySelector('sdk-auth-identities') as SdkAuthIdentities
identities.proofMode = 'password' // or 'session' right after a passkey/MFA login
identities.requireSecondFactor = accountSecurity.mfaEnabled
connectAuthIdentities(identities, auth)
```

The same entry ships `sdk-auth-sessions` and `connectAuthSessions`: it pages
through the account's device sessions, marks the current one, revokes others in
place and treats revoking the current session as sign-out (`onSignedOut`).

`sdk-auth-passkeys` with `connectAuthPasskeys` lists passkeys, renames them
without proof, and asks for fresh proof before registering or revoking. The
WebAuthn ceremony runs in `@sdk-auth/browser`; the connector maps a dismissed
authenticator (`ceremony_cancelled`) to its own message and leaves the list
unchanged. Events arriving while the component is `busy` are ignored.

`sdk-auth-mfa` with `connectAuthMfa` covers password change, TOTP enrollment
and replacement, recovery codes, disabling MFA and trusted devices. Changing
the password revokes every session; wire `onPasswordChanged` to send the user
back to sign in. Every mutation on an enabled
factor needs password plus a current code. The enrollment secret and the
recovery codes are single display: the host renders a QR code in the `qr` slot
if it wants one, and the component drops both when the user leaves the panel.

React bindings for these screens come from `@sdk-auth/ui/identities/react`.

## Single-screen entries

The entries above bundle a group of screens. To ship exactly one, import its
own entry: only that screen (plus `lit` and the shared i18n core) is loaded.

| Entry | Screen | gzip (approx.) |
| --- | --- | --- |
| `@sdk-auth/ui/login` | `sdk-auth-login`, `connectAuthLogin` | 10.6 kB |
| `@sdk-auth/ui/challenge` | `sdk-auth-challenge`, `connectAuthChallenge` | 7.0 kB |
| `@sdk-auth/ui/register` | `sdk-auth-register`, `connectAuthRegister` | 8.3 kB |
| `@sdk-auth/ui/recovery` | `sdk-auth-recovery`, `connectAuthRecovery` | 8.3 kB |
| `@sdk-auth/ui/account` | `sdk-auth-account` (Account Center), `connectAuthAccount` | 9.8 kB |
| `@sdk-auth/ui/account/identities` | `sdk-auth-identities`, `connectAuthIdentities` | 9.1 kB |
| `@sdk-auth/ui/account/sessions` | `sdk-auth-sessions`, `connectAuthSessions` | 8.4 kB |
| `@sdk-auth/ui/account/passkeys` | `sdk-auth-passkeys`, `connectAuthPasskeys` | 9.6 kB |
| `@sdk-auth/ui/account/mfa` | `sdk-auth-mfa`, `connectAuthMfa` | 10.4 kB |
| `@sdk-auth/ui/account/profile` | `sdk-auth-profile`, `connectAuthProfile` | 9.2 kB |

React bindings sit next to each one (`@sdk-auth/ui/login/react`,
`@sdk-auth/ui/account/mfa/react`, and so on; the profile screen has none yet).
The existing entries (`.`, `./entry`, `./link`, `./identities` and their `/react`
twins) keep working unchanged. Mixing old and new entries is safe: every element
registers once, so a second import (even a second copy of a module) does not
throw, and `setSdkAuthLocale` from any entry switches every mounted screen.

See the repository [Getting started](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/docs/GETTING_STARTED.md) for wiring
examples.

This package is an alpha and is not yet approved for production-critical use.
