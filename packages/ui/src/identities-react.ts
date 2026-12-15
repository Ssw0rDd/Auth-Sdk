import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthIdentities } from './auth-identities.js'
import { SdkAuthSessions } from './auth-sessions.js'
import { SdkAuthPasskeys } from './auth-passkeys.js'
import { SdkAuthMfa } from './auth-mfa.js'
import { SdkAuthAccount } from './auth-account.js'

export const AuthAccount = createComponent({
  tagName: 'sdk-auth-account',
  elementClass: SdkAuthAccount,
  react: React,
})

export const AuthIdentities = createComponent({
  tagName: 'sdk-auth-identities',
  elementClass: SdkAuthIdentities,
  react: React,
  events: {
    onUnlinkIdentity: 'sdk-auth:unlink-identity',
  },
})

export const AuthSessions = createComponent({
  tagName: 'sdk-auth-sessions',
  elementClass: SdkAuthSessions,
  react: React,
  events: {
    onRevokeSession: 'sdk-auth:revoke-session',
    onLoadMoreSessions: 'sdk-auth:load-more-sessions',
    onRevokeOtherSessions: 'sdk-auth:revoke-other-sessions',
    onLogoutEverywhere: 'sdk-auth:logout-everywhere',
  },
})

export const AuthPasskeys = createComponent({
  tagName: 'sdk-auth-passkeys',
  elementClass: SdkAuthPasskeys,
  react: React,
  events: {
    onRegisterPasskey: 'sdk-auth:register-passkey',
    onRenamePasskey: 'sdk-auth:rename-passkey',
    onRevokePasskey: 'sdk-auth:revoke-passkey',
  },
})

export const AuthMfa = createComponent({
  tagName: 'sdk-auth-mfa',
  elementClass: SdkAuthMfa,
  react: React,
  events: {
    onChangePassword: 'sdk-auth:change-password',
    onBeginTotp: 'sdk-auth:begin-totp',
    onConfirmTotp: 'sdk-auth:confirm-totp',
    onRegenerateRecoveryCodes: 'sdk-auth:regenerate-recovery-codes',
    onDisableMfa: 'sdk-auth:disable-mfa',
    onRevokeTrustedDevice: 'sdk-auth:revoke-trusted-device',
  },
})
