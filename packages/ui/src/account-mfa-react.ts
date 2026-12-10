import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthMfa } from './auth-mfa.js'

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
