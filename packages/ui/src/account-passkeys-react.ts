import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthPasskeys } from './auth-passkeys.js'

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
