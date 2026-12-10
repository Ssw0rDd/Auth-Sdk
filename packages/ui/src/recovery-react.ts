import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthRecovery } from './auth-recovery.js'

export const AuthRecovery = createComponent({
  tagName: 'sdk-auth-recovery',
  elementClass: SdkAuthRecovery,
  react: React,
  events: {
    onRecoveryRequest: 'sdk-auth:recovery-request',
    onRecoveryReset: 'sdk-auth:recovery-reset',
  },
})
