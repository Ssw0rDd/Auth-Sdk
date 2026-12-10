import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthRegister } from './auth-register.js'
import { SdkAuthRecovery } from './auth-recovery.js'

export const AuthRegister = createComponent({
  tagName: 'sdk-auth-register',
  elementClass: SdkAuthRegister,
  react: React,
  events: {
    onRegisterSubmit: 'sdk-auth:register-submit',
    onResendVerification: 'sdk-auth:resend-verification',
  },
})

export const AuthRecovery = createComponent({
  tagName: 'sdk-auth-recovery',
  elementClass: SdkAuthRecovery,
  react: React,
  events: {
    onRecoveryRequest: 'sdk-auth:recovery-request',
    onRecoveryReset: 'sdk-auth:recovery-reset',
  },
})
