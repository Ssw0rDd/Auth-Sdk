import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthRegister } from './auth-register.js'

export const AuthRegister = createComponent({
  tagName: 'sdk-auth-register',
  elementClass: SdkAuthRegister,
  react: React,
  events: {
    onRegisterSubmit: 'sdk-auth:register-submit',
    onResendVerification: 'sdk-auth:resend-verification',
  },
})
