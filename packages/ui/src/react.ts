import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthLogin } from './auth-login.js'
import { SdkAuthChallenge } from './auth-challenge.js'

export const AuthLogin = createComponent({
  tagName: 'sdk-auth-login',
  elementClass: SdkAuthLogin,
  react: React,
  events: {
    onPasswordSubmit: 'sdk-auth:password-submit',
    onEmailOtpRequest: 'sdk-auth:email-otp-request',
    onEmailOtpSubmit: 'sdk-auth:email-otp-submit',
    onPasskeySubmit: 'sdk-auth:passkey',
    onProviderSubmit: 'sdk-auth:provider',
  },
})

export const AuthChallenge = createComponent({
  tagName: 'sdk-auth-challenge',
  elementClass: SdkAuthChallenge,
  react: React,
  events: {
    onSecondFactorSubmit: 'sdk-auth:second-factor-submit',
  },
})