import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthChallenge } from './auth-challenge.js'

export const AuthChallenge = createComponent({
  tagName: 'sdk-auth-challenge',
  elementClass: SdkAuthChallenge,
  react: React,
  events: {
    onSecondFactorSubmit: 'sdk-auth:second-factor-submit',
  },
})
