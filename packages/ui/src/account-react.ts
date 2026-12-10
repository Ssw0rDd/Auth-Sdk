import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthAccount } from './auth-account.js'

export const AuthAccount = createComponent({
  tagName: 'sdk-auth-account',
  elementClass: SdkAuthAccount,
  react: React,
})
