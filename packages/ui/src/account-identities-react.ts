import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthIdentities } from './auth-identities.js'

export const AuthIdentities = createComponent({
  tagName: 'sdk-auth-identities',
  elementClass: SdkAuthIdentities,
  react: React,
  events: {
    onUnlinkIdentity: 'sdk-auth:unlink-identity',
  },
})
