import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthLink } from './auth-link.js'

export const AuthLink = createComponent({
  tagName: 'sdk-auth-link',
  elementClass: SdkAuthLink,
  react: React,
  events: {
    onLinkSubmit: 'sdk-auth:link-submit',
    onLinkCancel: 'sdk-auth:link-cancel',
  },
})
