import React from 'react'
import { createComponent } from '@lit/react'

import { SdkAuthSessions } from './auth-sessions.js'

export const AuthSessions = createComponent({
  tagName: 'sdk-auth-sessions',
  elementClass: SdkAuthSessions,
  react: React,
  events: {
    onRevokeSession: 'sdk-auth:revoke-session',
    onLoadMoreSessions: 'sdk-auth:load-more-sessions',
    onRevokeOtherSessions: 'sdk-auth:revoke-other-sessions',
    onLogoutEverywhere: 'sdk-auth:logout-everywhere',
  },
})
