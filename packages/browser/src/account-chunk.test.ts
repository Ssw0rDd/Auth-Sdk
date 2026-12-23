import { describe, expect, it, vi } from 'vitest'

import { BrowserAuthClient } from './index.js'

// The `account` chunk is a second file: a 404 after a deploy, an offline
// page or a CSP block makes its `import()` reject.
vi.mock('./account.js', () => {
  throw new Error('chunk failed to load')
})

describe('a chunk that fails to load', () => {
  it('rejects every flow call with network_error before any request leaves', async () => {
    const fetcher = vi.fn()
    const client = new BrowserAuthClient({
      baseUrl: 'https://app.example.com/auth',
      browserOrigin: 'https://app.example.com',
      fetch: fetcher,
    })
    const flowCalls = [
      () => client.startFlow('sign_in'),
      () => client.flow(),
      () => client.submitFlowPassword({ email: 'a@example.com', password: 'secret' }),
      () => client.submitFlowSecondFactor({ method: 'totp', proof: '123456' }),
    ]
    for (const call of flowCalls) {
      await expect(call()).rejects.toMatchObject({ code: 'network_error', status: 0 })
    }
    expect(fetcher).not.toHaveBeenCalled()
  })
})
