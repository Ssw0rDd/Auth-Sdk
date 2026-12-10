import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import { describe, expect, it, vi } from 'vitest'

import {
  MemoryBrowserSessionStore,
  MemoryOAuthTransactionStore,
  MemoryPendingFlowStore,
  createAuthBff,
  type AuthBffObservation,
} from './index.js'
import { OBSERVED_METHODS, observedOperation } from './observe-route.js'

const origin = 'https://app.example.com'

describe('observe.operation is a route model, never request text', () => {
  it('names a served route by method and model, with the provider as a placeholder', () => {
    expect(observedOperation('/auth', 'POST', '/auth/password')).toBe('POST /auth/password')
    expect(observedOperation('/auth', 'GET', '/auth/session')).toBe('GET /auth/session')
    expect(observedOperation('/auth', 'POST', '/auth/oauth/google/start')).toBe('POST /auth/oauth/{provider}/start')
    expect(observedOperation('/auth', 'GET', '/auth/oauth/github/callback')).toBe('GET /auth/oauth/{provider}/callback')
    expect(observedOperation('/auth', 'POST', '/auth/oauth/apple/callback')).toBe('POST /auth/oauth/{provider}/callback')
    expect(observedOperation('/auth', 'DELETE', '/auth/account-pair')).toBe('DELETE /auth/account-pair')
    expect(observedOperation('/id/v2', 'POST', '/id/v2/logout')).toBe('POST /id/v2/logout')
  })

  it('reports anything else as unmatched', () => {
    for (const [method, path] of [
      ['GET', '/auth/no-such-route'],
      ['GET', '/other/session'],
      ['GET', '/auth'],
      ['GET', '/auth/'],
      ['POST', '/auth/session'], // a route, but not with this method
      ['PURGE', '/auth/session'],
      ['GET', '/auth/oauth/Google/start'], // not a provider name
      ['POST', '/auth/oauth/google/start/extra'],
      ['POST', '/auth/oauth/start'],
      ['GET', '/auth/session/'],
      ['GET', '/auth/%73ession'],
    ] as const) {
      expect(observedOperation('/auth', method, path), `${method} ${path}`).toBe('unmatched')
    }
  })

  it('a thousand random paths and methods never create a new value', () => {
    const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789/-_.%@:?# \u00e9\u4e2d'
    const methods = ['GET', 'POST', 'DELETE', 'PUT', 'OPTIONS', 'x-attacker-method', '']
    const seen = new Set<string>()
    for (let index = 0; index < 1000; index += 1) {
      let path = index % 2 === 0 ? '/auth/' : '/'
      for (let length = 1 + (index % 40); length > 0; length -= 1) {
        path += alphabet[Math.floor(Math.random() * alphabet.length)]
      }
      seen.add(observedOperation('/auth', methods[index % methods.length] as string, path))
    }
    expect([...seen]).toEqual(['unmatched'])
  })

  it('agrees with every route and method in bff.yaml', () => {
    const yaml = readFileSync(join(import.meta.dirname, '../../../docs/openapi/bff.yaml'), 'utf8').replaceAll('\r\n', '\n')
    const paths = yaml.slice(yaml.indexOf('\npaths:'), yaml.indexOf('\ncomponents:'))
    let path = ''
    let checked = 0
    for (const line of paths.split('\n')) {
      const route = /^ {2}(\/\S*):$/u.exec(line)?.[1]
      if (route !== undefined) path = route
      const method = /^ {4}(get|post|delete):$/u.exec(line)?.[1]
      if (method === undefined) continue
      const concrete = path.replace('{provider}', 'google')
      const model = path
      expect(observedOperation('/auth', method.toUpperCase(), `/auth${concrete}`), `${method} ${path}`)
        .toBe(`${method.toUpperCase()} /auth${model}`)
      checked += 1
    }
    expect(checked).toBeGreaterThan(50)
  })

  it('names no route that bff.yaml does not document', () => {
    const yaml = readFileSync(join(import.meta.dirname, '../../../docs/openapi/bff.yaml'), 'utf8').replaceAll('\r\n', '\n')
    const paths = yaml.slice(yaml.indexOf('\npaths:'), yaml.indexOf('\ncomponents:'))
    const documented = new Map<string, Set<string>>()
    let path = ''
    for (const line of paths.split('\n')) {
      const route = /^ {2}(\/\S*):$/u.exec(line)?.[1]
      if (route !== undefined) path = route
      const method = /^ {4}(get|post|delete):$/u.exec(line)?.[1]
      if (method !== undefined) documented.set(path, (documented.get(path) ?? new Set()).add(method.toUpperCase()))
    }
    for (const [route, methods] of OBSERVED_METHODS) {
      for (const method of methods) expect(documented.get(route)?.has(method), `${method} ${route}`).toBe(true)
    }
    expect(OBSERVED_METHODS.size).toBeGreaterThan(50)
  })

  it('reaches the observer through the handler, for hits, misses and wrong methods', async () => {
    const events: Readonly<AuthBffObservation>[] = []
    const observe = vi.fn((event: Readonly<AuthBffObservation>) => { events.push(event) })
    const handle = createAuthBff({
      publicOrigin: origin,
      providers: {},
      backend: {} as never,
      transactions: new MemoryOAuthTransactionStore(),
      sessions: new MemoryBrowserSessionStore(),
      pendingFlows: new MemoryPendingFlowStore(),
      observe,
    })
    await handle(new Request(`${origin}/auth/csrf`))
    await handle(new Request(`${origin}/auth/capabilities`, { method: 'POST' }))
    await handle(new Request(`${origin}/auth/${'x'.repeat(40)}-attacker-text`))
    await handle(new Request(`${origin}/auth/oauth/zzz/start`, { method: 'POST' }))
    await vi.waitFor(() => expect(events).toHaveLength(4))
    expect(events.map((event) => event.operation)).toEqual([
      'GET /auth/csrf',
      'unmatched',
      'unmatched',
      'POST /auth/oauth/{provider}/start',
    ])
    expect(JSON.stringify(events)).not.toContain('attacker-text')
  })
})
