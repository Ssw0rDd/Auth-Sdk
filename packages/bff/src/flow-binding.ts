import type { SecondFactorMethod, StoredAuthFlowBinding, StoredPendingFlow } from './core.js'

export const TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,512}$/u
export const AUTH_FLOW_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu

export function parseSecondFactorMethod(value: unknown): SecondFactorMethod | null {
  return value === 'totp' || value === 'recovery_code' ? value : null
}

/** @internal Preserve the Flow owner and never extend its browser binding TTL. */
export function assertAuthFlowBindingUpdate(
  current: StoredPendingFlow | null,
  next: StoredAuthFlowBinding,
): void {
  if (
    current?.kind !== 'auth_flow_binding' ||
    next.kind !== 'auth_flow_binding' ||
    next.flowId !== current.flowId ||
    next.realmId !== current.realmId ||
    !Number.isSafeInteger(next.expiresAt) ||
    next.expiresAt > current.expiresAt ||
    next.expiresAt <= Date.now() ||
    (current.passwordAttempt !== undefined &&
      JSON.stringify(next.passwordAttempt) !== JSON.stringify(current.passwordAttempt)) ||
    (current.secondFactorChallenge !== undefined &&
      JSON.stringify(next.secondFactorChallenge) !== JSON.stringify(current.secondFactorChallenge)) ||
    (current.secondFactorAttempt !== undefined &&
      JSON.stringify(next.secondFactorAttempt) !== JSON.stringify(current.secondFactorAttempt))
  ) throw new Error('invalid auth flow binding update')
  validateAuthFlowBinding(next)
}

export function cloneAuthFlowBinding(value: StoredAuthFlowBinding): StoredAuthFlowBinding {
  return {
    ...value,
    ...(value.passwordAttempt === undefined ? {} : { passwordAttempt: { ...value.passwordAttempt } }),
    ...(value.secondFactorChallenge === undefined ? {} : {
      secondFactorChallenge: {
        ...value.secondFactorChallenge,
        methods: [...value.secondFactorChallenge.methods],
      },
    }),
    ...(value.secondFactorAttempt === undefined ? {} : {
      secondFactorAttempt: { ...value.secondFactorAttempt },
    }),
  }
}

export function validateAuthFlowBinding(value: StoredAuthFlowBinding): void {
  const password = value.passwordAttempt
  const challenge = value.secondFactorChallenge
  const secondFactor = value.secondFactorAttempt
  if (
    typeof value.flowId !== 'string' ||
    !AUTH_FLOW_ID_PATTERN.test(value.flowId) ||
    typeof value.realmId !== 'string' ||
    !/^[A-Za-z0-9_-]{1,128}$/u.test(value.realmId) ||
    !Number.isSafeInteger(value.expiresAt) ||
    (password !== undefined && (
      typeof password.retryKey !== 'string' ||
      !TOKEN_PATTERN.test(password.retryKey) ||
      typeof password.browserSessionId !== 'string' ||
      !TOKEN_PATTERN.test(password.browserSessionId) ||
      !Number.isSafeInteger(password.expectedRevision) ||
      password.expectedRevision < 0 ||
      password.expectedRevision > 15 ||
      typeof password.rememberMe !== 'boolean'
    )) ||
    (challenge !== undefined && (
      password === undefined ||
      typeof challenge.token !== 'string' ||
      !TOKEN_PATTERN.test(challenge.token) ||
      !Number.isSafeInteger(challenge.expiresAt) ||
      challenge.expiresAt > value.expiresAt ||
      !Array.isArray(challenge.methods) ||
      challenge.methods.length < 1 ||
      challenge.methods.length > 2 ||
      new Set(challenge.methods).size !== challenge.methods.length ||
      challenge.methods.some((method) => parseSecondFactorMethod(method) === null)
    )) ||
    (secondFactor !== undefined && (
      challenge === undefined ||
      typeof secondFactor.retryKey !== 'string' ||
      !TOKEN_PATTERN.test(secondFactor.retryKey) ||
      typeof secondFactor.browserSessionId !== 'string' ||
      !TOKEN_PATTERN.test(secondFactor.browserSessionId) ||
      secondFactor.browserSessionId !== password!.browserSessionId ||
      !Number.isSafeInteger(secondFactor.expectedRevision) ||
      secondFactor.expectedRevision !== password!.expectedRevision + 1
    ))
  ) throw new Error('invalid auth flow binding')
}
