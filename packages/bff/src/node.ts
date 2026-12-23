import {
  type PasswordRejectedReason,
  type AccountManagementBackend,
  type AccountSecurityView,
  type AccountSessionPage,
  type AuthBackend,
  type AuthFlowBackend,
  type AuthFlowIntent,
  type AuthFlowStep,
  type AuthFlowStepKind,
  type BackendSession,
  type DeviceMetadata,
  type FederatedBackendOutcome,
  type FederatedIdentity,
  type FederatedLinkProof,
  type EmailOtpBackend,
  type ManagementProof,
  type OAuthBeginRequest,
  type OAuthExchangeRequest,
  type OAuthProviderAdapter,
  type PasswordBackendOutcome,
  type PasskeyBackend,
  type PasswordResetBackend,
  type PrimaryAuthMethod,
  type PublicSession,
  type PublicAuthFlow,
  type RegistrationBackend,
  type SecondFactorMethod,
} from './index.js'
import {
  AccountConstraintError,
  AuthenticationRejectedError,
  InvalidInputError,
  PasswordChangeRequiredError,
  PasswordResetRequiredError,
  RateLimitedError,
  ServiceBusyError,
} from './errors.js'
import { dispatchDelivery, type DeliveryErrorHandler } from './delivery.js'

type AssuranceLevel = PublicSession['assuranceLevel']

const FLOW_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
const FLOW_PROVIDER_PATTERN = /^[a-z][a-z0-9_-]{0,31}$/u
const FLOW_POLICY_VERSION_PATTERN = /^[A-Za-z0-9._-]{1,64}$/u
const FLOW_INTENTS = [
  'sign_in', 'sign_up', 'recover', 'link_identity', 'reauthenticate', 'step_up',
] as const satisfies readonly AuthFlowIntent[]
const FLOW_STEP_KINDS = [
  'identify',
  'verify_primary',
  'verify_email',
  'verify_second_factor',
  'link_identity',
  'complete_profile',
  'select_organization',
  'accept_terms',
] as const satisfies readonly AuthFlowStepKind[]

type NodeFlowLoginOutcomeLike = {
  kind: string
  authentication?: NodeAuthenticationLike
  challengeToken?: string
  methods: string[]
  challengeExpiresAt?: string
}

export interface NodeAuthFlowServiceLike {
  startAuthFlow(realmId: string, intent: AuthFlowIntent, steps: AuthFlowStep[]): Promise<unknown>
  getAuthFlow(realmId: string, flowId: string): Promise<unknown | null>
  advanceAuthFlow(
    realmId: string,
    flowId: string,
    expectedRevision: number,
    expectedStep: AuthFlowStepKind,
  ): Promise<unknown>
  cancelAuthFlow(realmId: string, flowId: string, expectedRevision: number): Promise<unknown>
  loginInFlow?(
    realmId: string,
    email: string,
    password: string,
    rememberMe: boolean,
    flowId: string,
    expectedRevision: number,
  ): Promise<NodeFlowLoginOutcomeLike>
  completeLoginInFlow?(
    realmId: string,
    challengeToken: string,
    proofKind: string,
    proof: string,
    trustDevice: boolean,
    flowId: string,
    expectedRevision: number,
  ): Promise<NodeAuthenticationLike>
  loginInFlowIdempotent?(request: {
    realmId: string
    email: string
    password: string
    rememberMe: boolean
    flowId: string
    expectedRevision: number
    retryKey: string
  }): Promise<NodeFlowLoginOutcomeLike>
  completeLoginInFlowIdempotent?(request: {
    realmId: string
    challengeToken: string
    proofKind: string
    proof: string
    flowId: string
    expectedRevision: number
    retryKey: string
  }): Promise<NodeAuthenticationLike>
}

export interface NodeAuthFlowBackendOptions {
  realmId: string
  service: NodeAuthFlowServiceLike
  /** Selects an immutable plan from trusted host policy, never from browser-provided steps. */
  plan(
    intent: AuthFlowIntent,
  ): ReadonlyArray<AuthFlowStep> | Promise<ReadonlyArray<AuthFlowStep>>
}

/** Adapts the native secret-free state machine and validates its entire trust boundary. */
export function createNodeAuthFlowBackend(options: NodeAuthFlowBackendOptions): AuthFlowBackend {
  const { realmId, service } = options
  if (!/^[A-Za-z0-9_-]{1,128}$/u.test(realmId)) throw new Error('invalid realmId')

  const backend: AuthFlowBackend = {
    async start(intent) {
      assertFlowIntent(intent)
      const steps = parseFlowPlan(await options.plan(intent))
      const value = await translateBusy(() => service.startAuthFlow(realmId, intent, steps))
      return projectAuthFlow(value, realmId, undefined, intent)
    },
    async get(flowId) {
      assertFlowId(flowId)
      const value = await translateBusy(() => service.getAuthFlow(realmId, flowId))
      return value === null ? null : projectAuthFlow(value, realmId, flowId)
    },
    async advance(flowId, expectedRevision, expectedStep) {
      assertFlowId(flowId)
      assertFlowRevision(expectedRevision)
      assertFlowStepKind(expectedStep)
      const value = await translateBusy(() => service.advanceAuthFlow(
        realmId,
        flowId,
        expectedRevision,
        expectedStep,
      ))
      return projectAuthFlow(value, realmId, flowId)
    },
    async cancel(flowId, expectedRevision) {
      assertFlowId(flowId)
      assertFlowRevision(expectedRevision)
      const value = await translateBusy(() => service.cancelAuthFlow(realmId, flowId, expectedRevision))
      return projectAuthFlow(value, realmId, flowId)
    },
  }
  const loginInFlow = service.loginInFlow
  const completeLoginInFlow = service.completeLoginInFlow
  if (typeof loginInFlow === 'function' && typeof completeLoginInFlow === 'function') {
    backend.password = async (flowId, expectedRevision, credentials) => {
      assertFlowId(flowId)
      assertFlowRevision(expectedRevision)
      const result = await translateNativeError(() => loginInFlow.call(
        service, realmId, credentials.email, credentials.password,
        credentials.rememberMe, flowId, expectedRevision,
      ))
      return flowPasswordResult(result)
    }
    backend.completeSecondFactor = async (flowId, expectedRevision, request) => {
      assertFlowId(flowId)
      assertFlowRevision(expectedRevision)
      const authentication = await translateNativeError(() => completeLoginInFlow.call(
        service, realmId, request.challengeToken, request.method, request.proof,
        request.trustDevice, flowId, expectedRevision,
      ))
      return nativeSession(authentication)
    }
  }
  const loginInFlowIdempotent = service.loginInFlowIdempotent
  const completeLoginInFlowIdempotent = service.completeLoginInFlowIdempotent
  if (typeof loginInFlowIdempotent === 'function' &&
      typeof completeLoginInFlowIdempotent === 'function') {
    backend.passwordIdempotent = async (flowId, expectedRevision, retryKey, credentials) => {
      assertFlowId(flowId)
      assertFlowRevision(expectedRevision)
      assertFlowRetryKey(retryKey)
      const result = await translateNativeError(() => loginInFlowIdempotent.call(service, {
        realmId, flowId, expectedRevision, retryKey,
        email: credentials.email, password: credentials.password,
        rememberMe: credentials.rememberMe,
        ...(credentials.deviceToken === undefined ? {} : { deviceToken: credentials.deviceToken }),
      }))
      return flowPasswordResult(result)
    }
    backend.completeSecondFactorIdempotent = async (flowId, expectedRevision, retryKey, request) => {
      assertFlowId(flowId)
      assertFlowRevision(expectedRevision)
      assertFlowRetryKey(retryKey)
      const authentication = await translateNativeError(() => completeLoginInFlowIdempotent.call(service, {
        realmId, flowId, expectedRevision, retryKey,
        challengeToken: request.challengeToken,
        proofKind: request.method, proof: request.proof,
      }))
      return nativeSession(authentication)
    }
  }
  return backend
}

function flowPasswordResult(result: NodeFlowLoginOutcomeLike): PasswordBackendOutcome {
  if (result.kind === 'authenticated' && result.authentication !== undefined) {
    return { kind: 'authenticated', session: nativeSession(result.authentication) }
  }
  if (result.kind !== 'second_factor_required' ||
      result.challengeToken === undefined ||
      result.challengeExpiresAt === undefined) {
    throw new Error('invalid native Flow password outcome')
  }
  return {
    kind: 'second_factor_required',
    challengeToken: result.challengeToken,
    methods: parseMethods(result.methods),
    expiresAt: result.challengeExpiresAt,
  }
}

function assertFlowRetryKey(value: string): void {
  if (!/^[A-Za-z0-9_-]{32,256}$/u.test(value)) throw new Error('invalid Flow retry key')
}

function projectAuthFlow(
  value: unknown,
  realmId: string,
  expectedFlowId?: string,
  expectedIntent?: AuthFlowIntent,
): PublicAuthFlow {
  if (!isRecord(value)) throw new Error('invalid native auth flow')
  if (typeof value.id !== 'string' || !FLOW_ID_PATTERN.test(value.id)) {
    throw new Error('invalid native auth flow id')
  }
  if (expectedFlowId !== undefined && value.id !== expectedFlowId) {
    throw new Error('native auth flow id mismatch')
  }
  if (value.realmId !== realmId) throw new Error('native auth flow realm mismatch')
  assertFlowIntent(value.intent)
  if (expectedIntent !== undefined && value.intent !== expectedIntent) {
    throw new Error('native auth flow intent mismatch')
  }
  if (value.status !== 'pending' && value.status !== 'completed' && value.status !== 'cancelled') {
    throw new Error('invalid native auth flow status')
  }
  assertFlowRevision(value.revision)
  assertFlowRevision(value.completedSteps)
  if (!Array.isArray(value.remainingSteps)) throw new Error('invalid native auth flow steps')
  const remainingSteps = parseFlowSteps(value.remainingSteps, false)
  const currentStep = value.currentStep === undefined
    ? undefined
    : parseFlowStep(value.currentStep)

  const createdAt = parseFlowTimestamp(value.createdAt)
  const updatedAt = parseFlowTimestamp(value.updatedAt)
  const expiresAt = parseFlowTimestamp(value.expiresAt)
  if (updatedAt < createdAt || updatedAt >= expiresAt) {
    throw new Error('invalid native auth flow timestamps')
  }

  if (value.status === 'pending') {
    if (
      currentStep === undefined ||
      remainingSteps.length < 1 ||
      value.completedSteps + remainingSteps.length > 16 ||
      value.revision !== value.completedSteps ||
      !sameFlowStep(currentStep, remainingSteps[0]!)
    ) throw new Error('invalid pending native auth flow')
  } else {
    if (currentStep !== undefined || remainingSteps.length !== 0) {
      throw new Error('invalid terminal native auth flow')
    }
    if (
      (value.status === 'completed' &&
        (value.completedSteps < 1 || value.completedSteps > 16 || value.revision !== value.completedSteps)) ||
      (value.status === 'cancelled' &&
        (value.completedSteps > 15 || value.revision !== value.completedSteps + 1))
    ) throw new Error('invalid terminal native auth flow lifecycle')
  }

  return {
    id: value.id,
    realmId,
    intent: value.intent,
    status: value.status,
    revision: value.revision,
    completedSteps: value.completedSteps,
    ...(currentStep === undefined ? {} : { currentStep }),
    remainingSteps,
    createdAt: value.createdAt as string,
    updatedAt: value.updatedAt as string,
    expiresAt: value.expiresAt as string,
  }
}

function parseFlowPlan(value: unknown): AuthFlowStep[] {
  if (!Array.isArray(value)) throw new Error('invalid auth flow plan')
  return parseFlowSteps(value, true)
}

function parseFlowSteps(value: unknown[], requireNonEmpty: boolean): AuthFlowStep[] {
  if ((requireNonEmpty && value.length < 1) || value.length > 16) {
    throw new Error('invalid auth flow plan')
  }
  const steps = value.map(parseFlowStep)
  const kinds = new Set<AuthFlowStepKind>()
  for (const step of steps) {
    if (kinds.has(step.kind)) throw new Error('invalid auth flow plan: duplicate step')
    kinds.add(step.kind)
  }
  return steps
}

function parseFlowStep(value: unknown): AuthFlowStep {
  if (!isRecord(value) || typeof value.kind !== 'string') {
    throw new Error('invalid auth flow step')
  }
  switch (value.kind) {
    case 'identify':
    case 'verify_email':
    case 'complete_profile':
    case 'select_organization':
      return { kind: value.kind }
    case 'verify_primary': {
      if (!Array.isArray(value.methods) || value.methods.length < 1 || value.methods.length > 8) {
        throw new Error('invalid primary methods')
      }
      const canonical = value.methods.map(parsePrimaryMethod)
      const keys = canonical.map((method) =>
        method.kind === 'federated' ? `${method.kind}:${method.providerId}` : method.kind,
      )
      if (new Set(keys).size !== keys.length) throw new Error('invalid primary methods')
      return { kind: 'verify_primary', methods: canonical }
    }
    case 'verify_second_factor': {
      if (
        !Array.isArray(value.methods) ||
        value.methods.length < 1 ||
        value.methods.length > 2 ||
        value.methods.some((method) => method !== 'totp' && method !== 'recovery_code') ||
        new Set(value.methods).size !== value.methods.length
      ) throw new Error('invalid second-factor methods')
      return { kind: 'verify_second_factor', methods: [...value.methods] as SecondFactorMethod[] }
    }
    case 'link_identity':
      if (typeof value.providerId !== 'string' || !FLOW_PROVIDER_PATTERN.test(value.providerId)) {
        throw new Error('invalid flow provider')
      }
      return { kind: 'link_identity', providerId: value.providerId }
    case 'accept_terms':
      if (
        typeof value.policyVersion !== 'string' ||
        !FLOW_POLICY_VERSION_PATTERN.test(value.policyVersion)
      ) throw new Error('invalid flow policy version')
      return { kind: 'accept_terms', policyVersion: value.policyVersion }
    default:
      throw new Error('invalid auth flow step')
  }
}

function parsePrimaryMethod(value: unknown): PrimaryAuthMethod {
  if (!isRecord(value) || typeof value.kind !== 'string') throw new Error('invalid primary method')
  if (value.kind === 'password' || value.kind === 'email_otp' || value.kind === 'passkey') {
    return { kind: value.kind }
  }
  if (
    value.kind === 'federated' &&
    typeof value.providerId === 'string' &&
    FLOW_PROVIDER_PATTERN.test(value.providerId)
  ) return { kind: 'federated', providerId: value.providerId }
  throw new Error('invalid primary method')
}

function parseFlowTimestamp(value: unknown): number {
  if (typeof value !== 'string') throw new Error('invalid native auth flow timestamp')
  const parsed = Date.parse(value)
  if (!Number.isFinite(parsed)) throw new Error('invalid native auth flow timestamp')
  return parsed
}

function sameFlowStep(left: AuthFlowStep, right: AuthFlowStep): boolean {
  return JSON.stringify(left) === JSON.stringify(right)
}

function assertFlowIntent(value: unknown): asserts value is AuthFlowIntent {
  if (!FLOW_INTENTS.includes(value as AuthFlowIntent)) throw new Error('invalid auth flow intent')
}

function assertFlowStepKind(value: unknown): asserts value is AuthFlowStepKind {
  if (!FLOW_STEP_KINDS.includes(value as AuthFlowStepKind)) throw new Error('invalid auth flow step')
}

function assertFlowId(value: string): void {
  if (!FLOW_ID_PATTERN.test(value)) throw new Error('invalid flow id')
}

function assertFlowRevision(value: unknown): asserts value is number {
  if (!Number.isSafeInteger(value) || (value as number) < 0 || (value as number) > 16) {
    throw new Error('invalid auth flow revision')
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export interface NodeAuthenticationLike {
  userId: string
  email: string
  assuranceLevel: string
  sessionId: string
  accessToken: string
  refreshToken: string
  accessExpiresAt: string
  sessionExpiresAt: string
  /** `false` when the session preset turns remember-me off. */
  persistent?: boolean
  deviceToken?: string
  trustedDeviceId?: string
  trustedDeviceToken?: string
  trustedDeviceExpiresAt?: string
  assuranceClassification?: string
  authenticationMethods?: string[]
  authenticatedAt?: string
  stepUpExpiresAt?: string
}

export interface NodeAuthServiceLike {
  login(
    realmId: string,
    email: string,
    password: string,
    rememberMe: boolean,
    device?: unknown,
    trustedDeviceToken?: string,
    deviceToken?: string,
  ): Promise<{
    kind: string
    authentication?: NodeAuthenticationLike
    challengeToken?: string
    methods: string[]
    challengeExpiresAt?: string
  }>
  completeLogin(
    realmId: string,
    challengeToken: string,
    proofKind: string,
    proof: string,
    trustDevice: boolean,
  ): Promise<NodeAuthenticationLike>
  beginVerifiedFederatedLogin(request: {
    realmId: string
    providerId: string
    issuer: string
    subject: string
    email?: string
    emailVerified: boolean
    emailEvidence?: 'hint' | 'provider_verified' | 'authoritative'
    rememberMe: boolean
  }): Promise<{
    kind: string
    authentication?: NodeAuthenticationLike
    linkUserId?: string
    linkToken?: string
    linkExpiresAt?: string
  }>
  completeFederatedLink(
    realmId: string,
    accessToken: string,
    linkToken: string,
    proof: {
      kind: string
      password?: string
      secondFactorKind?: string
      secondFactor?: string
    },
  ): Promise<unknown>
  inspectAccess(realmId: string, accessToken: string): Promise<{
    userId: string
    email: string
    emailVerified?: boolean
    /** Present when the password was found breached after a sign-in (policy `flag`). */
    passwordChangeRequired?: boolean
    assuranceLevel: string
    assuranceClassification?: string
    authenticationMethods?: string[]
    authenticatedAt?: string
    stepUpExpiresAt?: string
    sessionExpiresAt: string
  }>
  refresh(realmId: string, refreshToken: string): Promise<NodeAuthenticationLike>
  logout(realmId: string, accessToken: string): Promise<void>
  authorize(
    realmId: string,
    credentialKind: string,
    credential: string,
    permission: string,
  ): Promise<{ permission: string }>
}

export interface NodeAuthBackendOptions {
  realmId: string
  service: NodeAuthServiceLike
  /** Refresh an access token this many seconds before its expiration. */
  refreshSkewSeconds?: number
}

/** Adapts the native Node facade to the framework-neutral, token-blind BFF. */
export function createNodeAuthBackend(options: NodeAuthBackendOptions): AuthBackend {
  const { realmId, service } = options
  if (!/^[A-Za-z0-9_-]{1,128}$/u.test(realmId)) throw new Error('invalid realmId')
  const refreshSkewSeconds = options.refreshSkewSeconds ?? 30
  if (!Number.isSafeInteger(refreshSkewSeconds) || refreshSkewSeconds < 0 || refreshSkewSeconds > 300) {
    throw new Error('invalid refresh skew')
  }

  return {
    async password(credentials): Promise<PasswordBackendOutcome> {
      const result = await translateNativeError(() =>
        service.login(
          realmId,
          credentials.email,
          credentials.password,
          credentials.rememberMe,
          credentials.device,
          credentials.trustedDeviceToken,
          credentials.deviceToken,
        ),
      )
      if (result.kind === 'authenticated' && result.authentication !== undefined) {
        return { kind: 'authenticated', session: nativeSession(result.authentication) }
      }
      const methods = parseMethods(result.methods)
      if (
        result.kind !== 'second_factor_required' ||
        result.challengeToken === undefined ||
        result.challengeExpiresAt === undefined
      ) {
        throw new Error('invalid native password outcome')
      }
      return {
        kind: 'second_factor_required',
        challengeToken: result.challengeToken,
        methods,
        expiresAt: result.challengeExpiresAt,
      }
    },

    async completeSecondFactor(request): Promise<BackendSession> {
      const authentication = await translateNativeError(() =>
        service.completeLogin(
          realmId,
          request.challengeToken,
          request.method,
          request.proof,
          request.trustDevice,
        ),
      )
      return nativeSession(authentication)
    },

    async federated(request): Promise<FederatedBackendOutcome> {
      const emailEvidence = request.identity.emailEvidence
      if (
        emailEvidence !== 'hint' &&
        emailEvidence !== 'provider_verified' &&
        emailEvidence !== 'authoritative'
      ) {
        throw new Error('federated email evidence is required')
      }
      const result = await translateNativeError(() =>
        service.beginVerifiedFederatedLogin({
          realmId,
          providerId: request.provider,
          issuer: request.identity.issuer,
          subject: request.identity.subject,
          ...(request.identity.email === undefined ? {} : { email: request.identity.email }),
          emailVerified: request.identity.emailVerified,
          emailEvidence,
          rememberMe: request.rememberMe,
        }),
      )
      if (result.kind === 'authenticated' && result.authentication !== undefined) {
        return { kind: 'authenticated', session: nativeSession(result.authentication) }
      }
      if (result.kind === 'registration_required') return { kind: 'registration_required' }
      if (
        result.kind !== 'link_required' ||
        result.linkUserId === undefined ||
        result.linkToken === undefined ||
        result.linkExpiresAt === undefined
      ) {
        throw new Error('invalid native federated outcome')
      }
      return {
        kind: 'link_required',
        linkUserId: result.linkUserId,
        linkToken: result.linkToken,
        expiresAt: result.linkExpiresAt,
      }
    },

    async completeFederatedLink(request): Promise<void> {
      await translateNativeError(() =>
        service.completeFederatedLink(
          realmId,
          request.session.accessToken,
          request.linkToken,
          nativeManagementProof(request.proof),
        ),
      )
    },

    needsRefresh(session, atMs): boolean {
      return Date.parse(session.expiresAt) <= atMs + refreshSkewSeconds * 1_000
    },

    async inspect(session) {
      try {
        let backend = session
        if (Date.parse(session.expiresAt) <= Date.now() + refreshSkewSeconds * 1_000) {
          const refreshed = await translateNativeError(() =>
            service.refresh(realmId, session.refreshToken),
          )
          backend = nativeSession(refreshed)
        }
        const inspected = await translateNativeError(() =>
          service.inspectAccess(realmId, backend.accessToken),
        )
        return {
          backend,
          public: {
            userId: inspected.userId,
            email: inspected.email,
            ...(inspected.emailVerified === undefined ? {} : { emailVerified: inspected.emailVerified }),
            ...(inspected.passwordChangeRequired === true ? { passwordChangeRequired: true as const } : {}),
            assuranceLevel: parseAssurance(inspected.assuranceLevel),
            ...nativeAssurance(inspected),
            expiresAt: inspected.sessionExpiresAt,
          },
        }
      } catch (error) {
        if (error instanceof AuthenticationRejectedError) return null
        throw error
      }
    },

    async revoke(session): Promise<void> {
      await service.logout(realmId, session.accessToken)
    },

    async authorize(session, permission): Promise<boolean> {
      try {
        const grant = await translateNativeError(() =>
          service.authorize(realmId, 'user_access_token', session.accessToken, permission),
        )
        if (grant.permission !== permission) throw new Error('native permission mismatch')
        return true
      } catch (error) {
        if (error instanceof AuthenticationRejectedError) return false
        throw error
      }
    },
  }
}

function nativeSession(authentication: NodeAuthenticationLike): BackendSession {
  const trustedFields = [
    authentication.trustedDeviceId,
    authentication.trustedDeviceToken,
    authentication.trustedDeviceExpiresAt,
  ]
  if (trustedFields.some((value) => value !== undefined) && trustedFields.some((value) => value === undefined)) {
    throw new Error('incomplete native trusted-device grant')
  }
  return {
    accessToken: authentication.accessToken,
    refreshToken: authentication.refreshToken,
    expiresAt: authentication.accessExpiresAt,
    sessionExpiresAt: authentication.sessionExpiresAt,
    ...(authentication.persistent === false ? { persistent: false } : {}),
    ...(authentication.deviceToken === undefined ? {} : { deviceToken: authentication.deviceToken }),
    ...(authentication.trustedDeviceId === undefined
      ? {}
      : {
          trustedDevice: {
            id: authentication.trustedDeviceId,
            token: authentication.trustedDeviceToken!,
            expiresAt: authentication.trustedDeviceExpiresAt!,
          },
        }),
  }
}

function nativeManagementProof(proof: FederatedLinkProof | ManagementProof): {
  kind: string
  password?: string
  secondFactorKind?: string
  secondFactor?: string
} {
  return {
    kind: proof.kind,
    ...(proof.password === undefined ? {} : { password: proof.password }),
    ...(proof.secondFactorMethod === undefined
      ? {}
      : { secondFactorKind: proof.secondFactorMethod, secondFactor: proof.secondFactor }),
  }
}

function parseMethods(methods: string[]): SecondFactorMethod[] {
  if (
    methods.length < 1 ||
    methods.length > 2 ||
    methods.some((method) => method !== 'totp' && method !== 'recovery_code')
  ) {
    throw new Error('invalid native second-factor methods')
  }
  return methods as SecondFactorMethod[]
}

function parseAssurance(value: string): AssuranceLevel {
  if (value !== 'aal1' && value !== 'aal2' && value !== 'aal3') {
    throw new Error('invalid native assurance level')
  }
  return value
}

function nativeAssurance(value: {
  assuranceClassification?: string
  authenticationMethods?: string[]
  authenticatedAt?: string
  stepUpExpiresAt?: string
}): { assurance?: NonNullable<PublicSession['assurance']> } {
  const fields = [
    value.assuranceClassification,
    value.authenticationMethods,
    value.authenticatedAt,
  ]
  if (fields.every((field) => field === undefined) && value.stepUpExpiresAt === undefined) return {}
  if (fields.some((field) => field === undefined)) throw new Error('incomplete native assurance')
  const classification = value.assuranceClassification
  const methods = value.authenticationMethods
  const authenticatedAt = value.authenticatedAt
  if (
    classification !== 'unclassified_email' &&
    classification !== 'single_factor' &&
    classification !== 'multi_factor' &&
    classification !== 'phishing_resistant'
  ) throw new Error('invalid native assurance')
  if (
    !Array.isArray(methods) ||
    methods.length < 1 ||
    methods.length > 3 ||
    methods.some((method) => ![
      'email_otp', 'password', 'totp', 'recovery_code', 'trusted_device', 'passkey', 'federated',
    ].includes(method)) ||
    typeof authenticatedAt !== 'string' ||
    !Number.isFinite(Date.parse(authenticatedAt)) ||
    (value.stepUpExpiresAt !== undefined && !Number.isFinite(Date.parse(value.stepUpExpiresAt)))
  ) throw new Error('invalid native assurance')
  return {
    assurance: {
      classification,
      methods: methods as NonNullable<PublicSession['assurance']>['methods'],
      authenticatedAt,
      ...(value.stepUpExpiresAt === undefined ? {} : { stepUpExpiresAt: value.stepUpExpiresAt }),
    },
  }
}

function linkDelivery(delivery: NodeEmailDeliveryLike): AccountLinkDelivery {
  return {
    email: deliveryAddress(delivery.recipientEmail),
    token: delivery.token,
    expiresAt: delivery.expiresAt,
  }
}

const PASSWORD_REASON = /^INVALID_INPUT:password_rejected:(too_short|too_long|pattern|too_common|context|compromised)$/u

/** The closed reason of a native `password_rejected` error; anything else, native text included, is dropped. */
function passwordReason(error: unknown): PasswordRejectedReason | undefined {
  const reason = error instanceof Error ? PASSWORD_REASON.exec(error.message)?.[1] : undefined
  return reason as PasswordRejectedReason | undefined
}

/** The code of a native error (`CODE:message`), or empty. */
function nativeCode(error: unknown): string {
  return error instanceof Error ? /^([A-Z_]+):/u.exec(error.message)?.[1] ?? '' : ''
}

/**
 * For the Flow calls, which keep every other native error as is: a full
 * hashing queue or connection pool still answers 503 with `Retry-After`.
 */
async function translateBusy<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation()
  } catch (error) {
    throw nativeCode(error) === 'POOL_EXHAUSTED' ? new ServiceBusyError() : error
  }
}

async function translateNativeError<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation()
  } catch (error) {
    const code = nativeCode(error)
    if (
      code === 'INVALID_CREDENTIALS' ||
      code === 'ACCOUNT_UNVERIFIED' ||
      code === 'ACCOUNT_DISABLED' ||
      code === 'SECOND_FACTOR_INVALID' ||
      code === 'TOKEN_INVALID' ||
      code === 'TOKEN_EXPIRED' ||
      code === 'TOKEN_REUSED' ||
      code === 'SESSION_REVOKED' ||
      code === 'PERMISSION_DENIED' ||
      code === 'CONFLICT'
    ) {
      throw new AuthenticationRejectedError()
    }
    // Still an AuthenticationRejectedError, so existing handlers are unchanged;
    // registration and reset can tell a policy rejection apart from a refusal.
    if (code === 'PASSWORD_CHANGE_REQUIRED') throw new PasswordChangeRequiredError()
    if (code === 'PASSWORD_RESET_REQUIRED') throw new PasswordResetRequiredError()
    if (code === 'INVALID_INPUT') throw new InvalidInputError(passwordReason(error))
    if (code === 'RATE_LIMITED') throw new RateLimitedError()
    // Busy, not broken: the hashing queue or the connection pool is full.
    if (code === 'POOL_EXHAUSTED') throw new ServiceBusyError()
    throw error
  }
}

export interface NodeRegistrationServiceLike {
  register(
    realmId: string,
    email: string,
    password: string,
    device?: DeviceMetadata,
  ): Promise<{
    email: string
    verificationToken: string
    verificationExpiresAt: string
  }>
  /** The native policy pre-check (`NodeAuthService.checkPassword`); optional for older bindings. */
  checkPassword?(realmId: string, email: string | null, password: string): Promise<void>
  verifyEmail(realmId: string, token: string): Promise<void>
  requestEmailVerificationDelivery(
    realmId: string,
    email: string,
  ): Promise<{ recipientEmail: string; token: string; expiresAt: string } | null>
}

export interface NodeRegistrationBackendOptions {
  realmId: string
  service: NodeRegistrationServiceLike
  /**
   * Deliver the one-time verification token out-of-band.
   * Must never write the token into logs, analytics or client responses.
   */
  deliverVerification: (payload: {
    email: string
    token: string
    expiresAt: string
  }) => Promise<void>
  /**
   * Receives failures of the background delivery. Delivery is not awaited,
   * so the response cannot reveal whether the account exists.
   */
  onDeliveryError?: DeliveryErrorHandler
}

function deliveryAddress(value: unknown): string {
  if (
    typeof value !== 'string' ||
    value.length < 3 ||
    value.length > 254 ||
    value !== value.trim() ||
    /[\x00-\x1f\x7f]/u.test(value) ||
    value.indexOf('@') < 1 ||
    value.lastIndexOf('@') === value.length - 1
  ) throw new Error('invalid trusted delivery address')
  return value
}

/** Native registration with host-owned email (or other) delivery. */
export function createNodeRegistrationBackend(
  options: NodeRegistrationBackendOptions,
): RegistrationBackend {
  if (!/^[A-Za-z0-9_-]{1,128}$/u.test(options.realmId)) throw new Error('invalid realmId')
  return {
    ...(options.service.checkPassword === undefined ? {} : {
      checkPassword: (request: { email: string; password: string }) =>
        translateNativeError(() => options.service.checkPassword!(options.realmId, request.email, request.password)),
    }),
    async register(request) {
      const registration = await translateNativeError(() =>
        options.service.register(options.realmId, request.email, request.password, request.device),
      )
      dispatchDelivery('email_verification', () => options.deliverVerification({
        email: deliveryAddress(registration.email),
        token: registration.verificationToken,
        expiresAt: registration.verificationExpiresAt,
      }), options.onDeliveryError)
    },
    async verifyEmail(request) {
      await translateNativeError(() =>
        options.service.verifyEmail(options.realmId, request.token),
      )
    },
    async requestEmailVerification(request) {
      const deliver = options.service.requestEmailVerificationDelivery
      if (typeof deliver !== 'function') throw new Error('trusted delivery contract unavailable')
      const challenge = await translateNativeError(() =>
        options.service.requestEmailVerificationDelivery(options.realmId, request.email),
      )
      if (challenge === null || challenge === undefined) return
      dispatchDelivery('email_verification', () => options.deliverVerification({
        email: deliveryAddress(challenge.recipientEmail),
        token: challenge.token,
        expiresAt: challenge.expiresAt,
      }), options.onDeliveryError)
    },
  }
}

export interface NodeEmailOtpServiceLike {
  requestEmailOtpDelivery(
    realmId: string,
    email: string,
    networkHash?: string,
    deviceHash?: string,
  ): Promise<{ recipientEmail: string; code: string; expiresAt: string } | null>
  completeEmailOtp(
    realmId: string,
    email: string,
    code: string,
    rememberMe: boolean,
    device?: unknown,
  ): Promise<NodeAuthenticationLike>
}

export interface NodeEmailOtpBackendOptions {
  realmId: string
  service: NodeEmailOtpServiceLike
  /** Sends the code out-of-band. Never log or return this payload to a browser. */
  deliverEmailOtp: (payload: { email: string; code: string; expiresAt: string }) => Promise<void>
  /**
   * Receives failures of the background delivery. Delivery is not awaited,
   * so the response cannot reveal whether the account exists.
   */
  onDeliveryError?: DeliveryErrorHandler
}

/** Adapts native passwordless email codes without exposing them through the BFF. */
export function createNodeEmailOtpBackend(options: NodeEmailOtpBackendOptions): EmailOtpBackend {
  if (!/^[A-Za-z0-9_-]{1,128}$/u.test(options.realmId)) throw new Error('invalid realmId')
  return {
    async request(request) {
      const deliver = options.service.requestEmailOtpDelivery
      if (typeof deliver !== 'function') throw new Error('trusted delivery contract unavailable')
      const delivery = await translateNativeError(() =>
        options.service.requestEmailOtpDelivery(
          options.realmId,
          request.email,
          request.device?.networkHash,
        ),
      )
      if (delivery === null || delivery === undefined) return
      dispatchDelivery('email_otp', () => options.deliverEmailOtp({
        email: deliveryAddress(delivery.recipientEmail),
        code: delivery.code,
        expiresAt: delivery.expiresAt,
      }), options.onDeliveryError)
    },
    async complete(request) {
      const authentication = await translateNativeError(() =>
        options.service.completeEmailOtp(
          options.realmId,
          request.email,
          request.code,
          request.rememberMe,
          request.device,
        ),
      )
      return nativeSession(authentication)
    },
  }
}

export interface NodePasswordResetServiceLike {
  requestPasswordResetDelivery(
    realmId: string,
    email: string,
  ): Promise<{ recipientEmail: string; token: string; expiresAt: string } | null>
  resetPassword(realmId: string, resetToken: string, newPassword: string, device?: DeviceMetadata): Promise<void>
  /** The native policy pre-check; a reset passes `null`, its account is known only from the token. */
  checkPassword?(realmId: string, email: string | null, password: string): Promise<void>
}

export interface NodePasswordResetBackendOptions {
  realmId: string
  service: NodePasswordResetServiceLike
  deliverReset: (payload: { email: string; token: string; expiresAt: string }) => Promise<void>
  /**
   * Receives failures of the background delivery. Delivery is not awaited,
   * so the response cannot reveal whether the account exists.
   */
  onDeliveryError?: DeliveryErrorHandler
}

export function createNodePasswordResetBackend(
  options: NodePasswordResetBackendOptions,
): PasswordResetBackend {
  if (!/^[A-Za-z0-9_-]{1,128}$/u.test(options.realmId)) throw new Error('invalid realmId')
  return {
    ...(options.service.checkPassword === undefined ? {} : {
      checkPassword: (request: { newPassword: string }) =>
        translateNativeError(() => options.service.checkPassword!(options.realmId, null, request.newPassword)),
    }),
    async request(request) {
      const deliver = options.service.requestPasswordResetDelivery
      if (typeof deliver !== 'function') throw new Error('trusted delivery contract unavailable')
      const challenge = await translateNativeError(() =>
        options.service.requestPasswordResetDelivery(options.realmId, request.email),
      )
      if (challenge === null || challenge === undefined) return
      dispatchDelivery('password_reset', () => options.deliverReset({
        email: deliveryAddress(challenge.recipientEmail),
        token: challenge.token,
        expiresAt: challenge.expiresAt,
      }), options.onDeliveryError)
    },
    async complete(request) {
      await translateNativeError(() =>
        options.service.resetPassword(options.realmId, request.token, request.newPassword, request.device),
      )
    },
  }
}

interface NodeTotpEnrollmentLike {
  enrollmentId: string
  base32Secret: string
  provisioningUri: string
  expiresAt: string
}

interface NodeTotpActivationLike {
  recoveryCodes: string[]
  trustedDeviceId?: string
  trustedDeviceToken?: string
  trustedDeviceExpiresAt?: string
}

interface NodeTrustedDeviceLike {
  id: string
  name?: string
  createdAt: string
  lastUsedAt: string
  expiresAt: string
  revokedAt?: string
}

interface NodePasskeyLike {
  id: string
  label: string
  backupEligible: boolean
  backedUp: boolean
  createdAt: string
  lastUsedAt?: string
  revokedAt?: string
}

interface NodePasskeyChallengeLike {
  ceremonyToken: string
  publicOptionsJson: string
  expiresAt: string
}

export interface NodeAccountManagementServiceLike {
  /**
   * The native policy pre-check. The BFF cannot name the session's address, so
   * it passes `null`: the rules that need the address (its local part as a
   * password) still run in `changePassword` and `setPassword`.
   */
  checkPassword?(realmId: string, email: string | null, password: string): Promise<void>
  accountSecurity?(realmId: string, accessToken: string): Promise<AccountSecurityView>
  listSessions?(realmId: string, accessToken: string, cursor?: string): Promise<AccountSessionPage>
  revokeSession?(realmId: string, accessToken: string, id: string): Promise<{ revoked: boolean; current: boolean }>
  revokeOtherSessions?(realmId: string, accessToken: string): Promise<number>
  revokeAllSessions?(realmId: string, accessToken: string): Promise<number>
  changePassword?(realmId: string, accessToken: string, currentPassword: string, newPassword: string,
    proofKind?: SecondFactorMethod, secondFactor?: string): Promise<void>
  requestEmailChange?(realmId: string, accessToken: string, newEmail: string,
    management: NativeManagementProof): Promise<NodeEmailDeliveryLike | null>
  confirmEmailChange?(realmId: string, token: string): Promise<{ userId: string; email: string; revert: NodeEmailDeliveryLike }>
  revertEmailChange?(realmId: string, token: string): Promise<string>
  requestAccountDeletion?(realmId: string, accessToken: string,
    management: NativeManagementProof): Promise<{ deleteAt: string; restore: NodeEmailDeliveryLike }>
  restoreAccount?(realmId: string, token: string): Promise<void>
  exportAccountData?(realmId: string, accessToken: string, management: NativeManagementProof): Promise<string>
  setPassword?(realmId: string, accessToken: string, newPassword: string, management: NativeManagementProof): Promise<void>
  beginTotpEnrollment(
    realmId: string,
    accessToken: string,
    password: string,
    issuer: string,
  ): Promise<NodeTotpEnrollmentLike>
  beginTotpReplacement(
    realmId: string,
    accessToken: string,
    password: string,
    proofKind: string,
    secondFactor: string,
    issuer: string,
  ): Promise<NodeTotpEnrollmentLike>
  confirmTotpEnrollment(
    realmId: string,
    accessToken: string,
    enrollmentId: string,
    code: string,
    trustCurrentDevice: boolean,
  ): Promise<NodeTotpActivationLike>
  regenerateRecoveryCodes(
    realmId: string,
    accessToken: string,
    password: string,
    proofKind: string,
    secondFactor: string,
  ): Promise<string[]>
  disableMfa(
    realmId: string,
    accessToken: string,
    password: string,
    proofKind: string,
    secondFactor: string,
  ): Promise<void>
  listTrustedDevices(realmId: string, accessToken: string): Promise<NodeTrustedDeviceLike[]>
  revokeTrustedDevice(realmId: string, accessToken: string, trustedDeviceId: string): Promise<boolean>
  beginPasskeyRegistration(
    realmId: string,
    accessToken: string,
    label: string,
    proof: ReturnType<typeof nativeManagementProof>,
  ): Promise<NodePasskeyChallengeLike>
  finishPasskeyRegistration(
    realmId: string,
    accessToken: string,
    ceremonyToken: string,
    responseJson: string,
  ): Promise<NodePasskeyLike>
  listPasskeys(realmId: string, accessToken: string): Promise<NodePasskeyLike[]>
  renamePasskey(realmId: string, accessToken: string, passkeyId: string, label: string): Promise<boolean>
  revokePasskey(
    realmId: string,
    accessToken: string,
    passkeyId: string,
    proof: ReturnType<typeof nativeManagementProof>,
  ): Promise<boolean>
  listFederatedIdentities?(realmId: string, accessToken: string): Promise<NodeFederatedIdentityLike[]>
  unlinkFederatedIdentity?(
    realmId: string,
    accessToken: string,
    issuer: string,
    subject: string,
    proof: ReturnType<typeof nativeManagementProof>,
  ): Promise<unknown>
}

interface NodeFederatedIdentityLike {
  identityId: string
  providerId: string
  issuer: string
  subject: string
  verifiedEmail: string
  createdAt: string
  lastUsedAt?: string
}

interface NodeEmailDeliveryLike {
  recipientEmail: string
  token: string
  expiresAt: string
}

type NativeManagementProof = ReturnType<typeof nativeManagementProof>

/** Message for one account-lifecycle link. Send it to `email` only. */
export interface AccountLinkDelivery {
  email: string
  token: string
  expiresAt: string
}

export interface NodeAccountManagementBackendOptions {
  realmId: string
  /** Sends the confirmation to the new address. Enables email change. */
  deliverEmailChange?: (payload: AccountLinkDelivery) => Promise<void>
  /** Sends the undo link to the previous address after a confirmed change. */
  deliverEmailChangeRevert?: (payload: AccountLinkDelivery) => Promise<void>
  /** Sends the restore link after a deletion request. Enables self-service deletion. */
  deliverAccountRestore?: (payload: AccountLinkDelivery) => Promise<void>
  /** Receives failures of background deliveries; see `dispatchDelivery`. */
  onDeliveryError?: DeliveryErrorHandler
  /** Stable, user-visible issuer included in the secret-bearing otpauth URI. */
  totpIssuer: string
  service: NodeAccountManagementServiceLike
}

/** Adapts the native account-management surface while keeping all bearer material server-side. */
export function createNodeAccountManagementBackend(
  options: NodeAccountManagementBackendOptions,
): AccountManagementBackend {
  const { realmId, service, totpIssuer } = options
  if (!/^[A-Za-z0-9_-]{1,128}$/u.test(realmId)) throw new Error('invalid realmId')
  if (
    totpIssuer.length < 1 ||
    totpIssuer.length > 128 ||
    /[\u0000-\u001F\u007F]/u.test(totpIssuer)
  ) throw new Error('invalid TOTP issuer')

  return {
    ...(service.checkPassword === undefined ? {} : {
      checkPassword: (_session: BackendSession, request: { newPassword: string }) =>
        translateNativeError(() => service.checkPassword!(realmId, null, request.newPassword)),
    }),
    ...(service.accountSecurity === undefined ? {} : {
      accountSecurity: (session: BackendSession) => translateNativeError(() => service.accountSecurity!(realmId, session.accessToken)),
    }),
    ...(service.listSessions === undefined ? {} : {
      listSessions: (session: BackendSession, cursor?: string) => translateNativeError(() => service.listSessions!(realmId, session.accessToken, cursor)),
    }),
    ...(service.revokeSession === undefined ? {} : {
      revokeSession: (session: BackendSession, id: string) => translateNativeError(() => service.revokeSession!(realmId, session.accessToken, id)),
    }),
    ...(service.revokeOtherSessions === undefined ? {} : {
      revokeOtherSessions: async (session: BackendSession) =>
        ({ revoked: await translateNativeError(() => service.revokeOtherSessions!(realmId, session.accessToken)) }),
    }),
    ...(service.revokeAllSessions === undefined ? {} : {
      revokeAllSessions: async (session: BackendSession) =>
        ({ revoked: await translateNativeError(() => service.revokeAllSessions!(realmId, session.accessToken)) }),
    }),
    ...(service.changePassword === undefined ? {} : {
      changePassword: (session: BackendSession, request: Parameters<NonNullable<AccountManagementBackend['changePassword']>>[1]) =>
        translateNativeError(() => service.changePassword!(realmId, session.accessToken, request.currentPassword, request.newPassword, request.method, request.proof)),
    }),
    ...(service.requestEmailChange === undefined || options.deliverEmailChange === undefined ? {} : {
      requestEmailChange: async (session: BackendSession, request: { newEmail: string; proof: ManagementProof }) => {
        const delivery = await translateNativeError(() =>
          service.requestEmailChange!(realmId, session.accessToken, request.newEmail, nativeManagementProof(request.proof)))
        if (delivery === null || delivery === undefined) return
        const deliver = options.deliverEmailChange!
        dispatchDelivery('email_change', () => deliver(linkDelivery(delivery)), options.onDeliveryError)
      },
    }),
    ...(service.confirmEmailChange === undefined || options.deliverEmailChangeRevert === undefined ? {} : {
      confirmEmailChange: async (request: { token: string }) => {
        const confirmed = await translateNativeError(() => service.confirmEmailChange!(realmId, request.token))
        const deliver = options.deliverEmailChangeRevert!
        // The undo link is the old owner's only way back; report its failure.
        dispatchDelivery('email_change_revert', () => deliver(linkDelivery(confirmed.revert)), options.onDeliveryError)
      },
    }),
    ...(service.revertEmailChange === undefined ? {} : {
      revertEmailChange: async (request: { token: string }) => {
        await translateNativeError(() => service.revertEmailChange!(realmId, request.token))
      },
    }),
    ...(service.requestAccountDeletion === undefined || options.deliverAccountRestore === undefined ? {} : {
      requestAccountDeletion: async (session: BackendSession, request: { proof: ManagementProof }) => {
        const scheduled = await translateConstraint(() =>
          service.requestAccountDeletion!(realmId, session.accessToken, nativeManagementProof(request.proof)))
        const deliver = options.deliverAccountRestore!
        dispatchDelivery('account_restore', () => deliver(linkDelivery(scheduled.restore)), options.onDeliveryError)
        return { deleteAt: scheduled.deleteAt }
      },
    }),
    ...(service.restoreAccount === undefined ? {} : {
      restoreAccount: (request: { token: string }) =>
        translateNativeError(() => service.restoreAccount!(realmId, request.token)),
    }),
    ...(service.exportAccountData === undefined ? {} : {
      exportAccountData: async (session: BackendSession, request: { proof: ManagementProof }) => {
        const text = await translateNativeError(() =>
          service.exportAccountData!(realmId, session.accessToken, nativeManagementProof(request.proof)))
        return JSON.parse(text) as Record<string, unknown>
      },
    }),
    ...(service.setPassword === undefined ? {} : {
      setPassword: (session: BackendSession, request: { newPassword: string; proof: ManagementProof }) =>
        translateNativeError(() =>
          service.setPassword!(realmId, session.accessToken, request.newPassword, nativeManagementProof(request.proof))),
    }),
    beginTotpEnrollment: (session, request) => translateNativeError(() =>
      service.beginTotpEnrollment(realmId, session.accessToken, request.password, totpIssuer),
    ),
    beginTotpReplacement: (session, request) => translateNativeError(() =>
      service.beginTotpReplacement(
        realmId,
        session.accessToken,
        request.password,
        request.method,
        request.proof,
        totpIssuer,
      ),
    ),
    async confirmTotpEnrollment(session, request) {
      const activation = await translateNativeError(() => service.confirmTotpEnrollment(
        realmId,
        session.accessToken,
        request.enrollmentId,
        request.code,
        request.trustCurrentDevice,
      ))
      const trustedFields = [
        activation.trustedDeviceId,
        activation.trustedDeviceToken,
        activation.trustedDeviceExpiresAt,
      ]
      if (trustedFields.some((value) => value !== undefined) && trustedFields.some((value) => value === undefined)) {
        throw new Error('incomplete native trusted-device grant')
      }
      return {
        recoveryCodes: activation.recoveryCodes,
        ...(activation.trustedDeviceId === undefined
          ? {}
          : {
              trustedDevice: {
                id: activation.trustedDeviceId,
                token: activation.trustedDeviceToken!,
                expiresAt: activation.trustedDeviceExpiresAt!,
              },
            }),
      }
    },
    regenerateRecoveryCodes: (session, request) => translateNativeError(() =>
      service.regenerateRecoveryCodes(
        realmId,
        session.accessToken,
        request.password,
        request.method,
        request.proof,
      ),
    ),
    disableMfa: (session, request) => translateNativeError(() => service.disableMfa(
      realmId,
      session.accessToken,
      request.password,
      request.method,
      request.proof,
    )),
    listTrustedDevices: (session) => translateNativeError(() =>
      service.listTrustedDevices(realmId, session.accessToken),
    ),
    revokeTrustedDevice: (session, id) => translateNativeError(() =>
      service.revokeTrustedDevice(realmId, session.accessToken, id),
    ),
    async beginPasskeyRegistration(session, request) {
      const started = await translateNativeError(() => service.beginPasskeyRegistration(
        realmId,
        session.accessToken,
        request.label,
        nativeManagementProof(request.proof),
      ))
      return {
        ceremonyToken: started.ceremonyToken,
        publicKey: parseNativePublicOptions(started.publicOptionsJson),
        expiresAt: started.expiresAt,
      }
    },
    finishPasskeyRegistration: (session, request) => translateNativeError(() =>
      service.finishPasskeyRegistration(
        realmId,
        session.accessToken,
        request.ceremonyToken,
        request.responseJson,
      ),
    ),
    listPasskeys: (session) => translateNativeError(() =>
      service.listPasskeys(realmId, session.accessToken),
    ),
    renamePasskey: (session, id, label) => translateNativeError(() =>
      service.renamePasskey(realmId, session.accessToken, id, label),
    ),
    revokePasskey: (session, id, proof) => translateNativeError(() =>
      service.revokePasskey(
        realmId,
        session.accessToken,
        id,
        nativeManagementProof(proof),
      ),
    ),
    ...(service.listFederatedIdentities === undefined ? {} : {
      listFederatedIdentities: async (session) => {
        const identities = await translateNativeError(() =>
          service.listFederatedIdentities!(realmId, session.accessToken),
        )
        return identities.map((identity) => ({
          id: identity.identityId,
          providerId: identity.providerId,
          issuer: identity.issuer,
          subject: identity.subject,
          verifiedEmail: identity.verifiedEmail,
          createdAt: identity.createdAt,
          ...(identity.lastUsedAt === undefined ? {} : { lastUsedAt: identity.lastUsedAt }),
        }))
      },
    }),
    ...(service.unlinkFederatedIdentity === undefined ? {} : {
      unlinkFederatedIdentity: async (session, issuer, subject, proof) => { await translateConstraint(() =>
        service.unlinkFederatedIdentity!(
          realmId,
          session.accessToken,
          issuer,
          subject,
          nativeManagementProof(proof),
        ),
      ) },
    }),
  }
}

async function translateConstraint<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation()
  } catch (error) {
    const message = error instanceof Error ? error.message : ''
    const code = /^([A-Z_]+):/u.exec(message)?.[1] ?? ''
    const constraint = (['last_access_method', 'last_realm_owner'] as const)
      .find((name) => message.includes(name.replaceAll('_', ' ')))
    if (code === 'CONFLICT' && constraint !== undefined) throw new AccountConstraintError(constraint)
    return translateNativeError(() => {
      throw error
    })
  }
}

export interface NativeVerifiedClaims {
  providerId: string
  issuer: string
  subject: string
  email?: string
  emailVerified: boolean
  /** napi types this as `string`; the adapter accepts only the three grades below at run time. */
  emailEvidence?: string
}

export interface NodePasskeyServiceLike {
  beginPasskeyLogin(
    realmId: string,
    email: string,
    rememberMe: boolean,
    device?: { networkHash?: string; userAgent?: string },
  ): Promise<{ ceremonyToken: string; publicOptionsJson: string; expiresAt: string }>
  finishPasskeyLogin(
    realmId: string,
    ceremonyToken: string,
    responseJson: string,
  ): Promise<NodeAuthenticationLike>
}

export interface NodePasskeyBackendOptions {
  realmId: string
  service: NodePasskeyServiceLike
}

/** Adapts native, UV-required WebAuthn login ceremonies to the BFF. */
export function createNodePasskeyBackend(options: NodePasskeyBackendOptions): PasskeyBackend {
  if (!/^[A-Za-z0-9_-]{1,128}$/u.test(options.realmId)) throw new Error('invalid realmId')
  return {
    async beginLogin(request) {
      const started = await translateNativeError(() =>
        options.service.beginPasskeyLogin(
          options.realmId,
          request.email,
          request.rememberMe,
          request.device,
        ),
      )
      return {
        ceremonyToken: started.ceremonyToken,
        publicKey: parseNativePublicOptions(started.publicOptionsJson),
        expiresAt: started.expiresAt,
      }
    },
    async finishLogin(request) {
      const authentication = await translateNativeError(() =>
        options.service.finishPasskeyLogin(
          options.realmId,
          request.ceremonyToken,
          request.responseJson,
        ),
      )
      return nativeSession(authentication)
    },
  }
}

function parseNativePublicOptions(value: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(value)
  if (
    parsed === null ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !Object.prototype.hasOwnProperty.call(parsed, 'publicKey')
  ) {
    throw new Error('invalid native passkey options')
  }
  const publicKey = (parsed as Record<string, unknown>).publicKey
  if (publicKey === null || typeof publicKey !== 'object' || Array.isArray(publicKey)) {
    throw new Error('invalid native passkey options')
  }
  return publicKey as Record<string, unknown>
}

export interface NativeOAuthProviderLike {
  authorizationUrl(state: string, nonce: string, pkceVerifier: string): string
  exchangeCode(code: string, nonce: string, pkceVerifier: string): Promise<NativeVerifiedClaims>
}

export interface NativeOAuthAdapterOptions {
  providerId: string
  issuer: string
  redirectUri: string
  provider: NativeOAuthProviderLike
  /** Use `form_post` only for provider profiles that require it, such as Apple. */
  responseMode?: 'query' | 'form_post'
}

/** Wraps `@sdk-auth/oauth-node` while keeping state, nonce and PKCE server-side. */
export function createNativeOAuthAdapter(options: NativeOAuthAdapterOptions): OAuthProviderAdapter {
  const { providerId, issuer, provider } = options
  const redirectUri = new URL(options.redirectUri).href
  return {
    issuer,
    ...(options.responseMode === undefined ? {} : { responseMode: options.responseMode }),
    async begin(request: OAuthBeginRequest) {
      assertRedirect(request.redirectUri, redirectUri)
      const transaction = {
        state: randomToken(32),
        nonce: randomToken(32),
        pkceVerifier: randomToken(64),
      }
      return {
        authorizationUrl: provider.authorizationUrl(
          transaction.state,
          transaction.nonce,
          transaction.pkceVerifier,
        ),
        transaction,
      }
    },
    async exchange(request: OAuthExchangeRequest): Promise<FederatedIdentity> {
      assertRedirect(request.redirectUri, redirectUri)
      const claims = await provider.exchangeCode(
        request.code,
        request.transaction.nonce,
        request.transaction.pkceVerifier,
      )
      if (claims.providerId !== providerId || claims.issuer !== issuer) {
        throw new Error('provider mix-up')
      }
      const emailEvidence = claims.emailEvidence
      if (
        emailEvidence !== 'hint' &&
        emailEvidence !== 'provider_verified' &&
        emailEvidence !== 'authoritative'
      ) {
        throw new Error('federated email evidence is required')
      }
      return {
        issuer: claims.issuer,
        subject: claims.subject,
        ...(claims.email === undefined ? {} : { email: claims.email }),
        emailVerified: claims.emailVerified,
        emailEvidence,
      }
    },
  }
}

function assertRedirect(actual: string, expected: string): void {
  if (new URL(actual).href !== expected) throw new Error('redirect URI mismatch')
}

function randomToken(byteLength: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength))
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}
