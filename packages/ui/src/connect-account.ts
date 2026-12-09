import type { ChallengeMethod } from './auth-challenge.js'
import type {
  LinkedIdentityView,
  SdkAuthIdentities,
  UnlinkIdentityDetail,
  UnlinkProof,
} from './auth-identities.js'
import type { AccountSessionView, RevokeSessionDetail, SdkAuthSessions } from './auth-sessions.js'
import type {
  PasskeyProof,
  PasskeyView,
  RegisterPasskeyDetail,
  RenamePasskeyDetail,
  RevokePasskeyDetail,
  SdkAuthPasskeys,
} from './auth-passkeys.js'
import type {
  BeginTotpDetail,
  ChangePasswordDetail,
  ConfirmTotpDetail,
  SdkAuthMfa,
  StrongMfaProof,
  TotpEnrollmentView,
  TrustedDeviceView,
} from './auth-mfa.js'
import type { SdkAuthAccount } from './auth-account.js'
import type {
  ProfileCapabilities,
  ProfileProof,
  ProofOnlyDetail,
  RequestEmailChangeDetail,
  SdkAuthProfile,
  SetPasswordDetail,
} from './auth-profile.js'
import {
  failureText,
  isProof,
  run,
  validCode,
  validPassword,
  validResourceId,
  type Failure,
} from './connect-shared.js'
import { errorMessage as codeMessage, getSdkAuthLocale, msg } from './i18n.js'
import { useExtraMessages } from './i18n-extra.js'

useExtraMessages()

/** Client surface the identities screen needs; `@sdk-auth/browser` satisfies it. */
export interface TokenBlindIdentitiesClient {
  linkedIdentities(): Promise<LinkedIdentityView[]>
  unlinkIdentity(
    identity: Pick<LinkedIdentityView, 'issuer' | 'subject'>,
    proof: UnlinkProof,
  ): Promise<void>
}

export interface ConnectAuthIdentitiesOptions {
  /** Shown when the BFF answers 409 `last_access_method`; unset uses the locale catalog. */
  lastAccessMethodMessage?: string
  /** Replaces the unlink failure text, code-specific ones included; unset uses the locale catalog. */
  errorMessage?: string
  onUnlinked?: (identity: UnlinkIdentityDetail['identity']) => void | Promise<void>
}

/**
 * Loads linked identities and relays unlink requests without retaining the proof.
 *
 * Returns a disconnect function. The initial load runs immediately.
 */
export function connectAuthIdentities(
  element: SdkAuthIdentities,
  client: TokenBlindIdentitiesClient,
  options: ConnectAuthIdentitiesOptions = {},
): () => void {
  const errorMessage: Failure = { key: 'identities.error', override: options.errorMessage }
  const reload = async () => {
    element.identities = await client.linkedIdentities()
  }
  const listener: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isUnlinkDetail(detail)) return
    void (async () => {
      element.error = ''
      element.busy = true
      try {
        await client.unlinkIdentity(detail.identity, detail.proof)
        await reload()
        await options.onUnlinked?.(detail.identity)
      } catch (error) {
        element.error = isLastAccessMethod(error)
          ? (options.lastAccessMethodMessage ?? codeMessage('last_access_method'))
          : failureText(error, errorMessage)
      } finally {
        element.busy = false
      }
    })()
  }
  element.addEventListener('sdk-auth:unlink-identity', listener)
  void run(element, 'identities.error.load', reload)
  return () => element.removeEventListener('sdk-auth:unlink-identity', listener)
}

/** Client surface the sessions screen needs; `@sdk-auth/browser` satisfies it. */
export interface TokenBlindSessionsClient {
  sessions(cursor?: string): Promise<{ sessions: AccountSessionView[]; nextCursor: string | null }>
  revokeSession(id: string): Promise<void>
  /** Optional: enables "sign out of other devices". */
  revokeOtherSessions?(): Promise<number>
  /** Optional: enables "sign out everywhere". */
  logoutEverywhere?(): Promise<void>
}

export interface ConnectAuthSessionsOptions {
  /** Replaces the revoke failure text, code-specific ones included; unset uses the locale catalog. */
  errorMessage?: string
  /** Called after the current session was revoked; the cookie is already gone. */
  onSignedOut?: () => void | Promise<void>
}

/** Loads sessions page by page and relays revocations. Returns a disconnect function. */
export function connectAuthSessions(
  element: SdkAuthSessions,
  client: TokenBlindSessionsClient,
  options: ConnectAuthSessionsOptions = {},
): () => void {
  const errorMessage: Failure = { key: 'sessions.error', override: options.errorMessage }
  let nextCursor: string | null = null
  const load = async (append: boolean) => {
    const page = await client.sessions(append && nextCursor ? nextCursor : undefined)
    nextCursor = page.nextCursor
    element.sessions = append ? [...element.sessions, ...page.sessions] : page.sessions
    element.hasMore = nextCursor !== null
  }
  const onRevoke: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isRevokeDetail(detail)) return
    void run(element, errorMessage, async () => {
      await client.revokeSession(detail.id)
      if (detail.current) {
        element.sessions = []
        element.hasMore = false
        await options.onSignedOut?.()
        return
      }
      await load(false)
    })
  }
  const onMore: EventListener = () => {
    if (element.busy || nextCursor === null) return
    void run(element, 'sessions.error.loadMore', () => load(true))
  }
  const onRevokeOthers: EventListener = () => {
    if (element.busy || client.revokeOtherSessions === undefined) return
    void run(element, errorMessage, async () => {
      await client.revokeOtherSessions!()
      await load(false)
    })
  }
  const onLogoutEverywhere: EventListener = () => {
    if (element.busy || client.logoutEverywhere === undefined) return
    void run(element, errorMessage, async () => {
      await client.logoutEverywhere!()
      element.sessions = []
      element.hasMore = false
      await options.onSignedOut?.()
    })
  }
  element.bulkActions = client.revokeOtherSessions !== undefined && client.logoutEverywhere !== undefined
  element.addEventListener('sdk-auth:revoke-session', onRevoke)
  element.addEventListener('sdk-auth:load-more-sessions', onMore)
  element.addEventListener('sdk-auth:revoke-other-sessions', onRevokeOthers)
  element.addEventListener('sdk-auth:logout-everywhere', onLogoutEverywhere)
  void run(element, 'sessions.error.load', () => load(false))
  return () => {
    element.removeEventListener('sdk-auth:revoke-session', onRevoke)
    element.removeEventListener('sdk-auth:load-more-sessions', onMore)
    element.removeEventListener('sdk-auth:revoke-other-sessions', onRevokeOthers)
    element.removeEventListener('sdk-auth:logout-everywhere', onLogoutEverywhere)
  }
}

/** Client surface the passkeys screen needs; `@sdk-auth/browser` satisfies it. */
export interface TokenBlindPasskeysClient {
  passkeys(): Promise<PasskeyView[]>
  registerPasskey(request: { label: string; proof: PasskeyProof }): Promise<unknown>
  renamePasskey(id: string, label: string): Promise<void>
  revokePasskey(id: string, proof: PasskeyProof): Promise<void>
}

export interface ConnectAuthPasskeysOptions {
  /** Replaces the operation failure text, code-specific ones included; unset uses the locale catalog. */
  errorMessage?: string
  /** Shown when the authenticator ceremony was dismissed by the user; unset uses the locale catalog. */
  cancelledMessage?: string
  /** Called after a passkey was registered, renamed or revoked and the list reloaded. */
  onChanged?: () => void | Promise<void>
}

/** Loads passkeys and relays register, rename and revoke. The WebAuthn ceremony runs in the client. */
export function connectAuthPasskeys(
  element: SdkAuthPasskeys,
  client: TokenBlindPasskeysClient,
  options: ConnectAuthPasskeysOptions = {},
): () => void {
  const errorMessage: Failure = { key: 'passkeys.error', override: options.errorMessage }
  const reload = async () => {
    element.passkeys = await client.passkeys()
    element.pending = null
  }
  const relay = (operation: () => Promise<void>) => {
    void (async () => {
      element.error = ''
      element.busy = true
      try {
        await operation()
        await reload()
        await options.onChanged?.()
      } catch (error) {
        element.error = isCeremonyCancelled(error)
          ? (options.cancelledMessage ?? codeMessage('ceremony_cancelled'))
          : failureText(error, errorMessage)
      } finally {
        element.busy = false
      }
    })()
  }
  const onRegister: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isRegisterDetail(detail)) return
    relay(async () => {
      await client.registerPasskey({ label: detail.label, proof: detail.proof })
    })
  }
  const onRevoke: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isRevokePasskeyDetail(detail)) return
    relay(() => client.revokePasskey(detail.id, detail.proof))
  }
  const onRename: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isRenameDetail(detail)) return
    relay(() => client.renamePasskey(detail.id, detail.label))
  }
  element.addEventListener('sdk-auth:register-passkey', onRegister)
  element.addEventListener('sdk-auth:revoke-passkey', onRevoke)
  element.addEventListener('sdk-auth:rename-passkey', onRename)
  void run(element, 'passkeys.error.load', reload)
  return () => {
    element.removeEventListener('sdk-auth:register-passkey', onRegister)
    element.removeEventListener('sdk-auth:revoke-passkey', onRevoke)
    element.removeEventListener('sdk-auth:rename-passkey', onRename)
  }
}

/** Client surface the MFA screen needs; `@sdk-auth/browser` satisfies it. */
export interface TokenBlindMfaClient {
  accountSecurity(): Promise<{ mfaEnabled: boolean; hasPassword: boolean }>
  changePassword(request: {
    currentPassword: string
    newPassword: string
    method?: ChallengeMethod
    proof?: string
  }): Promise<void>
  beginTotpEnrollment(request: { password: string }): Promise<TotpEnrollmentView>
  beginTotpReplacement(request: StrongMfaProof): Promise<TotpEnrollmentView>
  confirmTotpEnrollment(request: { enrollmentId: string; code: string; trustCurrentDevice?: boolean }): Promise<string[]>
  regenerateRecoveryCodes(request: StrongMfaProof): Promise<string[]>
  disableMfa(request: StrongMfaProof): Promise<void>
  trustedDevices(): Promise<TrustedDeviceView[]>
  revokeTrustedDevice(id: string): Promise<void>
}

export interface ConnectAuthMfaOptions {
  /** Replaces the operation failure text, code-specific ones included; unset uses the locale catalog. */
  errorMessage?: string
  /** Called after MFA state changed (enabled, disabled, codes regenerated). */
  onChanged?: () => void | Promise<void>
  /** Called after a password change; every session, including this one, is gone. */
  onPasswordChanged?: () => void | Promise<void>
  /** Called after MFA was disabled; every session, including this one, is gone. */
  onMfaDisabled?: () => void | Promise<void>
}

/**
 * Drives TOTP enrollment, replacement, recovery codes, disable and trusted devices.
 *
 * Enrollment material and recovery codes reach the component as properties for
 * single display; the connector never keeps them after handing them over.
 */
export function connectAuthMfa(
  element: SdkAuthMfa,
  client: TokenBlindMfaClient,
  options: ConnectAuthMfaOptions = {},
): () => void {
  const errorMessage: Failure = { key: 'mfa.error', override: options.errorMessage }
  let enrollmentId: string | null = null
  const refresh = async () => {
    const [security, devices] = await Promise.all([
      client.accountSecurity(),
      client.trustedDevices().catch(() => [] as TrustedDeviceView[]),
    ])
    element.mfaEnabled = security.mfaEnabled
    element.hasPassword = security.hasPassword
    element.trustedDevices = security.mfaEnabled ? devices : []
  }
  const onChangePassword: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isChangePasswordDetail(detail)) return
    relay(async () => {
      await client.changePassword({
        currentPassword: detail.currentPassword,
        newPassword: detail.newPassword,
        ...(detail.current ? { method: detail.current.method, proof: detail.current.proof } : {}),
      })
      element.dismiss()
      await options.onPasswordChanged?.()
    })
  }
  const relay = (operation: () => Promise<void>) => {
    void run(element, errorMessage, operation)
  }
  const onBegin: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isBeginTotpDetail(detail)) return
    relay(async () => {
      const enrollment = detail.current
        ? await client.beginTotpReplacement({ password: detail.password, ...detail.current })
        : await client.beginTotpEnrollment({ password: detail.password })
      enrollmentId = enrollment.enrollmentId
      element.enrollment = enrollment
    })
  }
  const onConfirm: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy || enrollmentId === null) return
    const detail: unknown = event.detail
    if (!isConfirmTotpDetail(detail)) return
    const id = enrollmentId
    relay(async () => {
      const codes = await client.confirmTotpEnrollment({ enrollmentId: id, code: detail.code, trustCurrentDevice: detail.trustCurrentDevice })
      enrollmentId = null
      element.enrollment = null
      element.recoveryCodes = codes
      await refresh()
      await options.onChanged?.()
    })
  }
  const onRegenerate: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isStrongProof(detail)) return
    relay(async () => {
      element.recoveryCodes = await client.regenerateRecoveryCodes(detail)
      await options.onChanged?.()
    })
  }
  const onDisable: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (!isStrongProof(detail)) return
    relay(async () => {
      await client.disableMfa(detail)
      // The BFF revokes every session, this one included, after disabling MFA.
      // Reloading account state here would fail with 401 and report a false
      // error, so set the known result and hand control to the host.
      element.dismiss()
      element.mfaEnabled = false
      element.trustedDevices = []
      await options.onMfaDisabled?.()
    })
  }
  const onRevokeDevice: EventListener = (event) => {
    if (!(event instanceof CustomEvent) || element.busy) return
    const detail: unknown = event.detail
    if (detail === null || typeof detail !== 'object' || !validResourceId((detail as { id?: unknown }).id)) return
    const id = (detail as { id: string }).id
    relay(async () => {
      await client.revokeTrustedDevice(id)
      await refresh()
    })
  }
  element.addEventListener('sdk-auth:change-password', onChangePassword)
  element.addEventListener('sdk-auth:begin-totp', onBegin)
  element.addEventListener('sdk-auth:confirm-totp', onConfirm)
  element.addEventListener('sdk-auth:regenerate-recovery-codes', onRegenerate)
  element.addEventListener('sdk-auth:disable-mfa', onDisable)
  element.addEventListener('sdk-auth:revoke-trusted-device', onRevokeDevice)
  void run(element, 'mfa.error.load', refresh)
  return () => {
    element.removeEventListener('sdk-auth:change-password', onChangePassword)
    element.removeEventListener('sdk-auth:begin-totp', onBegin)
    element.removeEventListener('sdk-auth:confirm-totp', onConfirm)
    element.removeEventListener('sdk-auth:regenerate-recovery-codes', onRegenerate)
    element.removeEventListener('sdk-auth:disable-mfa', onDisable)
    element.removeEventListener('sdk-auth:revoke-trusted-device', onRevokeDevice)
    enrollmentId = null
  }
}

/** Everything the Account Center needs; `@sdk-auth/browser` satisfies it. */
/** Client surface the profile screen needs; `@sdk-auth/browser` satisfies it. */
export interface TokenBlindProfileClient {
  accountSecurity(): Promise<{ hasPassword: boolean; mfaEnabled: boolean }>
  session(): Promise<{ authenticated: false } | { authenticated: true; user: { email: string } }>
  /** When present, only what the BFF reports as enabled is shown. */
  capabilities?(): Promise<{ account: Partial<ProfileCapabilities> }>
  requestEmailChange?(newEmail: string, proof: ProfileProof): Promise<void>
  setPassword?(newPassword: string, proof: ProfileProof): Promise<void>
  exportAccountData?(proof: ProfileProof): Promise<Record<string, unknown>>
  deleteAccount?(proof: ProfileProof): Promise<{ deleteAt: string }>
}

export interface ConnectAuthProfileOptions {
  /** Replaces the action failure text, code-specific ones included; unset uses the locale catalog. */
  errorMessage?: string
  /** Receives the export. By default the browser downloads `account-data.json`. */
  onExported?: (data: Record<string, unknown>) => void | Promise<void>
  /** Called after the deletion was scheduled; the BFF already cleared the cookie. */
  onDeleted?: (deleteAt: string) => void | Promise<void>
}

/** Loads the account state and relays profile actions. Returns a disconnect function. */
export function connectAuthProfile(
  element: SdkAuthProfile,
  client: TokenBlindProfileClient,
  options: ConnectAuthProfileOptions = {},
): () => void {
  const errorMessage: Failure = { key: 'profile.error', override: options.errorMessage }
  const offered: ProfileCapabilities = {
    emailChange: client.requestEmailChange !== undefined,
    passwordSet: client.setPassword !== undefined,
    dataExport: client.exportAccountData !== undefined,
    deletion: client.deleteAccount !== undefined,
  }
  const load = async () => {
    const [security, session, capabilities] = await Promise.all([
      client.accountSecurity(),
      client.session(),
      client.capabilities?.(),
    ])
    const enabled = capabilities?.account
    element.capabilities = {
      emailChange: offered.emailChange && (enabled === undefined || enabled.emailChange === true),
      passwordSet: offered.passwordSet && (enabled === undefined || enabled.passwordSet === true),
      dataExport: offered.dataExport && (enabled === undefined || enabled.dataExport === true),
      deletion: offered.deletion && (enabled === undefined || enabled.deletion === true),
    }
    element.hasPassword = security.hasPassword
    element.mfaEnabled = security.mfaEnabled
    element.email = session.authenticated ? session.user.email : ''
  }
  const listen = <T>(name: string, valid: (detail: unknown) => detail is T, act: (detail: T) => Promise<void>) => {
    const listener: EventListener = (event) => {
      if (!(event instanceof CustomEvent) || element.busy) return
      const detail: unknown = event.detail
      if (!valid(detail)) return
      void run(element, errorMessage, () => act(detail))
    }
    element.addEventListener(name, listener)
    return () => element.removeEventListener(name, listener)
  }
  const removers = [
    listen('sdk-auth:request-email-change', isEmailChangeDetail, async (detail) => {
      await client.requestEmailChange!(detail.newEmail, detail.proof)
      element.notice = msg('profile.notice.emailChange', { email: detail.newEmail })
    }),
    listen('sdk-auth:set-password', isSetPasswordDetail, async (detail) => {
      await client.setPassword!(detail.newPassword, detail.proof)
      await load()
      element.notice = msg('profile.notice.passwordSet')
    }),
    listen('sdk-auth:export-data', isProofOnlyDetail, async (detail) => {
      const data = await client.exportAccountData!(detail.proof)
      await (options.onExported ?? downloadJson)(data)
      element.notice = msg('profile.notice.exported')
    }),
    listen('sdk-auth:delete-account', isProofOnlyDetail, async (detail) => {
      const { deleteAt } = await client.deleteAccount!(detail.proof)
      const when = Number.isFinite(Date.parse(deleteAt))
        ? new Date(deleteAt).toLocaleDateString(getSdkAuthLocale(), { dateStyle: 'long' })
        : deleteAt
      element.notice = msg('profile.notice.deleted', { date: when })
      element.capabilities = { emailChange: false, passwordSet: false, dataExport: false, deletion: false }
      await options.onDeleted?.(deleteAt)
    }),
  ]
  void run(element, 'profile.error.load', load)
  return () => {
    for (const remove of removers) remove()
  }
}

function downloadJson(data: Record<string, unknown>): void {
  if (typeof URL.createObjectURL !== 'function') return
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'account-data.json'
  anchor.rel = 'noopener'
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}

function isProfileProof(value: unknown): value is ProfileProof {
  if (value === null || typeof value !== 'object') return false
  const proof = value as { kind?: unknown; password?: unknown; secondFactorMethod?: unknown; secondFactor?: unknown }
  const second = proof.secondFactor === undefined
    ? proof.secondFactorMethod === undefined
    : proof.secondFactorMethod === 'totp' && validCode(proof.secondFactor)
  if (proof.kind === 'recent_sign_in') return proof.password === undefined && second
  return proof.kind === 'password' && validPassword(proof.password) && second
}

function isProofOnlyDetail(value: unknown): value is ProofOnlyDetail {
  return value !== null && typeof value === 'object' && isProfileProof((value as { proof?: unknown }).proof)
}

function isEmailChangeDetail(value: unknown): value is RequestEmailChangeDetail {
  if (!isProofOnlyDetail(value)) return false
  const email = (value as { newEmail?: unknown }).newEmail
  return typeof email === 'string' && email.length >= 3 && email.length <= 320
}

function isSetPasswordDetail(value: unknown): value is SetPasswordDetail {
  return isProofOnlyDetail(value) && validPassword((value as { newPassword?: unknown }).newPassword)
}

export type TokenBlindAccountClient = TokenBlindMfaClient &
  TokenBlindPasskeysClient &
  TokenBlindIdentitiesClient &
  TokenBlindSessionsClient &
  Partial<TokenBlindProfileClient>

export interface ConnectAuthAccountOptions {
  mfa?: ConnectAuthMfaOptions
  passkeys?: ConnectAuthPasskeysOptions
  identities?: ConnectAuthIdentitiesOptions
  sessions?: ConnectAuthSessionsOptions
  profile?: ConnectAuthProfileOptions
  /** Called when this browser's session is gone (password changed, MFA disabled or current session revoked). */
  onSignedOut?: () => void | Promise<void>
}

/**
 * Wires the four account screens inside `sdk-auth-account` to one client.
 *
 * Sections hidden through `element.sections` are not connected. A change in
 * one screen that alters what another shows (MFA toggled, passkey added or
 * removed, identity unlinked) reloads the affected screens, because the
 * "last access method" rule spans all of them. Returns a disconnect function;
 * disconnecting before the first render is safe.
 */
export function connectAuthAccount(
  element: SdkAuthAccount,
  client: TokenBlindAccountClient,
  options: ConnectAuthAccountOptions = {},
): () => void {
  let disconnects: Array<() => void> = []
  let cancelled = false
  const signOut = async () => {
    await options.onSignedOut?.()
  }
  void (async () => {
    await element.updateComplete
    if (cancelled) return
    const { mfa, passkeys, identities, sessions, profile } = element
    const reloadIdentities = () => {
      if (identities) void run(identities, 'identities.error.load', async () => {
        identities.identities = await client.linkedIdentities()
      })
    }
    const reloadPasskeys = () => {
      if (passkeys) void run(passkeys, 'passkeys.error.load', async () => {
        passkeys.passkeys = await client.passkeys()
      })
    }
    if (mfa) {
      disconnects.push(connectAuthMfa(mfa, client, {
        ...options.mfa,
        onChanged: async () => {
          reloadIdentities()
          await options.mfa?.onChanged?.()
        },
        onPasswordChanged: async () => {
          await options.mfa?.onPasswordChanged?.()
          await signOut()
        },
        onMfaDisabled: async () => {
          await options.mfa?.onMfaDisabled?.()
          await signOut()
        },
      }))
    }
    if (passkeys) {
      disconnects.push(connectAuthPasskeys(passkeys, client, {
        ...options.passkeys,
        onChanged: async () => {
          reloadIdentities()
          await options.passkeys?.onChanged?.()
        },
      }))
    }
    if (identities) {
      disconnects.push(connectAuthIdentities(identities, client, {
        ...options.identities,
        onUnlinked: async (identity) => {
          reloadPasskeys()
          await options.identities?.onUnlinked?.(identity)
        },
      }))
    }
    if (profile && client.accountSecurity !== undefined && client.session !== undefined) {
      disconnects.push(connectAuthProfile(profile, client as TokenBlindProfileClient, {
        ...options.profile,
        onDeleted: async (deleteAt) => {
          await options.profile?.onDeleted?.(deleteAt)
          await signOut()
        },
      }))
    }
    if (sessions) {
      disconnects.push(connectAuthSessions(sessions, client, {
        ...options.sessions,
        onSignedOut: async () => {
          await options.sessions?.onSignedOut?.()
          await signOut()
        },
      }))
    }
  })()
  return () => {
    cancelled = true
    for (const disconnect of disconnects) disconnect()
    disconnects = []
  }
}

function isStrongProof(value: unknown): value is StrongMfaProof {
  if (value === null || typeof value !== 'object') return false
  const proof = value as Partial<StrongMfaProof>
  return validPassword(proof.password) && (proof.method === 'totp' || proof.method === 'recovery_code') && validCode(proof.proof)
}

function isChangePasswordDetail(value: unknown): value is ChangePasswordDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<ChangePasswordDetail>
  if (!validPassword(detail.currentPassword) || !validPassword(detail.newPassword)) return false
  if (detail.current === undefined) return true
  const current = detail.current as Partial<NonNullable<ChangePasswordDetail['current']>>
  return (current.method === 'totp' || current.method === 'recovery_code') && validCode(current.proof)
}

function isBeginTotpDetail(value: unknown): value is BeginTotpDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<BeginTotpDetail>
  if (!validPassword(detail.password)) return false
  if (detail.current === undefined) return true
  const current = detail.current as Partial<NonNullable<BeginTotpDetail['current']>>
  return (current.method === 'totp' || current.method === 'recovery_code') && validCode(current.proof)
}

function isConfirmTotpDetail(value: unknown): value is ConfirmTotpDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<ConfirmTotpDetail>
  return validCode(detail.code) && typeof detail.trustCurrentDevice === 'boolean'
}

function isCeremonyCancelled(error: unknown): boolean {
  return (
    error !== null &&
    typeof error === 'object' &&
    (error as { code?: unknown }).code === 'ceremony_cancelled'
  )
}

function validLabel(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 1 && value.length <= 128
}

function isRegisterDetail(value: unknown): value is RegisterPasskeyDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<RegisterPasskeyDetail>
  return validLabel(detail.label) && isProof(detail.proof)
}

function isRevokePasskeyDetail(value: unknown): value is RevokePasskeyDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<RevokePasskeyDetail>
  return validResourceId(detail.id) && isProof(detail.proof)
}

function isRenameDetail(value: unknown): value is RenamePasskeyDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<RenamePasskeyDetail>
  return validResourceId(detail.id) && validLabel(detail.label)
}

const SESSION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu

function isRevokeDetail(value: unknown): value is RevokeSessionDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<RevokeSessionDetail>
  return typeof detail.id === 'string' && SESSION_ID_PATTERN.test(detail.id) && typeof detail.current === 'boolean'
}

function isLastAccessMethod(error: unknown): boolean {
  return (
    error !== null &&
    typeof error === 'object' &&
    (error as { code?: unknown }).code === 'last_access_method'
  )
}

function isUnlinkDetail(value: unknown): value is UnlinkIdentityDetail {
  if (value === null || typeof value !== 'object') return false
  const detail = value as Partial<UnlinkIdentityDetail>
  const identity = detail.identity
  if (
    identity === null ||
    typeof identity !== 'object' ||
    typeof identity.id !== 'string' ||
    typeof identity.issuer !== 'string' ||
    !identity.issuer.startsWith('https://') ||
    identity.issuer.length > 2_048 ||
    typeof identity.subject !== 'string' ||
    identity.subject.length < 1 ||
    identity.subject.length > 255
  ) return false
  return isProof(detail.proof)
}
