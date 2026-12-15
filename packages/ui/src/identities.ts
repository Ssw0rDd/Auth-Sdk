export {
  SdkAuthIdentities,
  type LinkedIdentityView,
  type UnlinkIdentityDetail,
  type UnlinkProof,
} from './auth-identities.js'
export {
  SdkAuthSessions,
  type AccountSessionView,
  type RevokeSessionDetail,
} from './auth-sessions.js'
export {
  SdkAuthPasskeys,
  type PasskeyProof,
  type PasskeyView,
  type RegisterPasskeyDetail,
  type RenamePasskeyDetail,
  type RevokePasskeyDetail,
} from './auth-passkeys.js'
export {
  SdkAuthMfa,
  type BeginTotpDetail,
  type ChangePasswordDetail,
  type ConfirmTotpDetail,
  type StrongMfaProof,
  type TotpEnrollmentView,
  type TrustedDeviceView,
} from './auth-mfa.js'
export {
  SdkAuthProfile,
  type ProfileCapabilities,
  type ProfileProof,
  type ProofOnlyDetail,
  type RequestEmailChangeDetail,
  type SetPasswordDetail,
} from './auth-profile.js'
export { SdkAuthAccount, type AccountSection } from './auth-account.js'
export {
  connectAuthAccount,
  connectAuthIdentities,
  connectAuthMfa,
  connectAuthPasskeys,
  connectAuthProfile,
  connectAuthSessions,
  type ConnectAuthAccountOptions,
  type TokenBlindAccountClient,
  type ConnectAuthIdentitiesOptions,
  type ConnectAuthMfaOptions,
  type ConnectAuthPasskeysOptions,
  type ConnectAuthProfileOptions,
  type ConnectAuthSessionsOptions,
  type TokenBlindIdentitiesClient,
  type TokenBlindMfaClient,
  type TokenBlindPasskeysClient,
  type TokenBlindProfileClient,
  type TokenBlindSessionsClient,
} from './connect-account.js'
export {
  LocaleController,
  errorMessage,
  getSdkAuthLocale,
  msg,
  setSdkAuthLocale,
  type SdkAuthLocale,
  type SdkAuthMessageKey,
  type SdkAuthMessages,
} from './i18n.js'
