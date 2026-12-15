// Single-screen entry: importing it loads only this screen. The element is
// registered once (guarded in its module), also when the app imports another
// entry that shares the same module.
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
  connectAuthMfa,
  type ConnectAuthMfaOptions,
  type TokenBlindMfaClient,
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
