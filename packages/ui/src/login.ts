// Single-screen entry: importing it loads only this screen. The element is
// registered once (guarded in its module), also when the app imports another
// entry that shares the same module.
export {
  SdkAuthLogin,
  type AuthProvider,
  type BuiltInAuthProvider,
  type EmailOtpRequestDetail,
  type EmailOtpSubmitDetail,
  type PasswordSubmitDetail,
  type PasskeySubmitDetail,
  type ProviderSubmitDetail,
} from './auth-login.js'
export {
  connectAuthLogin,
  type ConnectAuthLoginOptions,
  type TokenBlindAuthClient,
  type TokenBlindPasswordProgress,
} from './connect-login.js'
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
