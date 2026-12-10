// Single-screen entry: importing it loads only this screen. The element is
// registered once (guarded in its module), also when the app imports another
// entry that shares the same module.
export { SdkAuthRegister, type RegisterSubmitDetail, type ResendVerificationDetail } from './auth-register.js'
export {
  connectAuthRegister,
  type ConnectAuthRegisterOptions,
  type TokenBlindRegisterClient,
} from './connect-entry.js'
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
