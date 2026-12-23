// Single-screen entry: importing it loads only this screen. The element is
// registered once (guarded in its module), also when the app imports another
// entry that shares the same module.
export {
  SdkAuthPasskeys,
  type PasskeyProof,
  type PasskeyView,
  type RegisterPasskeyDetail,
  type RenamePasskeyDetail,
  type RevokePasskeyDetail,
} from './auth-passkeys.js'
export {
  connectAuthPasskeys,
  type ConnectAuthPasskeysOptions,
  type TokenBlindPasskeysClient,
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
