// Single-screen entry: importing it loads only this screen. The element is
// registered once (guarded in its module), also when the app imports another
// entry that shares the same module.
export {
  SdkAuthProfile,
  type ProfileCapabilities,
  type ProfileProof,
  type ProofOnlyDetail,
  type RequestEmailChangeDetail,
  type SetPasswordDetail,
} from './auth-profile.js'
export {
  connectAuthProfile,
  type ConnectAuthProfileOptions,
  type TokenBlindProfileClient,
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
