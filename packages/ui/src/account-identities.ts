// Single-screen entry: importing it loads only this screen. The element is
// registered once (guarded in its module), also when the app imports another
// entry that shares the same module.
export {
  SdkAuthIdentities,
  type LinkedIdentityView,
  type UnlinkIdentityDetail,
  type UnlinkProof,
} from './auth-identities.js'
export {
  connectAuthIdentities,
  type ConnectAuthIdentitiesOptions,
  type TokenBlindIdentitiesClient,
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
