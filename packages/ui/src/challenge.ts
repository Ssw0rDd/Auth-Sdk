// Single-screen entry: importing it loads only this screen. The element is
// registered once (guarded in its module), also when the app imports another
// entry that shares the same module.
export {
  SdkAuthChallenge,
  type ChallengeMethod,
  type SecondFactorSubmitDetail,
} from './auth-challenge.js'
export {
  connectAuthChallenge,
  type ConnectAuthChallengeOptions,
  type TokenBlindChallengeClient,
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
