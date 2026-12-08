// The theme is a separate entry (`@sdk-auth/ui/theme.css`) so emitted
// declarations never carry a side-effect CSS import that breaks consumers
// running `tsc` with `skipLibCheck: false`.
export {
  SdkAuthChallenge,
  type ChallengeMethod,
  type SecondFactorSubmitDetail,
} from './auth-challenge.js'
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
  connectAuthChallenge,
  type ConnectAuthChallengeOptions,
  type ConnectAuthLoginOptions,
  type TokenBlindAuthClient,
  type TokenBlindChallengeClient,
  type TokenBlindPasswordProgress,
} from './connect-login.js'
// Every component entry re-exports the same i18n module; bundlers share one
// copy, so `setSdkAuthLocale` from any entry switches all mounted screens.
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
// The post-callback link screen lives in `@sdk-auth/ui/link`; it is only
// reached after an OAuth round trip, so the login path does not ship it.
// The account screens live in `@sdk-auth/ui/identities` so the login flow
// does not ship them.
