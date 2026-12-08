export { SdkAuthRegister, type RegisterSubmitDetail, type ResendVerificationDetail } from './auth-register.js'
export { SdkAuthRecovery, type RecoveryRequestDetail, type RecoveryResetDetail } from './auth-recovery.js'
export {
  connectAuthRecovery,
  connectAuthRegister,
  type ConnectAuthRecoveryOptions,
  type ConnectAuthRegisterOptions,
  type TokenBlindRecoveryClient,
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
