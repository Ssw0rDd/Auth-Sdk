export { SdkAuthRegister, type RegisterSubmitDetail, type ResendVerificationDetail } from './auth-register'
export { SdkAuthRecovery, type RecoveryRequestDetail, type RecoveryResetDetail } from './auth-recovery'
export {
  connectAuthRecovery,
  connectAuthRegister,
  type ConnectAuthRecoveryOptions,
  type ConnectAuthRegisterOptions,
  type TokenBlindRecoveryClient,
  type TokenBlindRegisterClient,
} from './connect-entry'
export {
  LocaleController,
  errorMessage,
  getSdkAuthLocale,
  msg,
  setSdkAuthLocale,
  type SdkAuthLocale,
  type SdkAuthMessageKey,
  type SdkAuthMessages,
} from './i18n'
