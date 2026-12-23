import type { ReactiveController, ReactiveControllerHost } from 'lit'

import type { ptBRExtra } from './i18n-extra.js'

/**
 * Locales shipped with the package. A host that needs another language picks
 * the closest one (it drives date formatting) and passes every text as
 * overrides to `setSdkAuthLocale`.
 */
export type SdkAuthLocale = 'pt-BR' | 'en'

// Messages are plain strings; parameters use `{name}` placeholders so a host
// can override any text with data (JSON, CMS) instead of code. Interpolated
// values always render as text, never as HTML.
const ptBRBaseMessages = {
  // Shared
  'common.step': 'PROVA / {step}',
  'common.verifiedChannel': 'Canal verificado',
  'common.email': 'E-mail',
  'common.currentPassword': 'Senha atual',
  'common.newPassword': 'Nova senha',
  'common.confirmNewPassword': 'Confirme a nova senha',
  'common.secondFactor.label': 'Código do autenticador ou de recuperação',
  'common.secondFactor.type': 'Tipo do código',
  'common.secondFactor.totp': 'Autenticador',
  'common.secondFactor.recoveryCode': 'Recuperação',
  'common.sessionProof': 'A sessão atual será usada como prova recente.',
  'common.trustDevice': 'Confiar neste dispositivo',
  'common.cancel': 'Cancelar',
  'common.processing': 'Processando…',
  'common.verifying.status': 'Verificando…',
  'common.verifying.button': 'Verificando',
  'common.device.unnamed': 'Dispositivo sem nome',
  'common.device.unnamedInline': 'dispositivo sem nome',
  'common.date.never': 'nunca',
  'common.date.invalid': 'data inválida',
  'common.password.mismatch': 'As senhas não coincidem.',
  'common.password.tooShort': 'Use pelo menos {min} caracteres.',
  'common.useAnotherEmail': 'Usar outro e-mail',
  'common.checkEmail': 'Confira seu e-mail.',

  // <sdk-auth-login>
  'login.heading': 'Entre sem perder o controle.',
  'login.lede': 'Uma identidade. Várias formas de provar que ela é sua. Seus tokens ficam no servidor.',
  'login.securityProperties': 'Propriedades de segurança',
  'login.entry': 'Acessar conta',
  'login.hint.methods': 'Use o método que você reconhece.',
  'login.hint.otp': 'Digite o código enviado ao seu e-mail.',
  'login.provider': 'Continuar com {provider}',
  'login.passkey': 'Entrar com uma passkey',
  'login.separator': 'ou use sua senha',
  'login.email.placeholder': 'voce@exemplo.com…',
  'login.emailOtp.request': 'Receber código neste e-mail',
  'login.password': 'Senha',
  'login.password.placeholder': 'Digite sua senha…',
  'login.password.submit': 'Entrar com senha',
  'login.rememberMe': 'Lembrar este dispositivo',
  'login.otp.sent': 'Enviamos um código de uso único para {email}.',
  'login.otp.code': 'Código de 8 dígitos',
  'login.otp.guidance': 'O código expira rapidamente e só pode ser usado uma vez.',
  'login.otp.submit': 'Entrar com código',
  'login.otp.back': 'Usar outro método',
  'login.register': 'Ainda não tem conta?',
  'login.error': 'Não foi possível entrar. Confira seus dados e tente novamente.',

  // <sdk-auth-challenge>
  'challenge.heading': 'Confirme a segunda prova.',
  'challenge.lede': 'A senha foi aceita. Confirme com o aplicativo autenticador ou um código de recuperação.',
  'challenge.methods': 'Método de verificação',
  'challenge.method.totp': 'Aplicativo autenticador',
  'challenge.method.recoveryCode': 'Código de recuperação',
  'challenge.submit': 'Confirmar prova',
  'challenge.error': 'A prova não foi aceita. Tente novamente.',

  // BFF / client error codes (`errorMessage`). Never more specific than the
  // BFF itself: no text may tell "unknown account" apart from "wrong password".
  'error.generic': 'Algo deu errado. Tente novamente.',
  'error.invalid_request': 'Confira os dados informados. Uma senha nova pode não atender aos requisitos.',
  'error.rate_limited': 'Muitas tentativas em pouco tempo. Aguarde alguns instantes e tente novamente.',
  'error.human_verification_required': 'Conclua a verificação de segurança e tente novamente.',
  'error.password_compromised': 'Essa senha apareceu em vazamentos de dados. Escolha outra.',
  'error.password_change_required':
    'Essa senha foi encontrada em um vazamento de dados conhecido e não pode mais ser usada para entrar. Use o link de redefinição que enviamos ou escolha "Esqueci a senha".',
  'error.password_reset_required':
    'Muitas tentativas com senha errada. Redefina a senha em "Esqueci a senha" para voltar a entrar com ela.',
  'error.password_rejected.too_short': 'A senha é curta demais. Escolha uma mais longa.',
  'error.password_rejected.too_long': 'A senha é longa demais. Escolha uma mais curta.',
  'error.password_rejected.pattern': 'Senha previsível (sequências ou repetições). Escolha outra.',
  'error.password_rejected.too_common': 'Senha comum demais. Prefira uma frase com várias palavras.',
  'error.password_rejected.context': 'A senha lembra seus dados ou o serviço. Escolha outra.',
  'error.temporarily_unavailable': 'O serviço está temporariamente indisponível. Tente de novo em instantes.',
  'error.last_access_method':
    'Esta é a única forma de entrar na conta. Cadastre uma senha ou outra conta antes de desligar.',
  'error.last_realm_owner':
    'Você é a única pessoa que administra este serviço. Passe a função a outra conta antes de excluir a sua.',
  'error.authentication_failed': 'Não foi possível entrar. Confira seus dados e tente novamente.',
  'error.authentication_required': 'Sua sessão terminou. Entre de novo para continuar.',
  'error.ceremony_cancelled': 'O autenticador foi cancelado. Nada foi alterado.',
  'error.passkey_unavailable': 'Passkeys não estão disponíveis neste navegador.',
  'error.provider_unavailable': 'Este provedor não está disponível no momento.',
  'error.network_error': 'Sem conexão com o servidor. Confira sua internet e tente novamente.',
  'error.verification_failed': 'O link ou código não é mais válido. Peça um novo.',
  'error.reset_failed': 'O link não é mais válido. Peça um novo.',
  'error.email_change_failed': 'O link de troca de e-mail não é mais válido. Peça um novo.',
  'error.no_pending_challenge': 'A verificação expirou. Entre de novo.',
  'error.no_pending_flow': 'Esta etapa expirou. Comece de novo.',
  'error.flow_step_conflict': 'Esta etapa já foi concluída ou expirou. Comece de novo.',
}

/** Every text the components and connectors show. Keys are stable across releases. */
export type SdkAuthMessages = { readonly [K in keyof typeof ptBRBaseMessages | keyof typeof ptBRExtra]: string }
export type SdkAuthMessageKey = keyof SdkAuthMessages

type Catalog = Readonly<Record<string, string>>

/** Brazilian Portuguese, the default catalog, for sign-in and the shared texts. */
export const ptBRBase: Catalog = Object.freeze(ptBRBaseMessages)

// English is not in the bundle: it loads on first use, then the pt-BR texts of
// the other screens (see `registerExtraMessages`) join the catalog.
const catalogs: Record<SdkAuthLocale, Record<string, string>> = { 'pt-BR': { ...ptBRBase }, en: {} }
/** Per locale that loads on demand: whether the texts of the other screens came with it. */
const loadedWith: Partial<Record<SdkAuthLocale, boolean>> = {}
const loaders: Partial<Record<SdkAuthLocale, (extra: boolean) => Promise<Catalog>>> = {
  en: async (extra) => {
    const [base, more] = await Promise.all([import('./i18n-en.js'), extra ? import('./i18n-en-extra.js') : undefined])
    return { ...base.enBase, ...more?.enExtra }
  },
}

let currentLocale: SdkAuthLocale = 'pt-BR'
let wanted: SdkAuthLocale = 'pt-BR'
// Overrides of the locale being switched to; they become active with it.
let pendingOverrides: Record<string, string> = {}
let activeOverrides: Record<string, string> = {}
let extraRegistered = false
let active: SdkAuthMessages = ptBRBase as SdkAuthMessages
let version = 0
const listeners = new Set<() => void>()

// pt-BR sits under every locale: a key the loaded catalog lacks (English still
// loading, or failed to load, or without the texts of an extra screen) shows
// in Portuguese instead of nothing.
function publish(): void {
  active = Object.freeze({ ...catalogs['pt-BR'], ...catalogs[currentLocale], ...activeOverrides }) as SdkAuthMessages
  version += 1
  for (const listener of [...listeners]) listener()
}

function apply(): void {
  currentLocale = wanted
  activeOverrides = pendingOverrides
  publish()
}

async function load(locale: SdkAuthLocale): Promise<void> {
  const extra = extraRegistered
  catalogs[locale] = { ...(await loaders[locale]!(extra)) }
  loadedWith[locale] = extra
  // The screens beyond sign-in registered while this was loading.
  if (!extra && extraRegistered) return load(locale)
  if (wanted === locale) apply()
}

const ready = (locale: SdkAuthLocale): boolean =>
  loaders[locale] === undefined || loadedWith[locale] === true || (loadedWith[locale] === false && !extraRegistered)

/** @internal The modules of the screens beyond sign-in call this once on load with their pt-BR texts. */
export function registerExtraMessages(pt: Catalog): void {
  if (extraRegistered) return
  extraRegistered = true
  Object.assign(catalogs['pt-BR'], pt)
  publish()
  // The locale on screen keeps its own texts; the new keys fall back to pt-BR
  // until the catalog that carries them arrives. A failed load changes nothing.
  if (loadedWith[wanted] === false) load(wanted).catch(() => {})
}

/**
 * Switches every SDK-Auth component to `locale`. Mounted components re-render
 * right away. `overrides` replace individual texts of that locale (keys that
 * are not shaped like a message key and non-string values are ignored; an
 * unknown key of that shape is kept but no component reads it); a later call
 * without overrides drops them. Messages a connector received through its options still win.
 * `pt-BR` applies at once. `en` applies when its catalog has loaded (the first
 * time only): the returned promise settles then and the components keep their
 * texts until then. The promise rejects when the catalog chunk fails to load
 * (offline, 404 after a deploy, CSP); the texts stay as they were, with pt-BR
 * under any missing key, and a later call tries again. Await it or add a
 * `.catch`.
 */
export function setSdkAuthLocale(locale: SdkAuthLocale, texts?: Partial<SdkAuthMessages>): Promise<void> {
  if (!Object.hasOwn(catalogs, locale)) throw new TypeError('unsupported SDK-Auth locale')
  const next: Record<string, string> = {}
  if (texts !== undefined && texts !== null) {
    for (const [key, value] of Object.entries(texts)) {
      if (/^[a-z][A-Za-z]*\.[A-Za-z0-9_.]+$/u.test(key) && typeof value === 'string') next[key] = value
    }
  }
  pendingOverrides = next
  wanted = locale
  if (ready(locale)) {
    apply()
    return Promise.resolve()
  }
  return load(locale)
}

/** The locale components currently render in. Defaults to `pt-BR`. */
export function getSdkAuthLocale(): SdkAuthLocale {
  return currentLocale
}

// Never undefined: a key no catalog has yet (a screen whose module has not
// registered its texts) reads as an empty text.
const lookup = (key: SdkAuthMessageKey): string => (active as Readonly<Record<string, string | undefined>>)[key] ?? ''

const PLACEHOLDER = /\{([A-Za-z][A-Za-z0-9_]*)\}/gu

/** Text for `key` in the current locale, with `{name}` placeholders filled from `params`. */
export function msg(key: SdkAuthMessageKey, params?: Readonly<Record<string, string | number>>): string {
  const text = lookup(key)
  if (params === undefined) return text
  return text.replace(PLACEHOLDER, (match, name: string) =>
    Object.hasOwn(params, name) ? String(params[name]) : match,
  )
}

/**
 * Like `msg`, but keeps parameters as values so a template can slot markup
 * (for example `<strong>`) into a placeholder. Text parts stay plain text.
 */
export function msgParts(key: SdkAuthMessageKey, params: Readonly<Record<string, unknown>>): unknown[] {
  const text = lookup(key)
  const parts: unknown[] = []
  let last = 0
  for (const match of text.matchAll(PLACEHOLDER)) {
    const name = match[1]!
    if (!Object.hasOwn(params, name)) continue
    if (match.index > last) parts.push(text.slice(last, match.index))
    parts.push(params[name])
    last = match.index + match[0].length
  }
  if (last < text.length) parts.push(text.slice(last))
  return parts
}

/**
 * Friendly text for a BFF or client error code in the current locale, with a
 * generic fallback for unknown codes. It never echoes the code or any detail
 * the server did not mean to show.
 */
export function errorMessage(code: string): string {
  const key = `error.${code}`
  return Object.hasOwn(ptBRBase, key) ? msg(key as SdkAuthMessageKey) : msg('error.generic')
}

/** Date in the current locale; `never` for an absent value. */
export function formatDate(value: string | null | undefined, dateStyle: 'medium' | 'long' = 'medium'): string {
  if (!value) return msg('common.date.never')
  const parsed = Date.parse(value)
  if (!Number.isFinite(parsed)) return msg('common.date.invalid')
  return new Date(parsed).toLocaleDateString(currentLocale, { dateStyle })
}

/** Date and time in the current locale. */
export function formatDateTime(value: string): string {
  const parsed = Date.parse(value)
  if (!Number.isFinite(parsed)) return msg('common.date.invalid')
  return new Date(parsed).toLocaleString(currentLocale, { dateStyle: 'medium', timeStyle: 'short' })
}

/**
 * Re-renders its host when the locale changes. Every component adds one in
 * its constructor; a component that was disconnected during a change catches
 * up when it is connected again.
 */
export class LocaleController implements ReactiveController {
  readonly #host: ReactiveControllerHost
  readonly #bindings: Array<{ property: string; key: SdkAuthMessageKey; applied: string }> = []
  readonly #listener = () => this.#refresh()
  #version = version

  constructor(host: ReactiveControllerHost) {
    this.#host = host
    host.addController(this)
  }

  /**
   * Returns the text for `key` as the default of a string property and keeps
   * that property in sync with the locale while it still holds the default.
   * A value the host set is never replaced.
   */
  bind(property: string, key: SdkAuthMessageKey): string {
    const text = msg(key)
    this.#bindings.push({ property, key, applied: text })
    return text
  }

  hostConnected(): void {
    listeners.add(this.#listener)
    if (this.#version !== version) this.#refresh()
  }

  hostDisconnected(): void {
    listeners.delete(this.#listener)
  }

  #refresh(): void {
    this.#version = version
    const host = this.#host as unknown as Record<string, unknown>
    for (const binding of this.#bindings) {
      if (host[binding.property] !== binding.applied) continue
      const next = msg(binding.key)
      binding.applied = next
      host[binding.property] = next
    }
    this.#host.requestUpdate()
  }
}
