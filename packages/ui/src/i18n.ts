import type { ReactiveController, ReactiveControllerHost } from 'lit'

/**
 * Locales shipped with the package. A host that needs another language picks
 * the closest one (it drives date formatting) and passes every text as
 * overrides to `setSdkAuthLocale`.
 */
export type SdkAuthLocale = 'pt-BR' | 'en'

// Messages are plain strings; parameters use `{name}` placeholders so a host
// can override any text with data (JSON, CMS) instead of code. Interpolated
// values always render as text, never as HTML.
const ptBRMessages = {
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

  // <sdk-auth-link>
  'link.index': 'CONTA EXISTENTE',
  'link.heading': 'Já existe uma conta com este e-mail.',
  'link.lede':
    'Para ligar {provider} a essa conta, confirme que ela é sua. Nada é ligado sem essa prova; o e-mail igual não basta.',
  'link.providerFallback': 'o provedor',
  'link.signInFirst': 'Entre com a senha da conta existente primeiro.',
  'link.busy.status': 'Ligando…',
  'link.busy.button': 'Ligando',
  'link.submit': 'Ligar {provider}',
  'link.decline': 'Não ligar agora',
  'link.error': 'A prova não foi aceita. Tente novamente.',
  'link.error.cancel': 'Não foi possível cancelar. Tente novamente.',
  'link.error.session': 'Não foi possível verificar a sessão.',

  // <sdk-auth-register>
  'register.index': 'CADASTRO',
  'register.heading': 'Crie sua conta.',
  'register.lede': 'Você confirma o e-mail antes de entrar. Prefere uma conta social? Use os botões de login.',
  'register.password': 'Senha',
  'register.password.hint': 'Pelo menos {min} caracteres.',
  'register.confirmPassword': 'Confirme a senha',
  'register.busy.status': 'Criando…',
  'register.busy.button': 'Criando',
  'register.submit': 'Criar conta',
  'register.sent.lede':
    'Se {email} puder receber mensagens, um link de confirmação chegou lá. Ele vale por tempo limitado.',
  'register.resend.status': 'Reenviando…',
  'register.resend.busy': 'Reenviando',
  'register.resend': 'Reenviar link',
  'register.error': 'Não foi possível criar a conta. Tente novamente.',
  'register.error.resend': 'Não foi possível reenviar. Tente de novo em instantes.',

  // <sdk-auth-recovery>
  'recovery.index': 'RECUPERAÇÃO',
  'recovery.request.heading': 'Esqueceu a senha?',
  'recovery.request.lede': 'Informe o e-mail da conta. Se ele existir, enviamos um link para redefinir a senha.',
  'recovery.request.busy': 'Enviando',
  'recovery.request.submit': 'Enviar link',
  'recovery.sent.lede':
    'Se {email} estiver cadastrado, o link de redefinição chegou lá e vale por tempo limitado.',
  'recovery.reset.heading': 'Defina a nova senha.',
  'recovery.reset.lede': 'Todas as sessões atuais serão encerradas.',
  'recovery.reset.busy': 'Salvando',
  'recovery.reset.submit': 'Salvar nova senha',
  'recovery.done.heading': 'Senha redefinida.',
  'recovery.done.lede': 'Entre de novo com a senha nova.',
  'recovery.error': 'O link não é mais válido. Peça um novo.',
  'recovery.error.request': 'Não foi possível enviar. Tente de novo em instantes.',

  // <sdk-auth-account>
  'account.heading': 'Sua conta',
  'account.lede': 'Formas de entrar, dispositivos e contas ligadas. Mudanças sensíveis pedem uma prova recente.',
  'account.nav': 'Seções da conta',
  'account.section.mfa': 'Segundo fator',
  'account.section.passkeys': 'Passkeys',
  'account.section.identities': 'Contas ligadas',
  'account.section.sessions': 'Sessões',
  'account.section.profile': 'Endereço e dados',

  // <sdk-auth-identities>
  'identities.index': 'CONTA / IDENTIDADES',
  'identities.heading': 'Contas ligadas',
  'identities.lede':
    'Cada identidade abaixo pode entrar nesta conta. Desligar exige uma prova recente e não remove o último meio de acesso.',
  'identities.empty': 'Nenhuma conta externa ligada.',
  'identities.dates': 'Ligada em {createdAt} · Último uso: {lastUsedAt}',
  'identities.unlink': 'Desligar',
  'identities.form.heading': 'Desligar {provider}',
  'identities.busy.status': 'Desligando…',
  'identities.busy.button': 'Desligando',
  'identities.submit': 'Confirmar e desligar',
  'identities.error': 'Não foi possível desligar esta conta. Tente novamente.',
  'identities.error.load': 'Não foi possível carregar as contas ligadas.',

  // <sdk-auth-sessions>
  'sessions.index': 'CONTA / SESSÕES',
  'sessions.heading': 'Sessões ativas',
  'sessions.lede': 'Encerre dispositivos que você não reconhece. Encerrar esta sessão faz você sair aqui.',
  'sessions.loading': 'Carregando…',
  'sessions.empty': 'Nenhuma sessão listada.',
  'sessions.current': 'esta sessão',
  'sessions.dates': 'Último acesso {lastSeenAt} · Expira {expiresAt}',
  'sessions.signOut': 'Sair',
  'sessions.signOut.label': 'Sair deste dispositivo',
  'sessions.revoke': 'Encerrar',
  'sessions.revoke.label': 'Encerrar {device}',
  'sessions.loadMore': 'Carregar mais',
  'sessions.revokeOthers': 'Sair dos outros dispositivos',
  'sessions.logoutEverywhere': 'Sair de todos os dispositivos',
  'sessions.refreshing': 'Atualizando…',
  'sessions.error': 'Não foi possível encerrar a sessão. Tente novamente.',
  'sessions.error.load': 'Não foi possível carregar as sessões.',
  'sessions.error.loadMore': 'Não foi possível carregar mais sessões.',

  // <sdk-auth-passkeys>
  'passkeys.index': 'CONTA / PASSKEYS',
  'passkeys.heading': 'Passkeys',
  'passkeys.lede': 'Passkeys entram sem senha e resistem a phishing. Adicionar ou remover exige uma prova recente.',
  'passkeys.empty': 'Nenhuma passkey cadastrada.',
  'passkeys.synced': 'sincronizada',
  'passkeys.dates': 'Criada em {createdAt} · Último uso: {lastUsedAt}',
  'passkeys.unnamed': 'passkey',
  'passkeys.rename': 'Renomear',
  'passkeys.rename.label': 'Renomear {label}',
  'passkeys.remove': 'Remover',
  'passkeys.remove.label': 'Remover {label}',
  'passkeys.add': 'Adicionar passkey',
  'passkeys.limit': 'Limite de {max} passkeys',
  'passkeys.name': 'Nome da passkey',
  'passkeys.register.busy': 'Aguardando o autenticador',
  'passkeys.register.submit': 'Continuar no autenticador',
  'passkeys.remove.busy': 'Removendo',
  'passkeys.remove.submit': 'Confirmar e remover',
  'passkeys.rename.busy': 'Salvando',
  'passkeys.rename.submit': 'Salvar nome',
  'passkeys.error': 'A operação não foi aceita. Tente novamente.',
  'passkeys.error.load': 'Não foi possível carregar as passkeys.',

  // <sdk-auth-mfa>
  'mfa.index': 'CONTA / SEGUNDO FATOR',
  'mfa.heading': 'Segundo fator',
  'mfa.lede.enabled': 'O aplicativo autenticador está ativo. Toda mudança exige senha e um código atual.',
  'mfa.lede.disabled': 'Adicione um aplicativo autenticador para exigir uma segunda prova no login.',
  'mfa.actions': 'Ações de senha e segundo fator',
  'mfa.action.changePassword': 'Trocar senha',
  'mfa.action.replace': 'Trocar aplicativo',
  'mfa.action.regenerate': 'Novos códigos',
  'mfa.action.disable': 'Desativar',
  'mfa.action.enable': 'Ativar',
  'mfa.password.heading': 'Trocar senha',
  'mfa.password.notice': 'Todas as sessões são encerradas, inclusive esta. Entre de novo com a senha nova.',
  'mfa.password.busy': 'Trocando',
  'mfa.password.submit': 'Trocar senha e sair',
  'mfa.password.mismatch': 'As senhas novas não coincidem.',
  'mfa.begin.heading': 'Ativar aplicativo autenticador',
  'mfa.replace.heading': 'Trocar aplicativo autenticador',
  'mfa.begin.busy': 'Gerando',
  'mfa.begin.submit': 'Gerar chave',
  'mfa.confirm.heading': 'Confirme o aplicativo',
  'mfa.confirm.notice':
    'Escaneie o QR code gerado pelo host ou digite a chave. Ela some ao sair desta tela e expira em {expiresAt}.',
  'mfa.confirm.secret': 'Chave do autenticador',
  'mfa.confirm.code': 'Código de seis dígitos',
  'mfa.confirm.busy': 'Confirmando',
  'mfa.confirm.submit': 'Confirmar e ativar',
  'mfa.codes.heading': 'Códigos de recuperação',
  'mfa.codes.notice': 'Guarde estes códigos agora. Eles aparecem uma única vez e cada um vale uma entrada.',
  'mfa.codes.done': 'Já guardei os códigos',
  'mfa.regenerate.heading': 'Gerar novos códigos de recuperação',
  'mfa.regenerate.notice': 'Os códigos antigos deixam de valer.',
  'mfa.regenerate.submit': 'Gerar códigos',
  'mfa.disable.heading': 'Desativar o segundo fator',
  'mfa.disable.notice': 'Senha sozinha voltará a bastar para entrar. Dispositivos confiáveis são revogados.',
  'mfa.disable.submit': 'Desativar',
  'mfa.busy': 'Processando',
  'mfa.devices.heading': 'Dispositivos confiáveis',
  'mfa.devices.empty': 'Nenhum dispositivo confiável.',
  'mfa.devices.dates': 'Último uso: {lastUsedAt} · Expira {expiresAt}',
  'mfa.devices.revoke': 'Revogar',
  'mfa.devices.revoke.label': 'Revogar {device}',
  'mfa.error': 'A prova não foi aceita. Tente novamente.',
  'mfa.error.load': 'Não foi possível carregar o estado do segundo fator.',

  // <sdk-auth-profile>
  'profile.index': 'CONTA / DADOS',
  'profile.heading': 'Endereço e dados',
  'profile.account': 'Conta: {email}',
  'profile.proof.noPassword':
    'Sua conta não tem senha: vale o login feito há poucos minutos. Se faz mais tempo, entre de novo.',
  'profile.proof.code': 'Código do autenticador',
  'profile.proof.missing': 'Informe a senha atual.',
  'profile.proof.missingWithCode': 'Informe a senha e o código do autenticador.',
  'profile.email.heading': 'Trocar e-mail',
  'profile.email.hint': 'Enviamos um link ao endereço novo. O endereço atual recebe um link para desfazer.',
  'profile.email.label': 'Novo e-mail',
  'profile.email.submit': 'Enviar link',
  'profile.password.heading': 'Criar senha',
  'profile.password.hint': 'Com uma senha você também entra sem o provedor ou o código por e-mail.',
  'profile.password.submit': 'Criar senha',
  'profile.export.heading': 'Baixar meus dados',
  'profile.export.hint':
    'Um arquivo JSON com a conta, sessões, dispositivos, contas ligadas, passkeys e eventos de segurança. Nenhum segredo vai nele.',
  'profile.export.submit': 'Baixar',
  'profile.delete.heading': 'Excluir conta',
  'profile.delete.hint':
    'A conta é desativada agora e todas as sessões terminam. Ela é apagada de vez depois do prazo; até lá, o link enviado ao seu e-mail desfaz o pedido.',
  'profile.delete.confirm': 'Entendo que vou sair de todos os dispositivos.',
  'profile.delete.submit': 'Excluir conta',
  'profile.busy': 'Aguarde…',
  'profile.notice.emailChange': 'Se o endereço puder ser usado, enviamos um link para {email}.',
  'profile.notice.passwordSet': 'Senha criada.',
  'profile.notice.exported': 'Arquivo pronto.',
  'profile.notice.deleted': 'Conta desativada. Ela será apagada em {date}; o link no seu e-mail desfaz o pedido.',
  'profile.error': 'Não foi possível concluir. Confira os dados e tente novamente.',
  'profile.error.load': 'Não foi possível carregar os dados da conta.',

  // BFF / client error codes (`errorMessage`). Never more specific than the
  // BFF itself: no text may tell "unknown account" apart from "wrong password".
  'error.generic': 'Algo deu errado. Tente novamente.',
  'error.invalid_request': 'Confira os dados informados. Uma senha nova pode não atender aos requisitos.',
  'error.rate_limited': 'Muitas tentativas em pouco tempo. Aguarde alguns instantes e tente novamente.',
  'error.human_verification_required': 'Conclua a verificação de segurança e tente novamente.',
  'error.password_compromised': 'Essa senha apareceu em vazamentos de dados. Escolha outra.',
  'error.password_rejected.too_short': 'A senha é curta demais. Escolha uma mais longa.',
  'error.password_rejected.too_long': 'A senha é longa demais. Escolha uma mais curta.',
  'error.password_rejected.pattern': 'Senha previsível (sequências ou repetições). Escolha outra.',
  'error.password_rejected.too_common': 'Senha comum demais. Prefira uma frase com várias palavras.',
  'error.password_rejected.context': 'A senha lembra seus dados ou o serviço. Escolha outra.',
  'error.temporarily_unavailable': 'O serviço está temporariamente indisponível. Tente de novo em instantes.',
  'error.last_access_method':
    'Esta é a única forma de entrar na conta. Cadastre uma senha ou outra conta antes de desligar.',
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
export type SdkAuthMessages = { readonly [K in keyof typeof ptBRMessages]: string }
export type SdkAuthMessageKey = keyof SdkAuthMessages

/** Brazilian Portuguese, the default catalog. */
export const ptBR: SdkAuthMessages = Object.freeze(ptBRMessages)

/** English catalog. */
export const en: SdkAuthMessages = Object.freeze({
  'common.step': 'PROOF / {step}',
  'common.verifiedChannel': 'Verified channel',
  'common.email': 'Email',
  'common.currentPassword': 'Current password',
  'common.newPassword': 'New password',
  'common.confirmNewPassword': 'Confirm the new password',
  'common.secondFactor.label': 'Authenticator or recovery code',
  'common.secondFactor.type': 'Code type',
  'common.secondFactor.totp': 'Authenticator',
  'common.secondFactor.recoveryCode': 'Recovery',
  'common.sessionProof': 'Your current session will be used as recent proof.',
  'common.trustDevice': 'Trust this device',
  'common.cancel': 'Cancel',
  'common.processing': 'Processing…',
  'common.verifying.status': 'Verifying…',
  'common.verifying.button': 'Verifying',
  'common.device.unnamed': 'Unnamed device',
  'common.device.unnamedInline': 'unnamed device',
  'common.date.never': 'never',
  'common.date.invalid': 'invalid date',
  'common.password.mismatch': 'The passwords do not match.',
  'common.password.tooShort': 'Use at least {min} characters.',
  'common.useAnotherEmail': 'Use another email',
  'common.checkEmail': 'Check your email.',

  'login.heading': 'Sign in without losing control.',
  'login.lede': 'One identity. Several ways to prove it is yours. Your tokens stay on the server.',
  'login.securityProperties': 'Security properties',
  'login.entry': 'Sign in',
  'login.hint.methods': 'Use the method you recognize.',
  'login.hint.otp': 'Enter the code sent to your email.',
  'login.provider': 'Continue with {provider}',
  'login.passkey': 'Sign in with a passkey',
  'login.separator': 'or use your password',
  'login.email.placeholder': 'you@example.com…',
  'login.emailOtp.request': 'Email me a code',
  'login.password': 'Password',
  'login.password.placeholder': 'Enter your password…',
  'login.password.submit': 'Sign in with password',
  'login.rememberMe': 'Remember this device',
  'login.otp.sent': 'We sent a one-time code to {email}.',
  'login.otp.code': '8-digit code',
  'login.otp.guidance': 'The code expires quickly and can only be used once.',
  'login.otp.submit': 'Sign in with code',
  'login.otp.back': 'Use another method',
  'login.register': "Don't have an account yet?",
  'login.error': 'We could not sign you in. Check your details and try again.',

  'challenge.heading': 'Confirm the second proof.',
  'challenge.lede': 'Your password was accepted. Confirm with your authenticator app or a recovery code.',
  'challenge.methods': 'Verification method',
  'challenge.method.totp': 'Authenticator app',
  'challenge.method.recoveryCode': 'Recovery code',
  'challenge.submit': 'Confirm proof',
  'challenge.error': 'The proof was not accepted. Try again.',

  'link.index': 'EXISTING ACCOUNT',
  'link.heading': 'An account with this email already exists.',
  'link.lede':
    'To link {provider} to that account, confirm it is yours. Nothing is linked without this proof; a matching email is not enough.',
  'link.providerFallback': 'the provider',
  'link.signInFirst': 'Sign in with the existing account’s password first.',
  'link.busy.status': 'Linking…',
  'link.busy.button': 'Linking',
  'link.submit': 'Link {provider}',
  'link.decline': 'Not now',
  'link.error': 'The proof was not accepted. Try again.',
  'link.error.cancel': 'We could not cancel. Try again.',
  'link.error.session': 'We could not check your session.',

  'register.index': 'SIGN UP',
  'register.heading': 'Create your account.',
  'register.lede': 'You confirm your email before signing in. Prefer a social account? Use the sign-in buttons.',
  'register.password': 'Password',
  'register.password.hint': 'At least {min} characters.',
  'register.confirmPassword': 'Confirm the password',
  'register.busy.status': 'Creating…',
  'register.busy.button': 'Creating',
  'register.submit': 'Create account',
  'register.sent.lede': 'If {email} can receive messages, a confirmation link is waiting there. It is valid for a limited time.',
  'register.resend.status': 'Resending…',
  'register.resend.busy': 'Resending',
  'register.resend': 'Resend link',
  'register.error': 'We could not create the account. Try again.',
  'register.error.resend': 'We could not resend. Try again in a moment.',

  'recovery.index': 'RECOVERY',
  'recovery.request.heading': 'Forgot your password?',
  'recovery.request.lede': 'Enter the account email. If it exists, we will send a link to reset the password.',
  'recovery.request.busy': 'Sending',
  'recovery.request.submit': 'Send link',
  'recovery.sent.lede': 'If {email} is registered, the reset link is waiting there and is valid for a limited time.',
  'recovery.reset.heading': 'Set a new password.',
  'recovery.reset.lede': 'All current sessions will be signed out.',
  'recovery.reset.busy': 'Saving',
  'recovery.reset.submit': 'Save new password',
  'recovery.done.heading': 'Password reset.',
  'recovery.done.lede': 'Sign in again with the new password.',
  'recovery.error': 'This link is no longer valid. Request a new one.',
  'recovery.error.request': 'We could not send it. Try again in a moment.',

  'account.heading': 'Your account',
  'account.lede': 'Sign-in methods, devices and linked accounts. Sensitive changes ask for recent proof.',
  'account.nav': 'Account sections',
  'account.section.mfa': 'Second factor',
  'account.section.passkeys': 'Passkeys',
  'account.section.identities': 'Linked accounts',
  'account.section.sessions': 'Sessions',
  'account.section.profile': 'Address and data',

  'identities.index': 'ACCOUNT / IDENTITIES',
  'identities.heading': 'Linked accounts',
  'identities.lede':
    'Each identity below can sign in to this account. Unlinking requires recent proof and never removes the last way in.',
  'identities.empty': 'No external accounts linked.',
  'identities.dates': 'Linked on {createdAt} · Last used: {lastUsedAt}',
  'identities.unlink': 'Unlink',
  'identities.form.heading': 'Unlink {provider}',
  'identities.busy.status': 'Unlinking…',
  'identities.busy.button': 'Unlinking',
  'identities.submit': 'Confirm and unlink',
  'identities.error': 'We could not unlink this account. Try again.',
  'identities.error.load': 'We could not load the linked accounts.',

  'sessions.index': 'ACCOUNT / SESSIONS',
  'sessions.heading': 'Active sessions',
  'sessions.lede': 'Sign out devices you do not recognize. Ending this session signs you out here.',
  'sessions.loading': 'Loading…',
  'sessions.empty': 'No sessions listed.',
  'sessions.current': 'this session',
  'sessions.dates': 'Last active {lastSeenAt} · Expires {expiresAt}',
  'sessions.signOut': 'Sign out',
  'sessions.signOut.label': 'Sign out of this device',
  'sessions.revoke': 'End',
  'sessions.revoke.label': 'End {device}',
  'sessions.loadMore': 'Load more',
  'sessions.revokeOthers': 'Sign out of other devices',
  'sessions.logoutEverywhere': 'Sign out of all devices',
  'sessions.refreshing': 'Updating…',
  'sessions.error': 'We could not end the session. Try again.',
  'sessions.error.load': 'We could not load the sessions.',
  'sessions.error.loadMore': 'We could not load more sessions.',

  'passkeys.index': 'ACCOUNT / PASSKEYS',
  'passkeys.heading': 'Passkeys',
  'passkeys.lede': 'Passkeys sign you in without a password and resist phishing. Adding or removing one requires recent proof.',
  'passkeys.empty': 'No passkeys registered.',
  'passkeys.synced': 'synced',
  'passkeys.dates': 'Created on {createdAt} · Last used: {lastUsedAt}',
  'passkeys.unnamed': 'passkey',
  'passkeys.rename': 'Rename',
  'passkeys.rename.label': 'Rename {label}',
  'passkeys.remove': 'Remove',
  'passkeys.remove.label': 'Remove {label}',
  'passkeys.add': 'Add passkey',
  'passkeys.limit': 'Passkey limit reached ({max})',
  'passkeys.name': 'Passkey name',
  'passkeys.register.busy': 'Waiting for the authenticator',
  'passkeys.register.submit': 'Continue on the authenticator',
  'passkeys.remove.busy': 'Removing',
  'passkeys.remove.submit': 'Confirm and remove',
  'passkeys.rename.busy': 'Saving',
  'passkeys.rename.submit': 'Save name',
  'passkeys.error': 'The operation was not accepted. Try again.',
  'passkeys.error.load': 'We could not load the passkeys.',

  'mfa.index': 'ACCOUNT / SECOND FACTOR',
  'mfa.heading': 'Second factor',
  'mfa.lede.enabled': 'The authenticator app is active. Every change requires your password and a current code.',
  'mfa.lede.disabled': 'Add an authenticator app to require a second proof at sign-in.',
  'mfa.actions': 'Password and second factor actions',
  'mfa.action.changePassword': 'Change password',
  'mfa.action.replace': 'Replace app',
  'mfa.action.regenerate': 'New codes',
  'mfa.action.disable': 'Turn off',
  'mfa.action.enable': 'Turn on',
  'mfa.password.heading': 'Change password',
  'mfa.password.notice': 'Every session ends, this one included. Sign in again with the new password.',
  'mfa.password.busy': 'Changing',
  'mfa.password.submit': 'Change password and sign out',
  'mfa.password.mismatch': 'The new passwords do not match.',
  'mfa.begin.heading': 'Turn on authenticator app',
  'mfa.replace.heading': 'Replace authenticator app',
  'mfa.begin.busy': 'Generating',
  'mfa.begin.submit': 'Generate key',
  'mfa.confirm.heading': 'Confirm the app',
  'mfa.confirm.notice':
    'Scan the QR code provided by the host or type the key. It disappears when you leave this screen and expires on {expiresAt}.',
  'mfa.confirm.secret': 'Authenticator key',
  'mfa.confirm.code': 'Six-digit code',
  'mfa.confirm.busy': 'Confirming',
  'mfa.confirm.submit': 'Confirm and turn on',
  'mfa.codes.heading': 'Recovery codes',
  'mfa.codes.notice': 'Save these codes now. They are shown only once and each one works for a single sign-in.',
  'mfa.codes.done': 'I saved the codes',
  'mfa.regenerate.heading': 'Generate new recovery codes',
  'mfa.regenerate.notice': 'The old codes stop working.',
  'mfa.regenerate.submit': 'Generate codes',
  'mfa.disable.heading': 'Turn off the second factor',
  'mfa.disable.notice': 'Your password alone will be enough to sign in again. Trusted devices are revoked.',
  'mfa.disable.submit': 'Turn off',
  'mfa.busy': 'Processing',
  'mfa.devices.heading': 'Trusted devices',
  'mfa.devices.empty': 'No trusted devices.',
  'mfa.devices.dates': 'Last used: {lastUsedAt} · Expires {expiresAt}',
  'mfa.devices.revoke': 'Revoke',
  'mfa.devices.revoke.label': 'Revoke {device}',
  'mfa.error': 'The proof was not accepted. Try again.',
  'mfa.error.load': 'We could not load the second factor status.',

  'profile.index': 'ACCOUNT / DATA',
  'profile.heading': 'Address and data',
  'profile.account': 'Account: {email}',
  'profile.proof.noPassword':
    'Your account has no password: a sign-in from the last few minutes counts. If it was longer ago, sign in again.',
  'profile.proof.code': 'Authenticator code',
  'profile.proof.missing': 'Enter your current password.',
  'profile.proof.missingWithCode': 'Enter your password and the authenticator code.',
  'profile.email.heading': 'Change email',
  'profile.email.hint': 'We send a link to the new address. The current address gets a link to undo it.',
  'profile.email.label': 'New email',
  'profile.email.submit': 'Send link',
  'profile.password.heading': 'Create password',
  'profile.password.hint': 'With a password you can also sign in without the provider or the email code.',
  'profile.password.submit': 'Create password',
  'profile.export.heading': 'Download my data',
  'profile.export.hint':
    'A JSON file with the account, sessions, devices, linked accounts, passkeys and security events. No secrets are included.',
  'profile.export.submit': 'Download',
  'profile.delete.heading': 'Delete account',
  'profile.delete.hint':
    'The account is deactivated now and every session ends. It is permanently erased after the grace period; until then, the link sent to your email undoes the request.',
  'profile.delete.confirm': 'I understand I will be signed out of every device.',
  'profile.delete.submit': 'Delete account',
  'profile.busy': 'Please wait…',
  'profile.notice.emailChange': 'If the address can be used, we sent a link to {email}.',
  'profile.notice.passwordSet': 'Password created.',
  'profile.notice.exported': 'File ready.',
  'profile.notice.deleted': 'Account deactivated. It will be erased on {date}; the link in your email undoes the request.',
  'profile.error': 'We could not finish. Check the details and try again.',
  'profile.error.load': 'We could not load the account data.',

  'error.generic': 'Something went wrong. Try again.',
  'error.invalid_request': 'Check what you entered. A new password may not meet the requirements.',
  'error.rate_limited': 'Too many attempts in a short time. Wait a moment and try again.',
  'error.human_verification_required': 'Complete the security check and try again.',
  'error.password_compromised': 'This password has appeared in data breaches. Choose another one.',
  'error.password_rejected.too_short': 'The password is too short. Choose a longer one.',
  'error.password_rejected.too_long': 'The password is too long. Choose a shorter one.',
  'error.password_rejected.pattern': 'Predictable password (runs or repeats). Choose another.',
  'error.password_rejected.too_common': 'Common password. Try a phrase of several words.',
  'error.password_rejected.context': 'The password echoes your details or the service. Choose another.',
  'error.temporarily_unavailable': 'The service is temporarily unavailable. Try again in a moment.',
  'error.last_access_method':
    'This is the only way to sign in to the account. Add a password or another account before unlinking.',
  'error.authentication_failed': 'We could not sign you in. Check your details and try again.',
  'error.authentication_required': 'Your session ended. Sign in again to continue.',
  'error.ceremony_cancelled': 'The authenticator was cancelled. Nothing was changed.',
  'error.passkey_unavailable': 'Passkeys are not available in this browser.',
  'error.provider_unavailable': 'This provider is not available right now.',
  'error.network_error': 'Could not reach the server. Check your connection and try again.',
  'error.verification_failed': 'This link or code is no longer valid. Request a new one.',
  'error.reset_failed': 'This link is no longer valid. Request a new one.',
  'error.email_change_failed': 'This email change link is no longer valid. Request a new one.',
  'error.no_pending_challenge': 'The verification expired. Sign in again.',
  'error.no_pending_flow': 'This step expired. Start again.',
  'error.flow_step_conflict': 'This step was already completed or expired. Start again.',
} satisfies SdkAuthMessages)

const catalogs: Readonly<Record<SdkAuthLocale, SdkAuthMessages>> = { 'pt-BR': ptBR, en }

let currentLocale: SdkAuthLocale = 'pt-BR'
let active: SdkAuthMessages = ptBR
let version = 0
const listeners = new Set<() => void>()

/**
 * Switches every SDK-Auth component to `locale`. Mounted components re-render
 * right away. `overrides` replace individual texts of that locale (unknown
 * keys and non-string values are ignored); a later call without overrides
 * drops them. Messages a connector received through its options still win.
 */
export function setSdkAuthLocale(locale: SdkAuthLocale, overrides?: Partial<SdkAuthMessages>): void {
  if (!Object.hasOwn(catalogs, locale)) throw new TypeError('unsupported SDK-Auth locale')
  const merged: Record<string, string> = { ...catalogs[locale] }
  if (overrides !== undefined && overrides !== null) {
    for (const [key, value] of Object.entries(overrides)) {
      if (Object.hasOwn(ptBR, key) && typeof value === 'string') merged[key] = value
    }
  }
  currentLocale = locale
  active = Object.freeze(merged) as SdkAuthMessages
  version += 1
  for (const listener of [...listeners]) listener()
}

/** The locale components currently render in. Defaults to `pt-BR`. */
export function getSdkAuthLocale(): SdkAuthLocale {
  return currentLocale
}

const PLACEHOLDER = /\{([A-Za-z][A-Za-z0-9_]*)\}/gu

/** Text for `key` in the current locale, with `{name}` placeholders filled from `params`. */
export function msg(key: SdkAuthMessageKey, params?: Readonly<Record<string, string | number>>): string {
  const text = active[key]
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
  const text = active[key]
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
  return Object.hasOwn(ptBR, key) ? msg(key as SdkAuthMessageKey) : msg('error.generic')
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
