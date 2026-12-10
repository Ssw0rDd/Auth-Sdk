# Migração 0.9 → 0.10

A série 0.x aceita quebras quando elas fecham uma falha. Cada item diz o que
muda, quem é afetado e o que fazer. Este arquivo cresce com a 0.10.

## Senha recusada com um motivo (`password_rejected`)

**O que muda.** Quando a política recusa uma senha nova, o BFF e o
`sdk-auth-axum` respondem `400 {"error":"password_rejected","reason":"<motivo>"}`,
com `reason` num conjunto fechado: `too_short`, `too_long`, `pattern`,
`too_common`, `context`, `compromised`. Um motivo por resposta, na ordem dessa
lista. Nada além do motivo sai: nunca a senha, o endereço, a palavra de contexto
nem a origem dela.

Por uma versão, a senha vazada (HIBP) continua com o código antigo e ganha o
motivo: `{"error":"password_compromised","reason":"compromised"}`. Na 0.11 ela
passa para `password_rejected`.

**Quem é afetado e o que fazer.**

- **Hosts que ramificam em `code === 'invalid_request'` para falhas de
  política** (cadastro, redefinição, troca ou definição de senha): essas falhas
  agora chegam como `password_rejected`. Trate os dois códigos, ou o código novo
  primeiro. `invalid_request` continua para corpo malformado e outras entradas
  inválidas.
- **Redefinição por código (`/password/reset/code/complete`):** uma senha que
  quebra a política deixou de responder `reset_failed`. Agora responde
  `password_rejected` com o `reason`, ou `invalid_request` quando o erro não
  traz motivo. `reset_failed` continua para código errado, expirado ou
  desconhecido. A falha de política não gasta o código. Se o seu cliente
  tratava `reset_failed` como "senha ruim", trate `password_rejected`.
- **Clientes estritos gerados do `bff.yaml` da 0.9:** o schema `Problem` tem
  `additionalProperties: false`, então um corpo com `reason` falha na validação
  desse cliente. Regenere o cliente a partir do `docs/openapi/bff.yaml` da 0.10,
  que declara `reason` e `password_rejected`.
- **`@sdk-auth/browser`:** `BrowserAuthError` ganha `reason` (o tipo
  `PasswordRejectedReason` é exportado). `code` pode ser `password_rejected`.
- **`@sdk-auth/ui`:** os componentes mostram um texto por motivo; quem passou
  mensagens próprias continua com elas.
- **Backends próprios:** lance `new InvalidInputError(reason)` para escolher o
  motivo. Se o backend tiver `checkPassword`, o BFF o chama antes do HIBP (veja
  os tipos `RegistrationBackend`, `PasswordResetBackend` e
  `AccountManagementBackend`): ele não pode ler conta nem token, e um erro que
  não seja de política faz o BFF recusar (429 ou 503) sem consultar o HIBP nem
  executar a mutação.

## Pacotes menores (divisão em chunks)

Os pacotes TypeScript ficaram menores no carregamento inicial; nenhuma
exportação mudou de lugar.

- **`@sdk-auth/ui`:** `setSdkAuthLocale('en')` agora devolve `Promise<void>`. O
  catálogo em inglês deixou o pacote inicial e carrega sob demanda; o idioma
  muda quando ele chega (as telas montadas re-renderizam nesse momento). `pt-BR`
  continua imediato. Quem lê `msg()` ou `getSdkAuthLocale()` logo depois de
  trocar para `en` deve fazer `await setSdkAuthLocale('en')`.
- **`@sdk-auth/ui`:** novas entradas por tela (`@sdk-auth/ui/login`,
  `/challenge`, `/register`, `/recovery`, `/account`, `/account/identities`,
  `/account/sessions`, `/account/passkeys`, `/account/mfa`, `/account/profile`,
  com `/react` ao lado). Opcional: quem importa só uma tela carrega só ela
  (login 10,6 kB gzip, identidades 9,1 kB). As entradas antigas continuam
  iguais, e misturar antigas e novas não registra um elemento duas vezes.
- **`@sdk-auth/bff`:** as rotas de conta, MFA, passkeys, Flow, OAuth/vínculo e
  cadastro/recuperação ficam em módulos carregados por `import()` na primeira
  requisição de cada grupo. Comportamento e API iguais; a primeira chamada de
  cada grupo paga um carregamento de módulo.
- **`@sdk-auth/browser`:** os métodos de conta, MFA, passkeys e sessões do
  `BrowserAuthClient` carregam seu código na primeira chamada. Todos já eram
  assíncronos; as assinaturas não mudam.
- **`@sdk-auth/ui`:** a promise de `setSdkAuthLocale('en')` rejeita quando o
  chunk do inglês não carrega (offline, 404 depois de um deploy, CSP). Os
  textos ficam como estavam, com o pt-BR no lugar de qualquer chave ausente, e
  uma nova chamada tenta de novo. Use `await` dentro de `try`/`catch` ou
  acrescente `.catch`; sem isso o navegador registra uma rejeição não tratada.
- **Chunks com hash e a sua política de segurança.** Os chunks carregados em
  execução (`@sdk-auth/browser`: núcleo e conta; `@sdk-auth/ui`: `i18n-en*`,
  `i18n-extra` e as telas) têm o hash no nome. A integridade de sub-recurso
  (SRI) do `<script>` do seu CDN cobre só o arquivo de entrada, não esses
  chunks. Se você serve o pacote por CDN, publique todos os arquivos da mesma
  versão no mesmo caminho, e garanta que a CSP (`script-src`) permita essas
  URLs. Com bundler (Vite, webpack, Rollup) os chunks saem no build do app e
  entram na sua CSP e no seu SRI como o resto.
