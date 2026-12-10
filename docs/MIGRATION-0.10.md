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
- **Binding Node (`@sdk-auth/node`):** a recusa lança
  `INVALID_INPUT:password_rejected:<reason>`, e não mais
  `INVALID_INPUT:invalid input`. Quem compara a mensagem inteira deve aceitar o
  prefixo `INVALID_INPUT:password_rejected:`; o adaptador Node do BFF já faz
  isso. `checkPassword(realmId, email | null, password)` faz a mesma checagem
  sem efeito colateral.
- **Rust:** o código continua `INVALID_INPUT`. `AuthError::password_rejected_reason()`
  devolve o motivo (`PasswordRejectedReason`, exportado pelo `sdk-auth`), e o
  `sdk-auth-axum` responde o mesmo corpo do BFF onde antes respondia
  `invalid_request`.

## Mínimo de 12 caracteres e palavras de contexto

**O que muda.**

- O mínimo padrão de uma senha nova passa de 8 para 12 caracteres, contados
  como pontos de código Unicode. O máximo continua 128. Vale para
  `PasswordPolicy::recommended()` e, portanto, para o core, o `sdk-auth-server`,
  o binding Node e o `validate_password` do `sdk-auth-wasm`.
- A senha nova também não pode ser uma palavra de contexto. Contam:
  - o e-mail da conta: a parte local inteira, os pedaços dela e os rótulos do
    domínio antes do sufixo público;
  - o nome do serviço;
  - as palavras que o host configurar.

  A comparação é por igualdade, nunca por trecho:
  - a senha tem `A`–`Z` em minúsculas;
  - saem `. _ - +` e os espaços;
  - saem até quatro dígitos e quatro símbolos ASCII de cada ponta.

  Com `maria.silva@example.com`, `Maria_Silva-2024!` é recusada
  (`reason: context`) e `monkey-garden-violin-silva` é aceita.
- A política só roda quando uma senha é gravada: cadastro, definição, troca e
  redefinição. O login não a aplica. Contas com senha de 8 a 11 caracteres
  continuam entrando e só precisam de 12 na próxima troca ou redefinição.

**Quem é afetado e o que fazer.**

- **Para manter o mínimo de 8:** use um destes, conforme o host:
  - `SDK_AUTH_PASSWORD_MIN_LENGTH=8` (servidor e `AuthKit::from_env`);
  - `AuthKitBuilder::password_min_length(8)` no Rust;
  - `passwordMinLength: 8` em `NodeAuthOptions` ou `NodePostgresAuthOptions`.

  Aceita de 8 a 64. Fora da faixa, o SDK não sobe e acusa `MISCONFIGURED`.
- **Formulários que validam no cliente com 8:** suba para 12 ou para o mínimo
  configurado, senão o usuário passa no formulário e recebe `too_short` do
  servidor.
- **Testes e seeds** com senhas de 8 a 11 caracteres passam a receber
  `password_rejected` com `too_short`.
- **Palavras do host e nome do serviço:**
  - palavras: `SDK_AUTH_PASSWORD_CONTEXT_WORDS`, `password_context_words` ou
    `passwordContextWords`, com até 100 palavras de 3 a 64 caracteres;
  - nome: `SDK_AUTH_APP_NAME`, `app_name` ou `appName`. Sem ele, o
    `sdk-auth-server` usa o emissor TOTP (`SDK_AUTH_TOTP_ISSUER`, senão o host
    de `SDK_AUTH_PUBLIC_ORIGIN`).

  Veja [CONFIGURATION.md](CONFIGURATION.md).
- **Lista de bloqueio própria (`PasswordPolicy::new`):**
  - a senha é comparada inteira, só com `A`–`Z` em minúsculas;
  - uma entrada com caractere fora do ASCII imprimível, espaço incluído, nunca
    casa.
- **Store próprio (implementação de `ChallengeStore`):** há um método novo e
  obrigatório, `find_password_reset_owner(realm_id, digest, now)`.
  - Ele lê, sem consumir, o dono de um token de redefinição vivo, e devolve
    `None` quando o token é desconhecido, já foi usado ou venceu.
  - O core o usa para checar o e-mail da conta antes do consumo, então uma
    recusa por `context` não gasta o link.
  - Os stores de memória, SQLite e PostgreSQL já o implementam.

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
