# Migração para 0.8 — quebras de segurança e desempenho

As mudanças abaixo saem do plano de endurecimento de 2026-12. A série 0.x
aceita quebras quando elas fecham uma falha. Cada item diz o que muda, quem é
afetado e o que fazer. A seção é atualizada a cada onda do plano.

## Onda 1 — bloqueio, limites e BFF (2026-12-06)

### Rust: política de tentativas

**O que muda.** O login por senha passa a usar três chaves em vez de uma:

| Chave | Campo em `AuthConfig` | Padrão | Comportamento |
|---|---|---|---|
| conta + rede | `login_attempts` | 5 em 15 min | Bloqueio duro de 15 min |
| rede | `network_attempts` | 20 em 15 min | Bloqueio duro de 15 min |
| conta | `account_attempts` | 50 em 15 min | Atraso progressivo: 1 s, 2 s, 4 s… até 15 min |

Com isso, um atacante que só sabe o e-mail trava a própria rede, mas não a conta
do dono em outra rede. Acima do teto por conta, cada tentativa ainda é avaliada,
mas arma um atraso que dobra. Um token de dispositivo confiável válido para a
conta ignora a chave por conta.

Também entram limites novos:

- `second_factor_attempts` (10 por hora por conta, entre desafios): antes, cada
  novo login com a senha certa dava mais 5 tentativas de TOTP.
- `delivery_attempts` (5 por hora por endereço) em `request_email_verification`
  e `request_password_reset`. A resposta é a mesma para conta existente e
  inexistente.
- O código por e-mail (`complete_email_otp`) conta tentativas por rede.

**Quem é afetado.**

- Código que monta `LoginAttemptPolicy` ou `AuthConfig` por literal: os campos
  novos são obrigatórios. Use `..LoginAttemptPolicy::default()` e
  `..AuthConfig::default()`.
- Hosts que não informam `DeviceContext::network_hash`: sem rede, a chave
  "conta + rede" vira uma chave por conta, como antes. Informe a rede (veja o BFF
  abaixo).
- Quem chama `request_password_reset` ou `request_email_verification` em lote:
  a sexta chamada por endereço em uma hora devolve `RateLimited`.

**Stores de terceiros.** `RateLimitStore` ganhou `record_attempts` e
`release_attempts`, e `MfaStore` ganhou `trusted_device_owner`. Os três têm
implementação padrão, mas a padrão é fraca:

- `release_attempts` padrão não libera nada, então logins bem-sucedidos
  continuam gastando o orçamento por rede e por conta.
- `trusted_device_owner` padrão devolve `None`, então dispositivo confiável não
  ignora a chave por conta.

Implemente os três. A regra é verificar todos os bloqueios antes de registrar,
e não registrar nada quando algum bloqueio está ativo. O contrato compartilhado
fica em `crates/sdk-auth-testing/tests/throttle_contract.rs`.

### Rust: outras mudanças

- PostgreSQL: usuário apagado durante uma operação de credencial ou MFA devolve
  `InvalidCredentials` (não retentável) em vez de `StorageUnavailable`.
- `complete_federated_link` trava o usuário antes do desafio, na mesma ordem de
  `begin_federated_link`. Isso fecha um deadlock (erro 40P01) entre os dois.
- `openidconnect` 4.0.1 → 4.1.0, que traz `crypto-bigint` 0.7.11 e fecha a
  RUSTSEC-2026-0387. A exceção da RUSTSEC-2023-0071 (`rsa`) continua, com
  justificativa e prazo em `deny.toml`, que passa a ser a única lista de
  exceções.
- Avisos de dezembro de 2026: `rusqlite` 0.37 → 0.41 (SQLite 3.54, fecha a
  RUSTSEC-2026-0459), `url` ≥ 2.5.9 (RUSTSEC-2026-0592) e `serde_json`
  ≥ 1.0.157 (RUSTSEC-2026-0649 e 0650). O `chrono` foi declarado sem
  manutenção (RUSTSEC-2026-0543), sem falha conhecida; a exceção RISK-003 em
  `deny.toml` tem prazo de revisão, e a troca por `jiff` ou `time` fica para
  uma ADR própria.

### BFF (`@sdk-auth/bff`)

**`createEncryptedBffStores` exige `indexKey`** (32 bytes, diferente das chaves
de cifra). As chaves no KV passam de `prefixo:tipo:<id do cookie>` para
`prefixo:tipo:HMAC(indexKey, id)`. Antes, quem lia uma listagem do Redis via os
cookies de sessão vivos.

- Efeito da troca: os registros antigos ficam inacessíveis. Cada browser entra
  de novo uma vez, e quem tinha "lembrar este dispositivo" no BFF passa de novo
  pelo segundo fator.
- `indexKey` não rotaciona com `keys`. Trocar a `indexKey` tem o mesmo efeito
  acima.

**`createPasswordResetCode` exige `indexKey` e um store selado.** O digest do
código de 8 dígitos passa de SHA-256 sem chave (reversível testando 10^8
valores) para HMAC-SHA256. Como o registro guarda o token de reset, o store
precisa vir de `createEncryptedBffStores`; `allowUnsealedStore: true` só serve
para testes ou loopback.

**Entrega em segundo plano.** `createNodeRegistrationBackend`,
`createNodeEmailOtpBackend`, `createNodePasswordResetBackend` e
`createPasswordResetCode` não esperam mais a entrega. Antes, a resposta era mais
lenta só quando a conta existia.

- Falha de entrega não vira mais 503; ela vai para o novo `onDeliveryError`. O
  padrão é um `console.error` sem o endereço.
- Ligue `onDeliveryError` ao seu log privado ou a uma fila de nova tentativa.

**Piso de tempo nas respostas genéricas.** Cadastro, reenvio de verificação,
pedido de reset e pedido de código por e-mail respondem em no mínimo
`genericResponseFloorMs` (padrão 250 ms; `0` desliga).

**Hook `device(request)`.** Ele substitui `passkeyDevice`, que continua aceito
como alias depreciado. O hook vale para login por senha, código por e-mail e
passkey.

- Use o novo helper `networkHash(endereço, chave)` (HMAC-SHA256, base64url) para
  nunca mandar IP cru ao backend.
- `createNodeAuthBackend` repassa o dispositivo ao binding nativo. Antes, ele
  passava `undefined`, e por isso o limite por rede nunca atuava.
- Implementações próprias de `AuthBackend.password` e de `EmailOtpBackend`
  recebem o campo opcional `device` e devem repassá-lo.
- Metadado inválido vindo do hook responde 503, sem chamar o backend.

### Fase A do plano v2 (2026-12-07)

**`RegisterRequest` ganhou `device: DeviceContext`.** O cadastro agora tem
um limite por rede (`AuthConfig::signup_network_attempts`, 30 contas por hora).
O mesmo limite vale para contas criadas no primeiro login federado. O e-mail
de vínculo federado passa a gastar o orçamento de entrega do endereço
(`delivery_attempts`), como o reset.

- Rust: acrescente `device` aos literais de `RegisterRequest`. Use
  `DeviceContext::default()` quando não houver rede; sem rede, o limite por
  rede não se aplica.
- Node: `register(realmId, email, password, device?)`. O quarto argumento é
  opcional.
- BFF: `RegistrationBackend.register` recebe `device` vindo do hook
  `device`, e `createNodeRegistrationBackend` o repassa ao binding. Backends
  próprios devem repassá-lo.

**Testes de integração.**

- `sdk_auth_testing` tem a feature `contracts`: os exercícios ficam em
  `sdk_auth_testing::contracts::*`. Os stores próprios os chamam sem copiar os
  arquivos com `#[path]`.
- Os testes de PostgreSQL e Redis não usam mais `#[ignore]`. Eles pulam sem
  as URLs, e falham sem elas quando `SDK_AUTH_REQUIRE_SERVICES=1`.

### Fase B do plano v2 — sessões e esquema v14 (2026-12-07)

**Esquema v14** (PostgreSQL `0009_v14.sql`, SQLite `MIGRATION_14`). O que muda:

- `users.disabled_at` e `users.deletion_scheduled_at`;
- `refresh_tokens.replaced_by`;
- índices de expiração para limpeza;
- id de credencial de passkey único por realm, não mais global. No SQLite, a
  tabela é reconstruída.

A versão mínima de leitura e escrita passa a ser 14. Atualize todas as réplicas
antes de migrar, porque uma réplica 13 não entende conta desabilitada.
`sdk-auth-migrate` copia as colunas novas.

**`SessionStore` (só para quem tem store próprio).**

- `validate_access(realm, digest, now) -> Option<Session>` virou
  `authenticate_access(realm, digest, SessionCheck) -> Option<AccessValidation>`.
  O store devolve sessão e usuário juntos. Ele também recusa sessão ociosa
  (`idle_cutoff`) e usuário com `disabled_at`, e só grava `last_seen_at` antes
  de `touch_before`.
- `rotate_refresh` recebe um `RotateRefresh` e devolve
  `RefreshRotation::Rotated(Box<AccessValidation>)`. Ele trava a sessão antes do
  token (ADR 0019) e implementa a janela `reuse_grace`: registra o sucessor e
  aposenta o sucessor nunca usado.
- Rode `sdk_auth_testing::contracts::session` contra o store.

**`RateLimitStore::settle_attempts`.** Método novo, com implementação
padrão (libera e depois limpa). Após senha correta, o core chama só ele. O
PostgreSQL faz tudo em um statement. Store próprio não precisa mudar.

**BFF: `AuthBackend.needsRefresh?(session, atMs)`.** Opcional. Quando existe e
responde `false`, `/session`, `resolve` e `authorize` leem a sessão sem lease e
sem gravar, então requisições paralelas de uma SPA não fazem fila.
`createNodeAuthBackend` já o implementa. Backends próprios sem ele mantêm o
comportamento antigo, sempre com lease. Em qualquer caminho, a sessão só é
regravada quando os tokens mudaram.

**`SessionStore::purge_expired`.** Método novo; o padrão falha fechado.
`AuthService::purge_expired(retention, limit)` o chama. Store próprio que quiser
limpeza implementa e roda `contracts::session::exercise_purge_expired`.

**Argon2 no Node.** O binding Node passa a rodar o hash com `block_in_place`
(`OffloadedPasswordEngine`, agora em `sdk-auth-crypto` com a feature `tokio`).
O caminho `sdk_auth::OffloadedPasswordEngine` continua valendo.

**Facades.** `SessionService` e os outros facades passam a ser `Clone`.

**SQLite.** `SqliteAuthStore::open` passa a abrir 4 conexões só de leitura
além do escritor (WAL). Para o comportamento antigo, use
`open_with(path, SqliteOptions { readers: 0, ..Default::default() })`.

**Comportamento.**

- `last_seen_at` passa a ter granularidade de `session_touch_interval` (60 s).
- Um `validate_access` que começou antes de uma revogação pode aceitar aquela
  requisição em voo. A próxima já é recusada.

### Fase C do plano v2 — ciclo de vida da conta (2026-12-07)

**Esquema v14 (ainda não publicado).** Ganha a tabela `email_change_challenges`
e índices de auditoria e outbox por usuário, usados na exclusão definitiva.

**`SessionStore::revoke_all_sessions`.** Ganha o parâmetro `keep:
Option<SessionId>`. `None` mantém o comportamento antigo.

**`IdentityStore`.** Métodos novos, todos com padrão que falha fechado:
`account_status`, `disable_account`, `enable_account`, `restore_account`,
`due_account_deletions`, `delete_account`, `replace_email_change`,
`complete_email_change` e `set_initial_password`. Store próprio que os
implementar também precisa recusar sessão, access token e refresh de conta
desabilitada; o contrato `contracts::account` confere isso.

**Erros e eventos.** `ErrorCode::AccountDisabled` (`ACCOUNT_DISABLED`) é novo.
O BFF o trata como recusa genérica (401). Eventos novos: `AccountDisabled`,
`AccountEnabled`, `AccountDeleted`, `EmailChangeRequested`, `EmailChanged`,
`EmailChangeReverted` e `PasswordSet`. `ChallengeKind::AccountRestore` também
é novo; um `match` exaustivo sobre esses enums precisa dos casos novos.

**Provas.** `AuthenticatorManagementProof::RecentSignIn` vale para conta sem
senha local, com sessão criada dentro de `passkey_management_max_age`.
`begin_totp_enrollment` aceita senha vazia nessa situação.

**Exportação.** `SdkAuth::export_account_data` monta o JSON (`format_version` 1)
com conta, sessões, dispositivos, identidades, passkeys e os 500 eventos de
auditoria mais recentes da conta. `AuditStore::list_user_audit_records` é novo,
com padrão que falha fechado.

**BFF.** Rotas novas, cada uma ligada a um método opcional do backend de gestão
(sem o método, a rota responde 404):

| Rota | Método do backend |
|---|---|
| `POST /sessions/revoke-others` | `revokeOtherSessions` |
| `POST /logout/all` | `revokeAllSessions` |
| `POST /account/email/change`, `/confirm`, `/revert` | `requestEmailChange`, `confirmEmailChange`, `revertEmailChange` |
| `POST /account/delete`, `POST /account/restore` | `requestAccountDeletion`, `restoreAccount` |
| `POST /account/export` | `exportAccountData` |
| `POST /password/set` | `setPassword` |

`createNodeAccountManagementBackend` só liga troca de e-mail e exclusão quando
recebe `deliverEmailChange`, `deliverEmailChangeRevert` e
`deliverAccountRestore`. `/mfa/totp/enrollment/start` aceita corpo sem senha
para conta sem senha. A prova aceita `kind: "recent_sign_in"`. O cliente do
navegador ganha `revokeOtherSessions()`, `logoutEverywhere()`,
`requestEmailChange()`, `confirmEmailChange()`, `revertEmailChange()`,
`deleteAccount()`, `restoreAccount()`, `exportAccountData()` e
`setPassword()`. `capabilities().account` ganha `passwordSet`,
`sessionRevocation`, `emailChange`, `deletion` e `dataExport`.

**UI.** Tela nova `<sdk-auth-profile>` com `connectAuthProfile`: troca de e-mail,
criação da primeira senha, download dos dados e exclusão da conta. Ela mostra só
o que `capabilities()` informa como ligado. Na central de conta, a seção
`profile` é opcional: inclua-a em `sections`. O componente de sessões mostra
"sair dos outros dispositivos" e "sair de todos" quando o cliente oferece esses
métodos.

### Fase D do plano v2 — eventos, webhooks, erros e guards (2026-12-07)

**Mais eventos no outbox.** `LoginSucceeded`, `SessionRevoked` e
`SessionsRevoked` (pedidos pelo usuário), `PasskeyRegistered`,
`PasskeyRenamed`, `PasskeyRevoked`, `FederatedIdentityLinked` e
`FederatedIdentityUnlinked` agora vão também ao outbox, na mesma transação da auditoria
(`AuditRecord::published()`). Antes eram só auditoria. Quem consome o outbox e
conta eventos por tipo vai ver mais eventos. Ações do sistema (como
`EmailVerified` e a revogação pelo piso de sessão) continuam só na auditoria. Store
próprio que valida o login de um AuthFlow deve aceitar a auditoria publicada.

**`NewDeviceSignIn` (`new_device_sign_in`).** Evento novo. Sai quando uma conta
que já tem sessão entra por um dispositivo, ou seja, um par (user agent,
`network_hash`), que nenhuma das sessões dela usou. O primeiro login da conta
não gera o evento. Um `match` exaustivo sobre `AuthEventKind` precisa do caso
novo.

**Metadados do login.** O `metadata` de `LoginSucceeded` traz:

- `session_id`, `method`, `second_factor` e `remember_me`;
- `device`, com `name`, `user_agent` e `network_hash`.

Nunca traz token nem senha.

**`CreateSession`.** Ganha `new_device: Option<AuthEvent>`. Store próprio deve
gravar esse evento na mesma transação, e só quando nenhuma sessão da conta tem
o mesmo par (user agent, `network_hash`). O contrato
`contracts::account::exercise_security_events` confere isso.

**Webhooks (feature `webhooks`, incluída em `portable-full`).** O módulo é
`sdk_auth::webhook`, e o formato é o Standard Webhooks.

- **Requisição.**
  - Headers `webhook-id` (o id do evento), `webhook-timestamp` e
    `webhook-signature: v1,<base64>`.
  - A assinatura é HMAC-SHA256 sobre `"{id}.{timestamp}.{body}"`.
  - O corpo é `{id, type, realm_id, user_id, created_at, data}`.
- **Segredo.** Use `WebhookSecret::generate()` ou um `whsec_<base64>` de 24 a 64
  bytes. `WebhookEndpoint::with_previous_secret` assina também com o segredo
  anterior durante a rotação.
- **Endpoint.** `WebhookEndpoint::new` aceita só `https`, sem credenciais nem
  fragmento. `only([...])` filtra os tipos de evento.
- **Entrega.** Escolha uma das duas formas:
  - `AuthKit::spawn_webhooks(config, every)`, em segundo plano;
  - `WebhookDispatcher::dispatch_once()`, chamado pelo seu agendador.
- **Falhas.** Quando a entrega falha, o evento continua arrendado e volta depois
  de `retry_after` (padrão 5 min). Depois de `max_attempts` (padrão 24), ele vai
  para o hook `dead_letter` e é confirmado. O contador de tentativas fica na
  memória do processo e recomeça se o processo reiniciar.
- **Semântica.** A entrega é *at-least-once*: o receptor deve deduplicar pelo
  `webhook-id`.
- **Verificação no receptor.** Em Rust, `verify_webhook`. Em Node,
  `verifyWebhook` do `@sdk-auth/bff`, que lança `WebhookVerificationError`.
  Passe sempre o corpo cru.

**Erros tipados.**

- `@sdk-auth/browser` exporta `BrowserAuthErrorCode` (union) e
  `isBrowserAuthError(error, code?)`. Código desconhecido vira `request_failed`.
- `@sdk-auth/bff` exporta `BffErrorCode`.
- Em Rust, `ErrorCode::http_status()` dá o status HTTP de cada código.

**Guards do BFF (opcionais).**

- **`humanVerification`.** Turnstile, hCaptcha ou um verificador próprio. Vale
  para cadastro, login, OTP por e-mail e reset de senha.
  - Por padrão, só é exigido de uma rede que levou 429 nos últimos 15 minutos
    (`after_rate_limit`). Com `require: 'always'`, é exigido sempre.
  - Sem token válido, a resposta é 403 `human_verification_required`, com
    `action`.
  - Se o verificador cai, a resposta é 503 (`fail_closed`, o padrão).
- **`passwordBreach`.** Usa o `hibpBreachChecker` (k-anonymity) e recusa senha
  vazada com 400 `password_compromised`. Por padrão, uma queda da fonte deixa
  passar.
- **No navegador.** O cliente ganha `humanVerification: (action) => token`, e
  repete a requisição uma vez com o header `x-human-verification`.
- **`/capabilities`.** Informa `humanVerification` e `passwordBreachCheck`.

**i18n da UI** (`@sdk-auth/ui`). Os textos das telas e dos conectores saem de
um catálogo (`pt-BR`, o padrão, e `en`), exportado por todos os entry points com
componentes. `setSdkAuthLocale('en')` troca o idioma e re-renderiza as telas já
montadas; o segundo argumento sobrescreve chaves avulsas, como
`{ 'sessions.heading': '…' }`. Os textos em pt-BR não mudaram. Os conectores
passam a mostrar texto próprio para `rate_limited`,
`human_verification_required`, `password_compromised` e
`temporarily_unavailable` (via `errorMessage(code)`); os outros erros continuam
genéricos. Mensagens passadas nas opções (`errorMessage`, `cancelledMessage`,
`lastAccessMethodMessage`) continuam com prioridade, inclusive sobre esses
textos específicos. Datas agora seguem o locale do SDK, não o do navegador.

### Fase E do plano v2, parcial — configuração e adaptadores (2026-12-07)

**`AuthKit::from_env()` (Rust).** Monta o kit a partir das variáveis de
ambiente. A lista completa está em `docs/CONFIGURATION.md` e no módulo
`sdk_auth::env`. As regras são estas:

- **Store.** Vem de `SDK_AUTH_POSTGRES_URL` ou de `SDK_AUTH_SQLITE_PATH`. O
  memory só é usado com `SDK_AUTH_STORE=memory`.
- **Segredos.** Todo segredo aceita a variante `NOME_FILE`. Definir as duas
  formas é erro.
- **Redis.** A URL e a chave de privacidade vão juntas: uma sem a outra é erro.
- **Builder.** `AuthKitBuilder::from_env()` devolve o builder, para você ainda
  acrescentar provedores e políticas.

`keys::vault_key_from_env()` e `keys::email_otp_key_from_env()` também passam a
aceitar `_FILE`.

**Nome do pepper do OTP.** A documentação antiga mandava definir
`SDK_AUTH_EMAIL_OTP_PEPPER_B64`, mas o SDK sempre leu
`SDK_AUTH_EMAIL_OTP_KEY_B64`. Use o segundo.

**Readiness.** `AuthKit::health_check()` roda as sondas registradas. O
`from_env` registra o pool do PostgreSQL e o Redis; você pode acrescentar
outras com `AuthKitBuilder::health_probe`. Um kit sem sondas (memory, SQLite)
está sempre pronto.

**`ErrorCode::http_status()`.** Dá o status HTTP de cada código. Conta
desabilitada e senha errada dividem o mesmo 401.

**Node.** `NodeAuthService` ganha `claimEvents(consumerId, limit,
leaseSeconds)`, `acknowledgeEvent(eventId, claimId)` e `releaseClaim(claimId)`,
para entregar o outbox a partir do Node. A auditoria continua só em Rust,
porque exige prova de administrador IAM.

**Adaptadores (`@sdk-auth/bff/adapters`).** Há três:

- `toNodeHandler`, para Express, Fastify e `node:http`;
- `nextRouteHandlers`, para o App Router do Next.js;
- `honoHandler`, para o Hono.

O `toNodeHandler` monta a URL a partir do `publicOrigin`, nunca do `Host`, e
põe o endereço do cliente no header `x-sdk-auth-client-address`, descartando o
valor que o cliente tenha mandado. Monte-o antes dos body parsers: um corpo já
lido é recusado.

### Plano v3, Fase 1.1 — dívidas de desempenho e configuração (2026-12-07)

**Argon2 fora das threads async (Rust e Node).** O `AuthService` passa hash,
verificação e verificação falsa por um `BlockingExecutor` (port novo, em
`sdk-auth-crypto` e reexportado pelo core). O `AuthKit` (feature `tokio`) e
o binding Node usam o `TokioBlockingExecutor`, que limita os hashes
simultâneos a uma vaga por CPU (mínimo 2). Isso limita a memória do Argon2 sob
um pico de logins: cada hash usa cerca de 19 MiB.

- Para ajustar o limite, use `AuthKitBuilder::max_concurrent_hashes(n)`.
- Se você monta o `SdkAuth` ou o `AuthService` direto, chame
  `.blocking_executor(Arc::new(TokioBlockingExecutor::recommended()))`. Sem
  executor, o core roda o hash inline, como antes.
- `OffloadedPasswordEngine` está obsoleto (`#[deprecated]`): ele não limitava
  a concorrência e não funcionava em runtime `current_thread`.

**PostgreSQL: registro de tentativas num único statement.** `record_attempts`
deixou de abrir transação: um statement trava as linhas na ordem de
sempre, recusa sem gravar nada se alguma chave estiver bloqueada e aplica
janela, limite e cooldown no próprio upsert. O login caiu de 15 para 12
statements. As regras não mudaram; um teste diferencial
(`exercise_attempts_match_reference`) compara 400 passos de cada store com a
implementação de referência.

**Redis: granularidade de milissegundos.** O Redis sempre guardou tempo em
milissegundos; agora isso está documentado e testado. Um bloqueio pode terminar
até 1 ms antes do que terminaria nos outros stores.

**SQLite: group commit.** Uma thread dona da conexão de escrita junta as
escritas na fila (até 64) numa única transação `BEGIN IMMEDIATE`, com um
savepoint por escrita, e faz um único commit. Uma escrita que falha desfaz só o
próprio savepoint. Cada chamador recebe o resultado só depois do commit.
Store próprio que reuse o código do SQLite: helpers internos recebem
`&Connection` em vez de `&Transaction`.

**Catálogo de configuração.** `docs/config/env.schema.json` lista toda variável
do SDK: formato, se é segredo, se aceita `_FILE`, quando é obrigatória e se
pode ser gerada. Um teste (`crates/sdk-auth/tests/env_schema.rs`) falha se o
código ou o `.env.example` divergirem dele. Nomes novos, por convenção, para o
host do BFF: `SDK_AUTH_BFF_INDEX_KEY_B64` (`indexKey` dos stores cifrados) e
`SDK_AUTH_NETWORK_HASH_KEY_B64` (chave do `networkHash`).

**OpenSSL embutido (opcional).** Features novas: `vendored-openssl` no binding
Node e no `sdk-auth-webauthn`, e `passkey-vendored-openssl` na fachada.
Compilam o OpenSSL 3 do código-fonte e o ligam estaticamente. Precisam de
compilador C e Perl (no Windows, Strawberry Perl).

**Testes.** `sdk_auth_testing::race_slot()` foi removido. A causa das falhas
dos testes de corrida era o harness (veja `docs/QUALITY_GATES.md`).

### Plano v3, Fase 2.1 — pacotes (2026-12-07)

**Uma versão só.** Crates, pacotes npm e o OpenAPI do BFF passam a ser `0.8.0`.
Antes eram `0.6.0` (crates) e `0.7.0-alpha.1` (npm e OpenAPI).

**Pacotes nativos (`@sdk-auth/node`, `@sdk-auth/oauth-node`).**

- O `main` agora é o `index.js`, o loader do NAPI-RS que escolhe o binário da
  plataforma (`sdk-auth-node.<plataforma>.node` ao lado dele, ou o pacote
  `@sdk-auth/node-<plataforma>`). Antes apontava direto para um
  `sdk-auth-node.node` sem plataforma.
- `npm run build` compila com `--platform`; o script `build:platform` saiu.
- O `@sdk-auth/oauth-node` ganhou o `index.js` que o `files` já listava.
- Os testes carregam o pacote (`require('..')`) quando `SDK_AUTH_NODE_BINDING`
  não está definido.
- Os dois pacotes passam a incluir `LICENSE-APACHE` e `LICENSE-MIT`.

**Metadados npm.** Todos os pacotes ganham `repository`, `homepage`, `bugs`,
`keywords` e `publishConfig` com `provenance: true`. Com provenance, o `npm
publish` só funciona dentro do GitHub Actions: uma publicação acidental da
máquina de alguém é recusada.

**React opcional na UI.** `react` continua peer de `@sdk-auth/ui`, mas agora é
opcional (`peerDependenciesMeta`). Apps Vue, Svelte ou sem framework deixam de
instalar React; quem usa os entrypoints `*/react` continua precisando dele.

### Plano v3, Fase 1.2 — `sdk-auth-axum`, grupo 1 (2026-12-07)

Crate novo, sem quebra para quem não o usa:

- `AuthUser` protege rotas axum com `Authorization: Bearer`.
- `browser::router` serve o `bff.yaml` para o `@sdk-auth/browser`: sessão,
  senha, segundo fator, cadastro, verificação de e-mail e reset de senha.
  As demais rotas respondem `404` até serem portadas, e `/capabilities` só
  anuncia o que existe.
- Estado das rotas: `MemoryBlobStore` (um processo) ou `RedisBlobStore`
  (feature `redis`, várias réplicas, `rediss://` obrigatório fora do loopback).

O BFF TS e o servidor Rust não compartilham store. Trocar um pelo outro
desloga os navegadores uma vez.

### Plano v3, Fase 1.2 — `sdk-auth-server` (2026-12-07)

Binário novo (`crates/sdk-auth-server`): o contrato do `bff.yaml` sem escrever
Rust. Veja o README do crate. Quem não o usa só sente as mudanças de API e do
catálogo abaixo.

**Catálogo `docs/config/env.schema.json` (quebra para quem lê o arquivo):**

- O consumidor `host` saiu. `SDK_AUTH_PUBLIC_ORIGIN`, `SDK_AUTH_BFF_KEY_B64`,
  `SDK_AUTH_BFF_KEY_ID`, `SDK_AUTH_BFF_INDEX_KEY_B64` e
  `SDK_AUTH_NETWORK_HASH_KEY_B64` agora são do consumidor `server`. Os nomes e
  o significado no BFF TS não mudaram.
- Variáveis novas (`server`):
  - `SDK_AUTH_REALM_ID`;
  - `SDK_AUTH_LISTEN_ADDR` e `SDK_AUTH_ADMIN_ADDR`;
  - `SDK_AUTH_BASE_PATH` e `SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST`;
  - `SDK_AUTH_RETIRED_BFF_KEY_B64` e `SDK_AUTH_RETIRED_BFF_KEY_ID`;
  - `SDK_AUTH_TRUSTED_PROXY_HOPS`;
  - `SDK_AUTH_DELIVERY_WEBHOOK_URL` e `SDK_AUTH_DELIVERY_WEBHOOK_SECRET`, mais
    `SDK_AUTH_DELIVERY_WEBHOOK_ALLOW_INSECURE_LOCALHOST` (desenvolvimento);
  - `SDK_AUTH_LOG` e `SDK_AUTH_LOG_JSON`.
- Formatos novos: `uuid`, `socket-address`, `url-path` e `webhook-secret`. O
  formato `integer` passou a significar "inteiro na faixa que a variável
  descreve", porque `SDK_AUTH_TRUSTED_PROXY_HOPS` aceita 0.

**APIs novas (sem quebra):**

- `sdk_auth::webhook::WebhookSender`: um POST assinado avulso, com o guard de
  SSRF dos webhooks de evento.
- `sdk_auth::env::migrate(&env)`, `plain_var` e `flag_var`: migrar o store
  configurado sem subir o SDK.
- `sdk_auth_axum::response`: `security_headers`, `json` e `problem`, para
  rotas próprias ao lado das do navegador.

**Para quem usa o BFF TS com `networkHash`:** o servidor Rust calcula o
fingerprint igual, mas, no IPv6, usa a rede `/64` (`2001:db8:1:2::/64`). Para
os dois travarem as mesmas redes, passe ao `networkHash` do TS o endereço
nesse mesmo formato.

### Plano v3, Fase 1.2 — conformidade, sessões da conta e imagem (2026-12-07)

**BFF TS (quebras pequenas):**

- `GET /sessions?cursor=<id>` com um cursor que o backend não conhece mais
  (a sessão acabou entre duas páginas) responde `400 invalid_request`.
  Antes respondia `401 authentication_failed`, como se o login tivesse caído.
- As rotas de passkey seguem `/capabilities` à risca:
  - `GET /passkeys`, `POST /passkeys/rename`, `POST /passkeys/revoke`,
    `POST /passkey/register/start` e `POST /passkey/register/complete`
    respondem `404` quando há `management` mas não há backend de passkeys,
    como `account.passkeys` já dizia. Uma passkey registrada assim não
    serviria para entrar. Quem gerencia passkeys na conta precisa configurar
    `passkeys`.
  - `POST /passkey/login/start` e `/passkey/login/complete`, sem backend de
    passkeys, respondem `404` antes de checar o CSRF, como as outras rotas
    opcionais. Antes, um pedido sem CSRF recebia `403`.

**`sdk-auth-axum` e `sdk-auth-server` (sem quebra):** rotas novas
`/account/security`, `/sessions`, `/sessions/revoke`,
`/sessions/revoke-others` e `/logout/all`. `/capabilities` passa a anunciar
`account.security`, `account.sessions` e `account.sessionRevocation`.

**Core (sem quebra):** `IdentityService::security_state`, o mesmo que o
`AuthService::account_security` legado, pela fachada.

**Novos no repositório:**

- `Dockerfile` do `sdk-auth-server` e `examples/server/compose.yaml`.
- `security/conformance`, que roda a mesma suíte HTTP contra o BFF TS e o
  servidor Rust (`npm run conformance`).

### Plano v3, Fase 1.2 — senha e MFA no servidor Rust (2026-12-08)

**BFF TS (quebra pequena):** nas rotas de gestão da conta, um
`InvalidInputError` do backend responde `400 invalid_request`, não mais
`401 authentication_failed`. O caso mais comum era trocar a senha por uma
fora da política: a interface dizia "prova não aceita" e o usuário redigitava
a senha atual, que estava certa. Também vale para ids malformados (um
`enrollmentId` ou o id de um dispositivo confiável).

**`sdk-auth-axum` e `sdk-auth-server` (sem quebra):**

- **Rotas novas:**
  - `/password/change` e `/password/set`;
  - `/mfa/totp/enrollment/start`, `/mfa/totp/confirm` e
    `/mfa/totp/replacement/start`;
  - `/mfa/recovery-codes/regenerate` e `/mfa/disable`;
  - `/mfa/trusted-devices` e `/mfa/trusted-devices/revoke`.
- `/capabilities` passa a anunciar `account.passwordChange`,
  `account.passwordSet` e `account.mfa`.
- **Configuração nova:** `BrowserConfig::totp_issuer` e, no servidor,
  `SDK_AUTH_TOTP_ISSUER`. É o nome que o app autenticador mostra; o padrão
  é o host da origem pública.

### Correções da auditoria (2026-12-22)

Sem mudança de esquema.

**Chave de API de conta bloqueada.** A chave pessoal deixa de autorizar enquanto
o dono estiver bloqueado ou com exclusão agendada, e volta quando o bloqueio
acaba.

**Senha nova fecha a troca de e-mail pendente.** Trocar ou redefinir a senha
consome a confirmação que estiver pendente. Os links de desfazer continuam
valendo. Quem tinha pedido a troca pede de novo.

**Código por e-mail numa conta nunca verificada.** Entrar com um código prova que
a caixa de entrada é sua, mas a conta pode ter sido criada por outra pessoa. Por
isso esse primeiro login apaga a senha e encerra sessões, dispositivos
confiáveis, passkeys e desafios pendentes. O link de redefinição de senha continua
valendo, porque vai para a mesma caixa. Quem se cadastrou com senha, nunca abriu
o link de verificação e entra por código define a senha outra vez em
`/password/set` (`setPassword`). Redefinir a senha não verifica o endereço. Conta
já verificada não muda. Conta com TOTP também não: o login por código continua
recusado (limite descrito em [THREAT_MODEL](THREAT_MODEL.md)).

**Store próprio.** Tudo na mesma transação e com a conta travada:

- `replace_email_change` recebe o `session_id` de quem pediu, entre `realm_id` e
  `challenge`. `SetInitialPassword` e `DisableAccount` também o trazem; em
  `DisableAccount` ele é `None` quando a administração bloqueia a conta. Recuse
  com `INVALID_CREDENTIALS` se a sessão foi revogada ou expirou.
- `change_password` e `reset_password` consomem os desafios de confirmação
  (`EmailChangeKind::Confirm`) da conta.
- `EmailOtpStore::complete_email_otp` faz a limpeza da conta nunca verificada
  antes de criar a sessão nova. Ela inclui o TOTP e os códigos de recuperação que
  tenham sido confirmados enquanto o código era aceito. Conta bloqueada é recusada
  sem mudar nada.
- `authenticate_api_key` recusa a chave de uma conta desabilitada.
- O registro e o login de passkey travam a conta antes da cerimônia. O registro
  confere também a sessão que o começou.

Os contratos são `exercise_blocked_owner_key`,
`exercise_new_password_closes_email_change`,
`exercise_email_otp_ends_unproven_access`,
`exercise_email_otp_ends_unproven_totp`,
`exercise_email_otp_ends_unproven_passkey` e
`exercise_email_otp_of_a_blocked_account`, em `sdk_auth_testing::contracts`.

### Checklist

1. Gere duas chaves novas de 32 bytes no secret manager: `indexKey` do BFF e a
   chave do `networkHash`.
2. Configure `device` no `createAuthBff`, com o endereço vindo da sua lista de
   proxies confiáveis.
3. Ligue `onDeliveryError` nos adaptadores de entrega.
4. Ajuste literais de `AuthConfig` e `LoginAttemptPolicy`.
5. Se tiver store próprio, implemente `record_attempts`, `release_attempts` e
   `trusted_device_owner` e rode o contrato de throttling contra ele.
6. Avise que cada usuário vai entrar de novo uma vez depois do deploy do BFF.
