# Análise de arquitetura e plano de melhorias — 2026-12-06

- Escopo: todo o workspace (16 crates Rust, binding N-API, BFF/browser/UI em
  TypeScript, migrations, CI e distribuição).
- Método: leitura do código atual (worktree, inclusive mudanças não
  commitadas), `cargo check --all-targets` dos membros padrão (exit 0) e
  revisão paralela por camada. Toda afirmação abaixo cita o arquivo; onde algo
  não foi executado, isso está dito.
- Não é auditoria de segurança externa nem certificação.

## 1. Resumo

O núcleo de segurança está acima da média. Ele usa tokens opacos e
revogáveis, Argon2id e refresh com detecção de replay. Login e MFA não criam
sessão parcial. O linking federado exige prova explícita, o BFF mantém o
browser sem bearer e os mesmos contratos rodam em Memory, SQLite e
PostgreSQL. Isso deve ser preservado.

As lacunas estão em quatro áreas:

1. **Ciclo de vida da conta incompleto.** Não existe exclusão de conta, troca
   de e-mail, suspensão, timeout por inatividade nem "sair dos outros
   dispositivos". O "sair de todos" existe no core, mas não chega ao Node, ao
   BFF nem à UI.
2. **Instalação pesada e pouco modular.** Não havia um crate único. O
   integrador escolhia e compunha 5–7 crates à mão, e o pacote npm nativo não
   instala em nenhuma plataforma além de linux-x64-gnu.
3. **Hot paths caros.** No PostgreSQL, cada requisição autenticada faz cerca
   de 5 idas ao banco, com lock e escrita de linha. Várias tabelas crescem
   sem limite.
4. **Poucos métodos de login** frente ao pedido. Existem senha, OTP por
   e-mail, passkey (só com e-mail), TOTP e 5 provedores sociais. Faltam push,
   magic link, SMS, QR, device flow, passkey sem e-mail, One Tap e SAML.

## 2. O que já foi feito nesta passagem

| Mudança | Arquivos | Verificação |
|---|---|---|
| Novo crate único `sdk-auth` com features por método de login e por store, `AuthKit` (builder de 5 linhas), helpers de chaves/env e de storage, lista `methods()` para a UI mostrar só os botões que funcionam | `crates/sdk-auth/**` | clippy `-D warnings` em 16 combinações de features; 19 testes com `portable-full` (Memory, SQLite, OTP, provedores), exemplo executado de ponta a ponta |
| Argon2 fora das threads do runtime async (`OffloadedPasswordEngine`, feature `tokio`) | `crates/sdk-auth/src/offload.rs` | testes em runtime current-thread, multi-thread e sem runtime |
| `VaultKey::id()` (aditivo) | `crates/sdk-auth-crypto/src/lib.rs` | — |
| **Bug corrigido:** desligar MFA mostrava "A prova não foi aceita" mesmo com sucesso | `packages/ui/src/connect-account.ts`, teste em `auth-mfa.test.ts` | teste de regressão; `ui:test` 64/64 |
| **Bug corrigido:** senha fora da política no cadastro respondia 204 ("verifique seu e-mail") sem criar conta; no reset, aparecia como "link inválido" | `packages/bff/src/{index,node}.ts`, teste em `index.test.ts` | teste de regressão; `bff:test` 95/95, pentest local 15/15 |

### Por que o `sdk-auth` não entrou em `default-members`

O job zero-setup do CI roda `cargo test --all-features` nos membros padrão
(`.github/workflows/ci.yml:24`). Com o crate ali, `--all-features` ligaria
`passkey`, que exige OpenSSL, e quebraria esse job. O crate fica em `members`
e ganha um job próprio com `--features portable-full` nos três sistemas.

### Detalhe dos dois bugs

- **MFA:** o BFF revoga todas as sessões ao desligar o MFA
  (`packages/bff/src/index.ts`, `disableMfa`). O conector chamava `refresh()`
  logo depois, recebia 401 e o `run()` exibia a mensagem de prova recusada.
  Agora ele marca o estado conhecido e chama o novo `onMfaDisabled`, que no
  Account Center leva a `onSignedOut`.
- **Política de senha:** `translateNativeError` mapeava `INVALID_INPUT` e
  `CONFLICT` para o mesmo `AuthenticationRejectedError`
  (`packages/bff/src/node.ts`), e o cadastro engole esse erro para não revelar
  e-mails existentes. Agora `INVALID_INPUT` vira `InvalidInputError`, uma
  subclasse do mesmo erro, de modo que os outros handlers não mudam.
  - O cadastro e o reset passam a responder `400 invalid_request`, código já
    documentado no OpenAPI.
  - Isso é seguro porque o core valida a política antes de qualquer consulta
    à conta (`crates/sdk-auth-core/src/service.rs`, `register` e
    `reset_password`), e os stores só devolvem `Conflict` em `create_user`.

## 3. Arquitetura atual (resumo)

```
Browser/UI ──same-origin──► @sdk-auth/bff ──N-API──► sdk-auth-node ──► sdk-auth-core
                                │                                        │
                       stores cifrados (Redis)           ports ─► memory | sqlite | postgres
                                │                                        │
                       @sdk-auth/oauth-node ──► sdk-auth-oauth    redis (rate limit)
                                                                  webauthn (OpenSSL)
Novo: sdk-auth (crate único) ──► core + adapters selecionados por feature
```

Pontos fortes a manter:

- Core sem I/O, ports segregadas, Unit of Work obrigatória (`sdk.rs:21-29`,
  `:305`).
- Resolvedor de identidade puro e testável (`identity.rs`).
- Mesmo pacote de contract tests para os três stores.
- Avaliação de assurance conservadora (`sdk-auth-types`, `Session::assurance`).
- Defesas do BFF: Origin, Sec-Fetch-Site, CSRF double-submit, cookies
  `__Host-` e allowlists de resposta.

## 4. Achados e melhorias, do básico ao avançado

Prioridade: **P0** = corrigir antes de qualquer beta; **P1** = próximo ciclo;
**P2** = depois.

### 4.1 Sistemas de conta (logout, exclusão e afins)

| Sistema | Core | Node | BFF | Browser | UI | Prioridade |
|---|---|---|---|---|---|---|
| Logout do dispositivo atual | ✅ `facades.rs:236` | ✅ | ✅ `/logout` | ✅ | ❌ sem botão | P1 |
| Sair de **todos** os dispositivos | ✅ `revoke_all` | ❌ | ❌ | ❌ | ❌ | **P0** (já existe no core) |
| Sair dos **outros** dispositivos | ❌ | ❌ | ❌ | ❌ | ❌ | P1 |
| Listar/revogar sessão | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| **Excluir conta** | ❌ | ❌ | ❌ | ❌ | ❌ | **P0** |
| **Trocar e-mail** | ❌ | ❌ | ❌ | ❌ | ❌ | **P0** |
| Suspender/bloquear conta (admin) | ❌ | ❌ | ❌ | — | — | P1 |
| Timeout por inatividade | ❌ (só TTL absoluto) | — | — | — | — | P1 |
| Definir senha em conta só social/OTP | ❌ (exige senha atual) | — | ❌ | ❌ | ❌ | P1 |
| Ativar TOTP sem senha (contas passwordless) | ❌ (`BeginTotpEnrollmentRequest.password`) | — | ❌ | — | — | P1 |
| Tela de consumo do link de verificação | ✅ core | ✅ | ✅ | ✅ | ❌ | P1 |
| Reset de senha por código | ✅ | ✅ | ✅ (fora do OpenAPI e de `/capabilities`) | ❌ | ❌ | P1 |
| Exportar meus dados (LGPD/GDPR) | ❌ | ❌ | ❌ | ❌ | ❌ | P2 |
| Perfil (nome, avatar, metadata) | ❌ (`User` só tem e-mail) | — | — | — | — | P1 |
| Username e telefone como identificadores | ❌ | — | — | — | — | P2 |

#### Exclusão de conta — desenho proposto (P0)

Não é um `DELETE FROM users`. A revisão do schema mostrou:

- **O que a cascata já resolve:** sessions, tokens, challenges, fatores MFA,
  trusted devices, passkeys e identidades federadas já têm `ON DELETE CASCADE`
  (`postgres/migrations/0001_v6.sql:50-259`, `0002_v7.sql:17,36`).
- **O que ficaria órfão:** `email_otp_challenges`, `login_attempts` (guarda o
  e-mail cru, `0001_v6.sql:88-95`), papéis IAM, API keys e
  `auth_flow_receipts`. Esta última contém um envelope selado com o JSON do
  usuário, e-mail incluído.
- **O que deve ficar:** audit e outbox guardam só UUIDs, então o histórico
  append-only sobrevive sem PII.
- **Risco de deadlock no PostgreSQL:** três caminhos travam a linha filha
  antes do usuário. São eles `rotate_refresh` (`session.rs:86-119`),
  `consume_email_verification` (`identity.rs:284-324`) e
  `complete_federated_link` (`federation.rs:105-142`). Um delete em cascata
  ingênuo pode gerar deadlock (40P01) com eles.

Plano:

1. **Core:** `IdentityService::delete_account(DeleteAccountRequest)`.
   - Exige prova fresca: senha + segundo fator se houver MFA, ou sessão forte
     recente (passkey/MFA dentro de `passkey_management_max_age`) para contas
     sem senha.
   - Recusa se o usuário for o último `realm_owner` (`iam.rs:405`).
   - Emite `AuthEventKind::AccountDeleted` com payload `{}`, para o host apagar
     os dados da aplicação dele.
2. **Port:** `IdentityStore::delete_user` com implementação padrão
   `Unsupported`, o que não quebra adapters de terceiros.
3. **PostgreSQL, em uma transação:**
   - Antes, migrar os três caminhos acima para `lock_user` primeiro e
     revalidar depois.
   - Ordem: `lock_realm` → `lock_email` → `users FOR UPDATE`.
   - Gravar tombstones e apagar os receipts.
   - Apagar refresh/access/sessions (mesma ordem do `rotate_refresh`), depois
     OTP, `login_attempts`, papéis IAM e API keys, e só então `users`.
   - Retry limitado em 40P01/40001.
4. **SQLite:** a mesma sequência em `immediate()`. Não há risco de deadlock
   porque é uma conexão só.
5. **Memory:** `retain` nos mapas indicados pela revisão. Atenção ao mapa
   global `passkey_credential_ids` (`memory/src/lib.rs:94`).
6. **Contrato:** casos para cascata completa, linhas órfãs, corrida com
   login/refresh/callback, último owner e e-mail reutilizável após a exclusão.
7. **Superfície:** Node, BFF `POST /account/delete` (prova fresca + CSRF),
   browser e uma "zona de perigo" no Account Center.
8. **Alternativa mais segura:** em duas fases. A fase A grava `disabled_at` e
   revoga tudo, o que também serve de suspensão. A fase B, após um prazo de
   arrependimento configurável, faz o purge.

#### Troca de e-mail — desenho proposto (P0)

- Nova tabela `pending_email_changes` com FK em cascata.
- Fluxo: confirmar o novo endereço → advisory lock nos dois e-mails em ordem
  → `lock_user` → atualizar → consumir todos os challenges dos dois
  endereços → notificar o e-mail antigo com um link de "não fui eu".
- **Dois perigos a corrigir junto:**
  - Os challenges não guardam o endereço (`0001_v6.sql:76-85`). Hoje, um
    token de verificação antigo verificaria o novo e-mail.
  - `change_password` e `reset_password` leem o e-mail antes do lock
    (`identity.rs:88-99`, `:354-366`).

#### Inatividade e "sair dos outros" (P1)

- **Timeout por inatividade:** adicionar `session_idle_timeout:
  Option<Duration>` no `AuthConfig`. O predicado `last_seen_at > now - idle`
  entra nas mesmas queries de `validate_access` e `rotate_refresh`. Hoje o
  store atualiza `last_seen_at` antes de devolver a sessão
  (`memory/src/lib.rs:892`, `postgres/src/session.rs:43`), então a checagem
  precisa estar no store, não no core.
- **Sair dos outros:** `SessionStore::revoke_other_sessions(user, keep)` em
  uma transação.

### 4.2 Métodos de login

| Método | Hoje | Nível de segurança | Esforço | Observação |
|---|---|---|---|---|
| E-mail + senha | ✅ | AAL1 | — | — |
| OTP por e-mail | ✅ | não classificado | — | `EmailOtpMode` |
| TOTP + recovery codes | ✅ | AAL2 | — | — |
| Passkey (com e-mail) | ✅ (OpenSSL) | AAL2, resistente a phishing | — | — |
| **Passkey sem e-mail** (discoverable + autofill/conditional UI) | ❌ `BeginPasskeyLoginRequest.email` obrigatório (`webauthn.rs:521`) | idem | M | Maior ganho de UX entre os métodos fortes |
| Google, Microsoft (pessoal/empresa/tenant), GitHub, Apple, LinkedIn | ✅ | AAL1 (federado) | — | Apple exige o host gerar o JWT ES256 |
| Qualquer OIDC (Keycloak, Okta, Auth0, Zitadel, GitLab) | ✅ via `OidcProviderConfig::new` | — | — | Agora exposto como `.oidc(..)` no `AuthKit` |
| Facebook, Discord, GitLab OAuth2 | catálogo apenas (`catalog.rs`) | — | S cada | Adapter OAuth2 genérico com endpoint de perfil configurável resolve os três |
| Google One Tap / FedCM | ❌ | — | M | Opcional e lazy, com `g_csrf_token` |
| **Magic link** | ❌ | não classificado | M | Ligado ao browser que pediu, single-use, TTL curto; reaproveita o `EmailOtpStore` |
| **Login por push no celular** | ❌ | AAL2 se o app usar chave de dispositivo com UV | L | Desenho em 4.2.1 |
| Login por QR (celular logado aprova o desktop) | ❌ | idem push | M depois do push | Mesmo motor do push |
| Device Authorization Grant (RFC 8628: TV, CLI) | ❌ | — | M | `user_code` curto, polling com `slow_down` |
| SMS / WhatsApp OTP | ❌ | "restrito" pelo NIST (SIM swap) | M | Só como fallback; port `SmsSender` do host |
| SAML 2.0 SP / SCIM | ❌ | — | L | Roadmap Marco 6; crate isolado |
| Usuário anônimo/convidado com upgrade | ❌ | — | M | Linking explícito ao virar conta |
| Sign-In with Ethereum (EIP-4361) | ❌ | — | M | Só se houver demanda |
| Impersonation administrativa | ❌ | — | M | Consentimento, banner, TTL curto, audit |

#### 4.2.1 Login por push — desenho

O modelo é o de Microsoft Authenticator e Duo, com proteção contra "MFA fatigue":

1. **Registro do dispositivo.** O app móvel, já autenticado, gera um par de
   chaves no Secure Enclave/StrongBox e registra a chave pública mais o
   `push_token` (APNs/FCM). Tabela `push_devices`, com cascata no usuário.
2. **Pedido.** O browser informa o e-mail. O core cria um
   `push_challenge` com TTL de 2 min, um número de 2 dígitos para
   *number matching*, o IP/cidade aproximados e um vínculo com o cookie do
   browser que pediu. O host entrega o push por uma port `PushNotifier`. O
   SDK não fala com Apple ou Google diretamente.
3. **Aprovação.** O app mostra o número, o local e o dispositivo. O usuário
   digita o número exibido no browser e confirma com biometria. O app assina
   `(challenge_id, número, nonce)` com a chave do dispositivo, e o core
   valida a assinatura e o número.
4. **Conclusão.** O browser faz polling ou SSE no BFF. A sessão nasce na
   mesma transação que consome o challenge, como já acontece hoje.
5. **Limites.** Rate limit por conta e por dispositivo, "não fui eu", que
   revoga o dispositivo e notifica, e nunca aprovar sem o número.
6. **Assurance.** Posse (chave do dispositivo) + inerência (biometria), mas
   não resistente a phishing, porque o usuário pode aprovar um site falso.
   Passkey continua sendo o padrão recomendado.

A feature Cargo seria `push`, e a do npm `@sdk-auth/bff` teria a rota
`/push/*`. O app móvel é do integrador; o SDK fornece o protocolo e um
exemplo Kotlin/Swift.

### 4.3 Recuperação de conta

- Já funcionam o reset por link e por código, os recovery codes e a regra
  "reset não desliga MFA".
- Falta o fluxo para quem **perdeu o segundo fator e os recovery codes**:
  recuperação assistida com espera, aviso ao e-mail e audit.
- Falta um e-mail/telefone de recuperação secundário (P2).
- Falta checar senha vazada (HIBP k-anonymity) como port opcional (P1).
- **Gap de UX:** contas só sociais não têm "definir senha", apenas o reset.

### 4.4 Desempenho

| Problema | Evidência | Correção | Prioridade |
|---|---|---|---|
| `validate_access` em toda requisição: BEGIN, `SELECT … FOR UPDATE`, `UPDATE last_seen_at`, COMMIT e mais uma busca do usuário (~5 idas) | `postgres/src/session.rs:22-54`, `core/src/service.rs:1832-1868` | Um `UPDATE … FROM access_tokens JOIN users … RETURNING`. Só regravar `last_seen_at` se estiver mais velho que ~60 s; sem `FOR UPDATE` | **P0** |
| SQLite: uma conexão atrás de mutex; `validate_access` abre `BEGIN IMMEDIATE`, então todas as requisições fazem fila no lock de escrita | `sqlite/src/lib.rs:416-454`, `:1400` | Pool de leitores + 1 escritor; leitura sem `IMMEDIATE` | P1 |
| Login com senha: ~23 idas em 4 transações | `postgres/src/rate_limit.rs:20-135`, `password_login.rs:352-383` | Juntar a busca do fator TOTP na query do usuário; rate limit em 1 statement | P1 |
| Argon2 rodando nas threads do executor async | todos os `async fn` do core chamam `password_engine` de forma síncrona | **Feito:** `OffloadedPasswordEngine`. Falta usar no binding Node | P1 |
| Tabelas sem limpeza: sessions, access/refresh tokens (~4.300 linhas por sessão "lembrar-me" de 30 dias), challenges consumidos, outbox entregue, `login_attempts` com e-mail cru (cresce com e-mails aleatórios) | revisão do schema | `purge_expired(now, limit)` em lotes, chamado por job do host; hash do `subject` como o Redis já faz | **P0** (crescimento e privacidade) |
| Índices faltando: `expires_at` nas tabelas de token/challenge, `passkey_ceremonies(expires_at)`, `email_otp_challenges(realm_id,user_id)`, `auth_flow_receipts(session_id)`, `outbox(delivered_at)` | migrations | Migration v14 | P1 |
| Purge de cerimônias de passkey global, sem realm, sem limite e dentro da transação do usuário | `postgres/src/passkey.rs:28,52` | Mover para `purge_expired` | P1 |
| N+1 na redação de receipts (2 statements por linha) | `postgres/src/password_login.rs:122-145` | Um CTE | P2 |

### 4.5 Rodar em qualquer sistema

| Bloqueio | Evidência | Correção |
|---|---|---|
| Passkeys exigem OpenSSL (`webauthn-rs` → `openssl-sys`) | ADR 0007 | Curto prazo: `openssl/vendored` só nos prebuilds. Médio prazo: segundo `WebAuthnEngine` em Rust puro atrás de feature, validado por fuzzing diferencial contra `webauthn-rs`, nunca como troca direta |
| ADR 0007 afirma que o build padrão não exige compilador C. **Está errado**: `ring`, `libsqlite3-sys` (bundled) e `blake3` usam `cc` | `docs/adr/0007…md:32`, `Cargo.lock` | Corrigir a ADR. Oferecer `sqlite-system` e `rustls-aws-lc`/`ring` como escolha |
| `tokio` com `macros` e `rt-multi-thread` forçados em todo crate pelo `[workspace.dependencies]` | `Cargo.toml:83` | `default-features = false` + `sync` no workspace; cada crate pede `rt`/`time`. Memory usa `std::sync::Mutex` |
| `rusqlite/bundled` e TLS fixos no workspace | `Cargo.toml:75,79` | Features `bundled`/`system`, `tls-webpki`/`tls-native-roots`/`tls-aws-lc` repassadas pelo `sdk-auth` |
| Core não compila para wasm32 (getrandom 0.2 sem `js`; `SystemClock` usa `Utc::now()`; ports `Send`) | `Cargo.toml:62,72`; `core/src/ports.rs:161-169` | Feature `wasm` no core (getrandom/js, `?Send`), `Clock` injetado; CI wasm para core/crypto/mfa. Argon2 recomendado tende a estourar CPU em edge |
| **Pacote npm nativo quebrado:** `main` aponta para `sdk-auth-node.node` e ignora o loader `index.js` multiplataforma; sem `napi.targets` nem `optionalDependencies`; LICENSE listados não existem | `crates/sdk-auth-node/package.json:5-12` | Workflow de release com matriz linux x64/arm64 (gnu e musl), macOS x64/arm64 e Windows x64/arm64, OpenSSL estático, `--provenance` e checksums |
| Binding Node liga todos os stores (sqlx + redis + SQLite) | `crates/sdk-auth-node/Cargo.toml:27-29` | Features `sqlite`/`postgres`/`redis`; dividir `lib.rs` (3,4 mil linhas) por domínio |
| Sem sidecar para outras linguagens | `docs/integrations/other-languages.md:14` cita um sidecar que não existe | `sdk-auth-server`: HTTP com OpenAPI interno (introspecção, authorize, IAM), imagem musl distroless e `migrate` como subcomando |

### 4.6 Instalação modular

**Antes**

```toml
sdk-auth-core = { git = "…" }
sdk-auth-crypto = { git = "…" }
sdk-auth-types = { git = "…" }
sdk-auth-memory = { git = "…" }   # ou sqlite / postgres
sdk-auth-oauth = { git = "…" }    # se quiser social
# + ~25 linhas compondo vault, Argon2, gerador de tokens e providers
```

**Agora**

```toml
sdk-auth = { git = "https://github.com/Ssw0rDd/Auth-Sdk", default-features = false,
             features = ["postgres", "google", "github", "email-otp", "tokio"] }
```

```rust
let auth = AuthKit::builder()
    .vault_key(keys::vault_key_from_env()?)
    .store(storage::postgres(url).await?)
    .google(id, secret, "https://app.example.com/auth/oauth/google/callback")
    .github(id, secret, "https://app.example.com/auth/oauth/github/callback", "my-app")
    .email_otp(EmailOtpMode::SignInOrSignUp)
    .email_otp_key(keys::email_otp_key_from_env()?)
    .build().await?;
auth.methods(); // Password, EmailOtp, Provider("google"), Provider("github")
```

Próximos passos:

- **Publicar no crates.io:** `publish = true`, pins internos em
  `[workspace.dependencies]`, metadados (`repository`, `readme`) e
  `description` no `sdk-auth-oauth`.
- **Dividir o `sdk-auth-oauth` em features `oidc`/`github`.** Quem usa só
  GitHub deixaria de compilar `openidconnect` e `rsa`, removendo a exceção
  RUSTSEC-2023-0071 do grafo. Hoje `github.rs` usa o `reqwest` e o PKCE
  re-exportados pelo `openidconnect`.
- **Mesmo padrão no npm:** um preset `createSdkAuth({ origin, database,
  secret, methods, providers })` que deriva sub-chaves e callbacks, mais
  adapters `@sdk-auth/bff/{express,fastify,next,hono}` e `npx sdk-auth init`.
- **Fazer o binding Node usar o `AuthKit`**, eliminando a segunda composition
  root (`crates/sdk-auth-node/src/lib.rs:2617-2701`).

### 4.7 Outros bugs e inconsistências encontrados (não corrigidos)

| Achado | Evidência | Impacto |
|---|---|---|
| `pending_events` difere entre stores. O PostgreSQL devolve eventos com lease vencido usando o relógio do banco; Memory e SQLite nunca devolvem eventos "claimed" | `postgres/src/journal.rs:13`, `sqlite/src/lib.rs:1895`, `memory/src/lib.rs:1450` | API depreciada, mas o comportamento diverge sem teste |
| `lock_user` devolve `storage_unavailable` quando o usuário sumiu | `postgres/src/mfa.rs:888` | Vira erro 503 em vez de credencial inválida, relevante quando a exclusão existir |
| `/capabilities` anuncia passkeys por `passkeys`, mas o registro de passkey só checa `management` | `packages/bff/src/index.ts` (`/capabilities` e `passkey/register`) | Anúncio inconsistente. **Corrigido em 2026-12-07:** as rotas de passkey da conta exigem o backend de passkeys (`MIGRATION-0.8.md`) |
| Contrato de sessão diverge: BFF omite `email`, OpenAPI marca obrigatório e browser rejeita `undefined` | `bff/src/index.ts`, `bff.yaml`, `browser/src/index.ts` | Quebra backends customizados |
| Pedido de reset por código só espera a entrega quando a conta existe | `packages/bff/src/password-reset-code.ts:50-56` | Diferença de tempo revela existência, a menos que o host enfileire a entrega |
| Exceções do `cargo deny` com revisão marcada para 2026-11-08, já vencida; `rustls 0.23.43` com 4 advisories (relatado em CU-095) | `deny.toml:8`, coordenação | Gate de segurança do CI falha |
| Troca de senha com política violada ainda aparece como "prova não aceita" | `withManagementSession` | UX. Pede taxonomia de erros (4.8). **Corrigido em 2026-12-08:** `InvalidInputError` responde `400 invalid_request` em toda a gestão da conta (`MIGRATION-0.8.md`) |

### 4.8 Estrutura do código

- **Arquivos monolíticos:**
  - `packages/bff/src/index.ts` (4,4 mil linhas, 41 `if` de rota e 19
    cópias do mesmo bloco de erro).
  - `crates/sdk-auth-sqlite/src/lib.rs` (6,2 mil linhas).
  - `crates/sdk-auth-node/src/lib.rs` (3,4 mil).
  - `crates/sdk-auth-core/src/service.rs` (3 mil).
  - Proposta: SQLite por port, espelhando o PostgreSQL; BFF com uma tabela de
    rotas `{método, caminho, port, capability}` que alimenta o roteador,
    `/capabilities` e um teste de conformidade com o OpenAPI.
- **Quatro contratos mantidos à mão** (tipos do BFF, do browser, da UI e o
  OpenAPI): gerar browser/UI a partir do `bff.yaml`.
- **Taxonomia de erros:** `run()` na UI descarta o código
  (`packages/ui/src/connect-shared.ts:9-23`), então 429, rede e 503 viram a
  mesma frase.
- **i18n e marca:** textos em português e a marca "SDK–AUTH / SECURE ENTRY"
  estão fixos nos componentes. Faltam uma API de mensagens/locale, um
  `showPassword` e o `syncCapabilities` ligado por padrão.
- **React:** é `peerDependency` obrigatória da UI, o que instala React até em
  apps Vue/Svelte. Deveria ser opcional via `peerDependenciesMeta`.
- **"Revogar todo o estado de credencial":** o mesmo bloco aparece 6 vezes
  nos stores. Extrair um `fence_user(tx, …)` antes de somar exclusão e
  suspensão.

### 4.9 Higiene de release

- Versões desalinhadas: Rust `0.6.0`, npm e OpenAPI `0.7.0-alpha.1`.
- CI sem `--locked` na maioria dos comandos, inclusive no job MSRV.
- `rust-version = 1.94` com toolchain fixada em 1.97.1, sem política escrita.
- Sem `cargo-semver-checks` para a API pública.

## 5. Roadmap sugerido

Cada onda termina com os contract tests nos três stores, a atualização do
OpenAPI e uma auditoria curta, seguindo o padrão do projeto.

**Onda 1 — fechar o básico (P0)**

1. Hot path do `validate_access` no PostgreSQL e `purge_expired` com job de
   exemplo.
2. Expor "sair de todos" no Node, BFF, browser e UI. Adicionar "sair dos
   outros" e um botão de logout.
3. Exclusão de conta (seção 4.1), começando pela correção da ordem de locks.
4. Troca de e-mail com challenges ligados ao endereço.
5. Taxonomia de erros BFF → UI e `password_policy` publicada em
   `/capabilities`.
6. `cargo update -p rustls -p quinn-proto`, revisão das exceções do `deny` e
   `--locked` no CI.

**Onda 2 — instalação e portabilidade**

1. Publicar o `sdk-auth` no crates.io (ou registry privado) e dividir
   `sdk-auth-oauth` em `oidc`/`github`.
2. Enxugar as features do workspace (`tokio`, `rusqlite`, TLS) e repassá-las
   pelo `sdk-auth`.
3. Prebuilds N-API para 8 alvos, com provenance, e `main` corrigido.
4. Preset `createSdkAuth` e adapters Express/Fastify/Next/Hono.
5. Binding Node sobre o `AuthKit`, com features por store.

**Onda 3 — mais métodos de login**

1. Passkey sem e-mail, com conditional UI.
2. Magic link.
3. Adapter OAuth2 genérico (Facebook, Discord, GitLab) e Google One Tap.
4. Device flow (RFC 8628).
5. Push com number matching (4.2.1) e login por QR.
6. Perfil e metadata, definir senha, TOTP sem senha.

**Onda 4 — avançado**

1. `sdk-auth-server` (sidecar HTTP + Docker) para Python, Go, Java e .NET.
2. Organizations/B2B, SAML e SCIM (Marcos 5–6 do roadmap).
3. Webhooks assinados sobre o outbox, OpenTelemetry e painel admin.
4. Backend WebAuthn em Rust puro e core em wasm para edge.
