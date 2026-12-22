# ADR 0020 — Servidor Rust: `sdk-auth-axum` e `sdk-auth-server`

- Status: aceito para a linha 0.8 (plano v3, Fase 1.2)
- Data: 2026-12-07

## Contexto

O contrato de navegador (`docs/openapi/bff.yaml`) só tem uma implementação, o
BFF em TypeScript (`@sdk-auth/bff`), que roda em Node com o binding nativo.
Isso deixa de fora:

- apps Rust, que hoje montam rotas à mão sobre o `AuthKit`;
- apps Python, Go, PHP e outras, que precisariam de Node só para a auth;
- uma imagem Docker única, que é o caminho de instalação mais simples para quem
  não usa Node nem Rust.

## Decisão

### `crates/sdk-auth-axum` (biblioteca)

- **Proteção de API.** Extractor `AuthUser`, que valida
  `Authorization: Bearer <token opaco>` com `validate_access`, e checagem de
  permissão exata do IAM (`AuthUser::require`). Erros seguem o mesmo
  `problem+json` e o mesmo `ErrorCode::http_status()` do resto do SDK. O token
  nunca aparece em log nem em erro.
- **Rotas de navegador.** Um `Router` que implementa o `bff.yaml` com a mesma
  semântica do BFF TS:
  - cookies `__Host-`, `HttpOnly`, `Secure`, `SameSite`;
  - CSRF por token em header, mais `Origin` exato;
  - o navegador nunca recebe access nem refresh token: o cookie leva um
    identificador opaco, e os tokens ficam no servidor.
- **Stores.** Trait `AtomicBlobStore` (`put_if_absent`, `set`, `get`, `take`,
  `delete`), com implementações em memória e Redis. Os registros são cifrados
  com XChaCha20-Poly1305 e chaveados por BLAKE3 com chave
  (`SDK_AUTH_BFF_KEY_B64`, `SDK_AUTH_BFF_KEY_ID`, `SDK_AUTH_BFF_INDEX_KEY_B64`,
  as mesmas variáveis do catálogo). O formato não precisa ser legível pelo
  BFF TS: os dois nunca compartilham store.
- **Paridade incremental e honesta.** As rotas entram por grupos (sessão e
  senha primeiro; depois conta, MFA, passkeys, OAuth e flows). `GET
  /capabilities` só anuncia o que existe, e a UI esconde o resto. Rota ainda
  não portada responde 404, nunca uma imitação.

### `crates/sdk-auth-server` (binário)

- `serve`:
  - monta o `AuthKit::from_env()`;
  - abre o listener público, com as rotas de navegador, `/healthz` (processo
    vivo) e `/readyz` (`AuthKit::health_check`);
  - abre um listener de administração separado, por padrão em `127.0.0.1`.
    Ele fica vazio até a Fase 1.3.
- `migrate`: aplica as migrações do store configurado.
- `keygen --out <dir>`:
  - gera as chaves de 32 bytes do catálogo (`generate: random-32`), uma por
    arquivo com modo 0600, prontas para o padrão `_FILE`;
  - nunca escreve chave no stdout;
  - recusa sobrescrever arquivo existente.
- `health`: consulta o `/readyz` local e sai com 0 ou 1. É o `HEALTHCHECK` da
  imagem, que não terá shell nem curl.

### Conformidade

`security/conformance` é uma suíte caixa-preta por HTTP que recebe uma
`baseUrl`:

- cookies, CSRF, Origin;
- token nunca exposto;
- códigos de erro, limites de corpo e respostas genéricas.

Roda contra o BFF TS e contra o servidor Rust no CI. É ela que impede as duas
implementações de divergirem.

## Consequências

- **Duas implementações do mesmo contrato.** O custo é manter as duas; a
  conformidade e o `bff.yaml` como fonte única são o controle.
- **Imagem sem runtime.** A imagem do servidor não precisa de Node: um binário
  estático, base distroless e usuário não-root.
- **Proteção de API dentro do processo.** Apps Rust protegem as próprias rotas
  com o `AuthUser`, sem um BFF na frente.
- **O admin listener nasce vazio.** A credencial de máquina, o device flow e as
  aprovações em duas fases são decididos na Fase 1.3, em ADR próprio.

## Implementação — grupo 1 (2026-12-07)

**Pronto em `crates/sdk-auth-axum`:**

- `AuthUser` e `AuthUser::require`.
- `AtomicBlobStore` com `MemoryBlobStore` (limitado) e `RedisBlobStore`
  (feature `redis`), com `lease` além das operações acima.
- Registros cifrados (`BffKeys`), com a chave de armazenamento como AAD.
- Rotas: `/csrf`, `/capabilities`, `/session`, `/logout`, `/password`,
  `/mfa/complete`, `/register`, `/email/verification/request`,
  `/email/verify`, `/password/reset/request`, `/password/reset/complete`.
  As cinco últimas só existem com um `Delivery` configurado.

**Formato dos erros.** As rotas e o `AuthUser` respondem `{"error": código}`,
o formato do `bff.yaml`, e não `problem+json`. Um formato só para o navegador
e para a API.

**Onde o port difere do BFF TS, e por quê:**

| Caso | BFF TS | Rust |
|---|---|---|
| Falha ao descartar o dispositivo confiável recusado, depois do `202` | `503` com o desafio já gravado | segue com o `202`; a limpeza é best-effort |
| Falha ao apagar o desafio pendente depois do `complete_login` | `503`, com a sessão já criada no core | segue e instala a sessão; o desafio já foi consumido no core |
| Leitura sem lease encontra o access token expirado (salto de relógio) | refresh fora do lease | cai no caminho com lease, sem apagar a sessão |
| Visão pública depois de um refresh | `inspectAccess` extra | usa o resultado do refresh: uma ida ao banco a menos |
| `HEAD` numa rota `GET` | `405` | o axum responde como `GET`, sem corpo |
| Origem da URL da requisição | comparada com a origem pública | o axum só vê o caminho; o `Origin` das mutações continua exato |
| Guards (verificação humana, senha vazada) | opcionais | ainda não portados; `/capabilities` diz `null` e `false` |

**Provas.**

- Teste de mutação do lease: sem ele, oito leituras concorrentes reapresentam
  o mesmo refresh token e o core revoga a sessão. Com ele, passam, tanto na
  memória (com atraso de leitura) quanto no Redis real.
- Contrato único do `AtomicBlobStore`, rodado contra memória e Redis:
  - `put_if_absent` e `take` atômicos com 16 tarefas;
  - expiração;
  - exclusão por lease e liberação no `Drop`;
  - read-modify-write serializado.

## Implementação — grupo 2 (2026-12-07): `sdk-auth-server`

**Pronto.** O binário tem `serve`, `migrate`, `keygen --out <dir>` e `health`,
como decidido acima. Ficou numa crate com `lib` e `bin`, para os testes de
integração subirem o servidor de verdade em portas efêmeras (`app::start`).

**Decisões tomadas na implementação:**

- **Entrega dos links por webhook.** O servidor não tem mailer. Cadastro,
  verificação de e-mail e reset postam o link em
  `SDK_AUTH_DELIVERY_WEBHOOK_URL`, no formato Standard Webhooks, assinado com
  `SDK_AUTH_DELIVERY_WEBHOOK_SECRET` (`whsec_`).
  - A conexão passa pelo mesmo guard de SSRF dos webhooks de evento: endereço
    público, conexão presa ao IP checado, sem redirect nem proxy, só `https`.
    Para isso, o `sdk-auth` ganhou o `WebhookSender` (envio avulso).
  - São duas novas tentativas, depois de 2 s e 10 s, só para erro transitório,
    com o mesmo `webhook-id`.
  - Sem webhook, essas rotas respondem `404`, como no `sdk-auth-axum`.
- **Endereço do cliente.**
  - O fingerprint de rede é o `networkHash` do BFF TS, provado por vetor
    calculado pela função TS.
  - O IPv6 conta por `/64`.
  - A origem é o peer TCP ou, com `SDK_AUTH_TRUSTED_PROXY_HOPS=n`, a n-ésima
    entrada do `X-Forwarded-For` a partir da direita.
  - Cabeçalho ausente, curto ou inválido resulta em nenhum fingerprint: falha
    fechada, e o lock cobre a conta inteira.
- **Admin só em loopback.** Um `SDK_AUTH_ADMIN_ADDR` fora do loopback é
  recusado na partida, não só desaconselhado. `off` desliga o listener.
- **`/readyz`** roda as sondas no máximo uma vez por segundo, sob um lock, e
  cada passada tem limite de 2 s. Assim o endpoint público não serve para
  carregar o banco.
- **`keygen`.**
  - Também grava o segredo do webhook de entrega e imprime um
    `SDK_AUTH_REALM_ID` novo (não é segredo).
  - Chaves que só funcionam com outra variável (privacidade do Redis, OTP por
    e-mail, webhook) são gravadas, mas as linhas saem comentadas com o
    pré-requisito. Assim, colar a saída inteira sobe o servidor, em vez de
    falhar por "variáveis que andam juntas".
- **Operação.**
  - Cada requisição tem limite de 30 s.
  - Depois de `SIGTERM` ou Ctrl-C, as requisições em andamento têm 20 s.
  - Sessões expiradas são purgadas a cada 15 min, com retenção de 7 dias.
  - O log tem só método, rota (template), status e duração.
- **Catálogo.** As variáveis que eram do consumidor `host` passaram a ter um
  leitor Rust e viraram `server`, com as mesmas semânticas no BFF TS. O teste
  do catálogo exige que o servidor leia exatamente as variáveis `server`, e um
  teste do servidor exige que o `keygen` cubra toda variável `random-32` do
  catálogo.

**Faltava depois deste grupo** (o grupo 3 fez a conformidade, as sessões da
conta e a imagem):

- A suíte `security/conformance` contra o BFF TS e o servidor.
- Os grupos de rotas restantes: conta, sessões, MFA, passkeys, OAuth e flows.
- A imagem Docker (Fase 2.4).

**Provas.**

- 30 testes no crate do servidor:
  - configuração;
  - fingerprint de rede, incluindo o vetor do TS e o `X-Forwarded-For`
    forjado;
  - `keygen` (sem sobrescrita, sem chave no stdout, tudo ou nada);
  - prontidão com cache e timeout;
  - webhook assinado e verificado, retry com o mesmo id, sem retry para `4xx`
    e guard recusando o loopback;
  - servidor real em portas efêmeras: saúde, 404 e 405 em JSON, cabeçalhos de
    segurança, `Origin` errado recusado antes do core, admin vazio e
    desligamento dos dois listeners.
- Smoke do binário contra o PostgreSQL 5433 (banco novo) e o Redis 6380:
  - `migrate` idempotente;
  - `/readyz` 200;
  - login desconhecido com 401 pelo core;
  - Redis inacessível impede a partida;
  - nenhuma chave nos logs.

## Implementação — grupo 3 (2026-12-07): conformidade, sessões da conta e imagem

**`security/conformance`.** Suíte caixa-preta por HTTP cru, rodada com
`describe.each` sobre os dois alvos:

- **`typescript`:** `createAuthBff` com `toNodeHandler`, sobre o binding
  nativo e SQLite temporário, com a gestão de conta completa.
- **`rust`:** o binário `sdk-auth-server`, em memória. Os links de cadastro e
  reset chegam a uma caixa de correio local por webhook, e a caixa confere a
  assinatura Standard Webhooks de cada entrega.

O cliente é HTTP cru, e não `fetch`, para poder mandar o que um atacante manda:
`Origin` ausente ou repetido, CSRF repetido, cookie duplicado. Um alvo
escolhido que não sobe falha a execução; nada é pulado em silêncio.

**Capacidades honestas.** A suíte confere, em cada alvo, que toda capacidade
anunciada em `/capabilities` responde e que toda capacidade desligada
responde `404`. Ela achou dois desvios no BFF TS, ambos corrigidos:

- **Passkeys da conta sem backend de login por passkey.** Listar, renomear,
  revogar e registrar passkey respondiam com `management` sem backend de
  passkeys, enquanto `account.passkeys` dizia `false`. O registro criava uma
  credencial que não serviria para entrar. Agora as cinco rotas respondem
  `404` nesse caso.
- **Ordem das checagens no login por passkey.** Sem backend, o login
  respondia `403` a um pedido sem CSRF, em vez de `404`. A capacidade passou
  a vir antes, como nas outras rotas opcionais.

**Sessões da conta no Rust.** Rotas novas, com o mesmo contrato do TS:
`/account/security`, `/sessions`, `/sessions/revoke`, `/sessions/revoke-others`
e `/logout/all`. `/capabilities` passou a anunciar `account.security`,
`account.sessions` e `account.sessionRevocation`.

- **Leitura sob o lease.** Toda rota lê a sessão do navegador sob o lease
  dela (`resolve_locked`) e usa o access token já renovado. Uma renovação
  concorrente não reapresenta o refresh token.
- **Revogação.** Revogar de novo uma sessão já revogada responde `204`
  (idempotente), nos dois alvos e nos três stores. Um id que a conta não tem
  responde `404`, sem distinguir "não existe" de "é de outra conta".
- **Paginação.** Sessões ativas, da mais nova para a mais antiga, 32 por
  página, como o binding Node.
- **Cursor de sessão que acabou.** Respondia `401 authentication_failed` no
  TS (o `InvalidInputError` herda de `AuthenticationRejectedError`), o que
  faria o navegador achar que perdeu o login. Agora responde
  `400 invalid_request` nos dois.
- **Core.** `IdentityService::security_state` expõe na fachada o que só
  existia no `AuthService` legado.

**Imagem Docker (Fase 2.4).**

- **Build:** multi-stage, com cross-compile no estágio de build (sem QEMU)
  para `linux/amd64` e `linux/arm64`.
- **Runtime:** distroless `cc-debian13:nonroot`, usuário 65532, sem shell.
  Funciona com sistema de arquivos somente leitura. (Na 0.9 a base passou de
  `cc-debian12` para `cc-debian13`: a imagem do Debian 12 ainda trazia o
  `libssl3` 3.0.20, com o CVE-2026-84782, e o binário compilado no bookworm
  roda na glibc 2.41 do Debian 13.)
- **Saúde:** `HEALTHCHECK` com o próprio `sdk-auth-server health`.
- **Imagens base:** fixadas por digest de índice multi-arquitetura. O
  Dependabot atualiza só os digests; a versão do Rust acompanha o
  `rust-toolchain.toml`.
- **Exemplo de compose:** `examples/server/compose.yaml`, com PostgreSQL e
  Redis num namespace de rede compartilhado, como um pod. Banco e Redis só
  escutam em `127.0.0.1` do pod. O servidor fala com eles por esse loopback,
  e só a porta do servidor é publicada, no loopback do host. As chaves vão
  para um volume nomeado, montado somente leitura no servidor.

**Faltava depois deste grupo:** os grupos de rotas de troca de senha, MFA,
passkeys, OAuth e flows no Rust (o grupo 4 fez senha e MFA).

**Provas.**

- **Conformidade:** 70 casos, 35 por alvo, todos passando nos dois.
- **Rust:** 36 testes no `sdk-auth-axum` e 30 no `sdk-auth-server`, com os
  serviços de teste. Dois são novos:
  - o ciclo das sessões da conta;
  - leituras concorrentes que renovam o access token sob o lease.
- **TypeScript:** BFF com 130 testes e o pentest com 15.
- **Imagem:**
  - `linux/amd64` com 57 MB, usuário `65532:65532`, sem avisos do linter
    do Dockerfile;
  - `linux/arm64` gerada por cross-compile, com `--version` rodando sob
    emulação.
- **Compose de exemplo:**
  - subiu saudável, e `/readyz` respondeu `200`;
  - login desconhecido recebeu `401` pelo PostgreSQL;
  - PostgreSQL e Redis não responderam de fora do pod;
  - nenhuma das 7 chaves e nem a senha do banco apareceram nos logs.

## Implementação — grupo 4 (2026-12-08): senha e MFA

**Rotas novas no Rust**, com o contrato do TS:

- `/password/change` e `/password/set`;
- `/mfa/totp/enrollment/start`, `/mfa/totp/confirm` e
  `/mfa/totp/replacement/start`;
- `/mfa/recovery-codes/regenerate` e `/mfa/disable`;
- `/mfa/trusted-devices` e `/mfa/trusted-devices/revoke`.

`/capabilities` passou a anunciar `account.passwordChange`,
`account.passwordSet` e `account.mfa`.

**Decisões.**

- **Ordem das checagens.** Corpo, depois sessão (sob o lease), depois core,
  como no TS. Ids que precisam de parse (`enrollmentId`, id do dispositivo)
  são lidos depois da sessão, para que um pedido anônimo responda `401`
  igual nos dois lados.
- **Erro de entrada é `400` nos dois lados.** No TS, o
  `withManagementSession` tratava `InvalidInputError` como prova recusada
  (`401`), porque ele herda de `AuthenticationRejectedError`. Uma senha nova
  fora da política parecia senha atual errada. Agora é `400 invalid_request`
  nas rotas de gestão, e a UI ganhou uma mensagem para esse código.
- **Encerramento.** Trocar a senha e desligar o MFA encerram a sessão do
  navegador e descartam desafio e fluxo pendentes, como no TS.
- **Dispositivo confiável.** A instalação do cookie virou um auxiliar
  (`install_trusted_device`), usado pelo login e pela confirmação do TOTP.
  Revogar o dispositivo deste navegador apaga o registro e o cookie.
- **Issuer do TOTP.** `BrowserConfig::totp_issuer` (até 80 caracteres, o
  limite do core), com padrão no host da origem. No servidor,
  `SDK_AUTH_TOTP_ISSUER`, validada na partida.
- **Segredos em objetos aninhados.** O corpo JSON passou a ser apagado em
  todos os níveis ao sair de escopo; a prova de `/password/set` leva senha.

**Ainda falta nesta fase:** passkeys, OAuth, flows, OTP por e-mail, troca de
e-mail, exclusão, exportação e identidades vinculadas, no Rust. **Feito na
0.11**, cada grupo desligado até a instalação ter o que ele precisa (entrega dos
links, provedor, domínio de passkey, plano de passos). Continuam só no BFF
TypeScript `/password/reset/code/*` e `/account-pair`, como diz o contrato.

**Provas.**

- **Conformidade:** 74 casos, 37 por alvo. Os dois novos, por alvo:
  - sem sessão é `401`, e corpo malformado é `400`, em todas as rotas;
  - o ciclo completo com TOTP calculado de verdade (cadastro, código errado,
    login com segundo fator, dispositivo confiável pulando o fator e
    rotacionando, códigos de recuperação de uso único, troca de senha e
    MFA desligado).
- **Rust:** 39 testes no `sdk-auth-axum` (3 novos: o ciclo pelo roteador e
  dois unitários da prova e do segundo fator) e 30 no `sdk-auth-server`
  (issuer válido, longo demais e com caractere de controle).
- **TypeScript:** BFF com 130 testes (a troca de senha fora da política agora
  é `400` e mantém a sessão), UI com 77, pentest com 15. Orçamento de bundle
  dentro do limite.
