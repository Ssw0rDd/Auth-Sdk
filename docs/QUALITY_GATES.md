# Quality gates

## Instalação reproduzível do workspace JavaScript

A raiz deste repositório é a única fronteira npm: `package.json` declara os
pacotes browser/BFF/UI, pentest e ambos os bindings como workspaces. Usar npm
11.16.0, fixado em `packageManager` e nos jobs de CI, e executar na raiz
`npm ci --ignore-scripts`. `.npmrc` bloqueia scripts de instalação por padrão;
builds/testes próprios são comandos explícitos, não hooks liberados em massa.
O build BFF também deve ser explícito antes de `npm pack`, pois `prepack` fica
bloqueado pela mesma política.

Somente `/package-lock.json` é autoritativo. O antigo lock aninhado do binding
foi preservado sem alteração de conteúdo em
`crates/sdk-auth-node/package-lock.legacy.json`; é histórico, não uma segunda
instalação suportada. O CI não reinstala dentro do binding e o Dependabot acompanha
a raiz. Não usar `--workspaces=false` nem regenerar o lock legado. Consumidores
externos usam o próprio gerenciador de pacotes e o próprio lockfile.

A transição de 20/09/2026 atualiza somente Vitest e seus pacotes 4.1.10→4.1.11
e o override js-yaml 4.3.1→4.3.2, sem modificar contratos ou dados. Antes de
instalar, comparar o grafo; depois, verificar instalação congelada, testes,
builds, auditoria e o binding realmente resolvido pelo consumidor. Rollback deve
reverter apenas estes hunks e o lock correspondente, preservando mudanças
anteriores no worktree; se restaurar o nome do lock legado, restaurar também a
política de CI da revisão correspondente. Versões vulneráveis não devem voltar
a ser publicadas. Nenhuma migração de banco é necessária.

Referências: [semântica do lockfile npm](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/),
[advisory Vitest](https://github.com/vitest-dev/vitest/security/advisories/GHSA-82fw-gwwq-j7x9)
e [advisory js-yaml](https://github.com/nodeca/js-yaml/security/advisories/GHSA-2883-xcg3-v3hh).

## Critérios de liberação

Cada módulo recebe notas de 0 a 10 em arquitetura, segurança, performance,
escalabilidade, legibilidade, acoplamento, coesão, API pública, bugs, memória,
`unsafe`, dívida técnica, complexidade, testes e documentação.

Um módulo só está liberado quando:

- média ponderada igual ou superior a 9,5;
- segurança igual ou superior a 9,5;
- arquitetura e API pública iguais ou superiores a 9;
- nenhum achado crítico ou alto permanece aberto;
- build, Clippy, testes, rustdoc, audit e deny passam;
- cobertura da lógica security-critical em core, crypto, validation, MFA,
  authorization e WebAuthn orchestration é igual ou superior a 90%.

Pacotes TypeScript acrescentam typecheck estrito, testes BFF/browser/UI,
pentest local, build minificado, `npm audit` e um gate que rejeita source maps ou
secrets de teste nos diretórios publicados. BFF distribuído precisa provar
`putIfAbsent`, `getAndDelete` e exclusão mútua por sessão entre processos.
As buscas de segredos do workflow usam `grep` silencioso: achados e falhas de
leitura interrompem o job sem escrever a linha encontrada no log. Isso é
proteção da saída do CI, não uma auditoria exaustiva de segredos.

O adapter `sdk-auth-webauthn` exige OpenSSL: as bibliotecas do sistema ou a
feature `vendored-openssl`, que compila o OpenSSL do código-fonte e o liga
estaticamente. Os jobs Windows, Linux e macOS configuram a dependência
explicitamente. Fuzzing inclui respostas WebAuthn hostis contra estado válido
server-side.

Os pacotes nativos têm um gate de distribuição próprio, o workflow
`release.yml`, que roda só em dry-run (ver [RELEASE.md](RELEASE.md)):

- binários das 8 plataformas, com OpenSSL estático;
- instalação a partir dos tarballs numa máquina de cada plataforma, com o
  carregamento passando pelo loader e a checagem de versão ligada;
- todo export declarado no `index.d.ts` presente no binário;
- smoke tests contra os mesmos binários;
- `cargo package --workspace`, checksums e SBOMs CycloneDX;
- pacotes TypeScript montados por build explícito e empacotados com
  `npm pack --ignore-scripts`; o `verify-ts-package` recusa um tarball sem
  algum arquivo que o `package.json` declara.

Os adapters distribuídos possuem contratos executados com PostgreSQL 16, 17 e
18 e Redis 7 e 8. Teste sem URL configurada compila e pula; somente o job
`distributed`, com serviços reais e variáveis obrigatórias, vale como evidência
de runtime. A migração SQLite→PostgreSQL copia linhas reais antes de liberar o
startup do adapter.

O gate de cobertura mede lógica própria security-critical. Exclui bindings,
stores concretos, composition root/facades e o adapter fino `webauthn-rs`;
esses componentes possuem contratos e smoke tests próprios. A orquestração
WebAuthn em `sdk-auth-core/src/webauthn.rs` permanece integralmente no gate.

Benchmarks não usam limites absolutos em runners compartilhados. O CI preserva
resultados como artefatos para análise de tendência. Mutation testing deve ser
executado periodicamente sobre Core, MFA, authorization e crypto. Até existir
runner dedicado e baseline estável, falha de infraestrutura é registrada como
risco e não convertida em score inventado.

Nota 10 em segurança não é usada como promessa de invulnerabilidade. O gate
exige ausência de achados críticos/altos, riscos residuais documentados e
controles verificáveis.

O pacote `@sdk-auth/bff` prova no CI que o `openapi.yaml` incluído no tarball é
byte-a-byte derivado de `docs/openapi/bff.yaml`, contém a mesma versão do package
e resolve por `@sdk-auth/bff/openapi.yaml` após instalação em consumidor
temporário. O consumidor deve servir esse contrato antes de qualquer wildcard
de proxy.

Imports legados acrescentam gates específicos: UUID preservado, conflito de email/UUID fail-closed, bcrypt ausente da interface, senha antiga rejeitada, verificação+reset obrigatórios e retry idempotente. Reconciliação em lote testa lista vazia, duplicatas, teto de 1.000 e duas principals com permissões exatas.

## Evidência da integração GoLive — 2026-08-24

- workspace Rust completo: `fmt`, Clippy com `-D warnings` e 132 execuções de
  teste aprovadas;
- WebAuthn: 1/1 teste release aprovado em Linux com OpenSSL;
- TypeScript: BFF 39/39, browser 16/16, UI 14/14 e pentest 9/9;
- Redis real: contrato SDK 1/1; PostgreSQL 18 real: migration, contrato completo
  e contrato distribuído aprovados;
- binding Node PostgreSQL: status do pool aberto, `close()` idempotente e status
  final `closed=true`, `size=0` aprovados contra PostgreSQL real;
- integração GoLive: 1.000/1.000 fluxos HTTP públicos e 1.000/1.000 operações
  internas de refresh+authorize, ambos com zero falhas; pool máximo 16 recuperou
  após o pico e fechou com tamanho zero;
- imagem staging: SHA-256 dos três tarballs conferido, pacotes instalados em
  `/app`, exports Node/BFF importados no runner `node` e digest local
  `sha256:45db36504373a0d9a5b90e696266cf3ad9139fa1e12e264cec13a460d6013329`;
  o smoke também confirmou `postgresPoolStatus()` e `close()`.

Essa evidência aprova os gates executados, não concede status de produção. O
digest local não é assinatura/provenance. A carga local não substitui soak no
staging; OAuth/passkey ainda precisam de conformance em domínio, navegador,
autenticador e provedores reais.

## Baseline local de hot paths — 2026-08-25

Criterion em Windows x86_64, duas execuções consecutivas após aquecimento:

- `rbac_256_grants_128_scopes`: 1,034 µs;
- `opaque_token_blake3_digest`: 108,72 ns;
- `api_key_parse_and_digest`: 1,473 µs;
- `password_policy`: 207 ns;
- `password_hash_argon2id`: 31,95 ms;
- `totp_hmac_sha1_window`: 2,715 µs;
- `recovery_code_normalization`: 284,47 ns;
- `xchacha20poly1305_open`: 2,464 µs.

A repetição ficou dentro do noise threshold nos caminhos comparáveis; recovery
code melhorou aproximadamente 3,5%. O primeiro comparativo RBAC usou um baseline
local antigo e mostrou +68%, mas a repetição imediata foi +0,44%, demonstrando
que aquele delta não pode ser atribuído ao código (o crate não tinha diff). Os
valores são microbenchmarks, não throughput HTTP nem promessa de capacidade.

O benchmark WebAuthn continua no runner Linux/OpenSSL; esta estação Windows não
possui a biblioteca nativa e falhou no build antes de medir. Não instalar uma
toolchain ad hoc só para converter ausência de ambiente em número não comparável.

O gate local foi executado pelo seam HTTP público do BFF, com SDK real,
PostgreSQL 18 e Redis 8 dedicados. O mix público foi 250 cadastro+verificação,
350 senha/Argon2, 200 sessão, 100 autorizações negadas esperadas e 100 MFA TOTP:
1.000/1.000, zero falhas, 147,17 fluxos/s, p50 146,60 ms, p95 259,08 ms e p99
305,57 ms. O seam confiável executou outras 1.000 rotações de refresh + authorize
em 100 usuários, também sem falha; refresh p95 34,39 ms e authorize p95 45,61
ms. O relatório cross-repo tem SHA-256
`68683C13EE8BA09ADCCD6D5667F691DEA097B78F7E9EE3B3877BB17D3A81818A`.

O relatório é token-blind e não reivindica passkey. O próximo gate de escala é
repetir a carga no staging dimensionado, com TLS, soak e métricas externas, além
de executar passkey separadamente em navegador/autenticador reais. O teste de
1.000 WebSockets permanece uma evidência independente.

## Evidência de backup/restore GoLive — 2026-08-26

PostgreSQL 18 real passou `pg_dump -Fc` e `pg_restore --exit-on-error` entre dois
bancos isolados. Origem e cópia restaurada preservaram, antes de novo tráfego, 3
usuários, 3 sessões, 3 access tokens, 3 refresh tokens, 9 eventos de auditoria e
3 migrations. Na cópia, 3/3 logins e 3/3 validações de access token passaram; a
migration v8 foi idempotente e o pool fechou em `size=0`.

O dump sintético possui 141 entradas, 61.281 bytes e SHA-256
`20AC8D83CB02686DD91378BCD96459E0448800994FDA5B14D2E370384AE90813`.
Isso prova portabilidade e integridade funcional local, não RPO/RTO, PITR,
retenção ou criptografia do serviço de backup de produção.

## Linha de base do plano de endurecimento — 2026-12-06

Medida com `cargo run --release -p sdk-auth --features portable-full --example
load -- <store> 16 20`, em uma estação Windows de desenvolvimento. São 16
tarefas concorrentes × 20 rodadas; cada rodada faz 10 `validate_access` e 1
refresh, e uma rodada a cada 10 faz um login com Argon2. Serve para comparar
antes e depois na mesma máquina, não como número de capacidade.

| Store | Operação | n | p50 | p95 | p99 |
|---|---|---:|---:|---:|---:|
| Memory | `validate_access` | 3200 | 52,6 µs | 100,7 µs | 136,5 µs |
| Memory | refresh | 320 | 59,2 µs | 114,9 µs | 378,4 µs |
| Memory | login | 48 | 104,9 ms | 113,7 ms | 115,0 ms |
| SQLite | `validate_access` | 3200 | 15,8 ms | 26,5 ms | 35,5 ms |
| SQLite | refresh | 320 | 18,7 ms | 33,2 ms | 37,3 ms |
| SQLite | login | 48 | 99,7 ms | 191,7 ms | 197,2 ms |

Tempo total: Memory 445 ms; SQLite 4,35 s. O SQLite é cerca de 300 vezes mais
lento que o Memory em `validate_access`, porque serializa tudo em uma conexão
com `BEGIN IMMEDIATE` (alvo do item 2.4 do plano).

PostgreSQL ficou sem medição local, porque não havia servidor descartável
disponível. Pela leitura do código, um `validate_access` faz 7 idas ao banco, um
refresh faz 11 e um login com senha faz 29. As metas da onda 2 são ≤ 2, ≤ 6 e
≤ 12.

## Linha de base da Fase A do plano v2 — 2026-12-07

Medida com o binário release de `examples/load.rs` (features `sqlite,postgres,tokio`)
contra o PostgreSQL 18 descartável do `docker-compose.test.yml` (porta 5433,
`fsync=off`, tmpfs) e `pg_stat_statements`. 32 tarefas × 20 rodadas, mix `all`.
Serve para comparar antes e depois na mesma máquina, não como capacidade.

| Store | Operação | n | p50 | p95 | p99 |
|---|---|---:|---:|---:|---:|
| Memory | `validate_access` | 6400 | 3,2 µs | 29,4 µs | 81,7 µs |
| Memory | refresh | 640 | 14,6 µs | 77,1 µs | 298,5 µs |
| Memory | login | 64 | 220,5 ms | 295,6 ms | 314,8 ms |
| SQLite | `validate_access` | 6400 | 39,2 ms | 74,2 ms | 95,6 ms |
| SQLite | refresh | 640 | 41,9 ms | 75,4 ms | 89,4 ms |
| SQLite | login | 64 | 162,4 ms | 261,9 ms | 275,1 ms |
| PostgreSQL | `validate_access` | 6400 | 18,4 ms | 21,7 ms | 24,0 ms |
| PostgreSQL | refresh | 640 | 23,0 ms | 27,1 ms | 30,3 ms |
| PostgreSQL | login | 64 | 185,5 ms | 242,7 ms | 248,3 ms |

Tempo total: Memory 1,02 s; SQLite 10,2 s; PostgreSQL 5,14 s.

Statements por chamada no PostgreSQL, contados em `pg_stat_statements`
(inclui `BEGIN` e `COMMIT`; mix isolado com 4 tarefas, descontado o setup):

| Operação | Statements por chamada | Meta da Fase B |
|---|---:|---:|
| `validate_access` | 4,6 | ≤ 2 |
| refresh | 10,6 | ≤ 6 |
| login com senha | 24,2 | ≤ 12 |

Para repetir: `load <store> <tarefas> <rodadas> <mix>`, com mix `all`,
`validate`, `refresh`, `login` ou `setup`. No PostgreSQL local sem TLS, defina
`SDK_AUTH_LOAD_INSECURE_LOCALHOST=1`.

### Build e testes da Fase A

- Com `debug = "line-tables-only"` e dependências sem debuginfo, os PDBs de
  teste caíram de 150 MB para 25 MB (`full_contract`) e de cerca de 85 MB para
  24 MB (`auth_contract`).
- Os contratos de PostgreSQL e Redis rodam sem `#[ignore]`, um teste por
  exercício e um banco descartável por teste. Com
  `SDK_AUTH_REQUIRE_SERVICES=1`, a falta do serviço é falha.
- A bateria local (core, testing, postgres, redis e migrate) passou inteira
  contra os serviços reais: 31 testes de contrato no PostgreSQL, modelo
  aleatório comparando memory, SQLite e PostgreSQL, corridas de rate limit com
  32 tarefas e a corrida refresh × reset × "sair de todos".

## Prova das Fases B a D do plano v2 — 2026-12-07

Mesmo método e mesma máquina da linha de base da Fase A: binário release de
`examples/load.rs`, PostgreSQL 18 descartável (porta 5433) com
`pg_stat_statements` (`track=all`).

### Statements por chamada no PostgreSQL

Mix isolado com 4 tarefas × 20 rodadas, descontado o `setup` medido com o banco
já migrado. A contagem inclui `BEGIN`, `COMMIT` e as checagens internas de chave
estrangeira (`SELECT … FROM ONLY users … FOR KEY SHARE`), como na Fase A.

| Operação | Fase A | Depois de B–D | Meta da Fase B |
|---|---:|---:|---:|
| `validate_access` | 4,6 | 1,0 | ≤ 2 ✅ |
| refresh | 10,6 | 6,0 | ≤ 6 ✅ |
| login com senha | 24,2 | 15,0 | ≤ 12 ❌ |

O login ainda passa da meta pela métrica com checagens internas. Contando só o
que o cliente envia, são cerca de 12 idas:

- 2 transações (`BEGIN` e `COMMIT`);
- limite de tentativas;
- busca do usuário;
- dica de TOTP;
- lock do usuário com revisão;
- checagem do fator;
- inserção da sessão em CTE;
- acerto das tentativas.

As cerca de 3 checagens de FK por login vêm dos INSERTs.

### Latência (32 tarefas × 20 rodadas, mix `all`)

| Store | Operação | p50 Fase A | p50 agora | p99 agora |
|---|---|---:|---:|---:|
| PostgreSQL | `validate_access` | 18,4 ms | 4,77 ms | 8,62 ms |
| PostgreSQL | refresh | 23,0 ms | 8,61 ms | 18,52 ms |
| PostgreSQL | login | 185,5 ms | 174,3 ms | 206,3 ms |
| SQLite | `validate_access` | 39,2 ms | 0,22 ms | 0,46 ms |
| SQLite | refresh | 41,9 ms | 117,3 ms | 201,6 ms |
| SQLite | login | 162,4 ms | 383,8 ms | 483,2 ms |
| Memory | `validate_access` | 3,2 µs | 2,8 µs | 54,8 µs |

Tempo total: PostgreSQL de 5,14 s para 2,05 s; SQLite de 10,2 s para 3,97 s;
memory de 1,02 s para 0,87 s.

No SQLite, a leitura deixou de passar pelo escritor e ficou cerca de 180 vezes
mais rápida. Isso mudou o formato da carga: as 32 tarefas chegam juntas ao
escritor único, e a fila de escrita cresceu. O refresh e o login pioraram em
latência, embora o total tenha caído. É o limite esperado de um processo com
um escritor: para escrita concorrente, use PostgreSQL. O login continua
dominado pelo Argon2.

### Testes

- **Rust.** Os crates core, types, error, memory, SQLite, PostgreSQL, testing e
  `sdk-auth` (`portable-full`) rodaram contra PostgreSQL 18 e Redis 8 reais, com
  `SDK_AUTH_REQUIRE_SERVICES=1`, e passaram inteiros. Entre eles:
  - `full_contract` do PostgreSQL: 42 testes;
  - os contratos de conta, flow e IAM;
  - os testes de webhook ponta a ponta, com receptor local, redirect, endereço
    interno e dead-letter;
  - os testes do `env` e o `http_status`.
- **Clippy.** Passa com `-D warnings` nesses crates, e o `sdk-auth` também com
  as features padrão, só `sqlite` e só `postgres,tokio`.
- **npm.** Os resultados:

  | Suíte | Testes |
  |---|---:|
  | BFF (inclui 6 dos adaptadores) | 129 |
  | browser | 27 |
  | UI | 77 |
  | pentest | 15 |

  O `bff:check` passa limpo.
- **Fora do Windows local.** O binding Node (`sdk-auth-node`) depende do
  OpenSSL pelo WebAuthn e só compila no CI. As funções novas de outbox no Node
  ainda não foram compiladas.

### Testes de corrida em hosts com muitos núcleos

Com 24 núcleos, o libtest roda os 18 testes de `password_rehash_race` ao mesmo
tempo. A partir de 12 simultâneos, alguns falhavam com `DependencyUnavailable`
ou travavam.

- **O que foi observado.** O PostgreSQL encerrava, por
  `idle_in_transaction_session_timeout` (10 s), conexões paradas logo depois do
  `BEGIN`. Não havia espera de lock no servidor. Com até 8 testes simultâneos,
  os 18 passam sempre em cerca de 4 s. Em série, também passam.
- **Causa raiz (confirmada em 2026-12-07).** O harness rodava o login atrasado
  num runtime Tokio `current_thread` aninhado, dentro de `spawn_blocking`.
  Quando o pool abria uma conexão nova durante esse login, a conexão ficava
  presa ao reator do runtime aninhado. A pausa síncrona (`Condvar`) travava
  esse runtime, e o outro lado do teste, ao pegar a mesma conexão do pool,
  enviava o `BEGIN` sem nunca ler a resposta. Sob carga, a conexão devolvida
  ao pool demora a voltar, e o pool abre conexões novas com mais frequência; por
  isso o erro só aparecia com muitos testes simultâneos.
- **Correção.** O login atrasado agora roda com `Handle::current().block_on`
  numa thread de bloqueio, no runtime do próprio teste. O `race_slot()` foi
  removido.
- **Prova (A/B, 24 threads, sem limite de concorrência).** O harness antigo
  falhou nas 3 rodadas (1 ou 2 testes por rodada, 31 s, estourando o timeout de
  30 s do gate). O corrigido passou 10 de 10 rodadas dos dois binários
  (`password_rehash_race` e `password_reset_mfa`), em cerca de 2 s e 4 s.

### Medições da Fase 1.1 do plano v3 — 2026-12-07

PostgreSQL 18 e Redis 8 do `docker-compose.test.yml`. Exemplo `load` em
release, 32 tarefas × 20 rodadas, mix `all`. Statements por chamada contados
com `pg_stat_statements` (4 × 20, banco já migrado, checagens de FK incluídas).

| Store | Operação | Antes | Agora |
|---|---|---:|---:|
| PostgreSQL | statements por login | 15 | **12** (meta ≤ 12) |
| PostgreSQL | login p50 | 174 ms | 130 ms |
| PostgreSQL | refresh p50 | 8,6 ms | 8,9 ms |
| SQLite | refresh p50 | 122 ms | 33 ms |
| SQLite | login p50 | 336 ms | 200 ms |
| SQLite | tempo total | 4,04 s | 1,87 s |

- O `validate_access` do SQLite no mix subiu de 0,2 para 1,1 ms. Isolado,
  continua em 0,38 ms; no mix, ele divide a CPU com os hashes, que agora rodam
  em paralelo em todos os núcleos.
- **Teste diferencial do throttling.** `exercise_attempts_match_reference`
  roda 400 passos pseudoaleatórios (tentativas, releases e clears, com chaves
  fixas, progressivas e com teto) no store e na implementação em memória, e
  exige a mesma decisão em cada passo. Passa em memória, SQLite, PostgreSQL e
  Redis (este com relógio em milissegundos inteiros, a granularidade dele).
- **Group commit do SQLite.** Testes diretos: 300 escritas concorrentes em que
  uma a cada três falha depois de gravar (só elas são desfeitas), e uma escrita
  que entra em panic (é recusada, e o escritor segue atendendo).

### Fase 1 do plano v4 (0.9): endurecimento — 2026-12-08

Cada controle da 0.9 e os testes que o provam. O risco que cada um cobre está
em `THREAT_MODEL.md`, na atualização de mesma data.

- **Fila de hash limitada, com `POOL_EXHAUSTED` virando `503` e
  `Retry-After: 1`:**
  - `sdk-auth-crypto/src/offload.rs`:
    `a_full_queue_fails_fast_with_a_retryable_error` e
    `hashing_bounds_match_the_documented_ranges`;
  - `sdk-auth/tests/kit.rs`:
    - `unknown_accounts_wait_in_the_same_bounded_queue`;
    - `busy_hashing_never_counts_as_a_failed_attempt`;
    - `busy_hashing_never_counts_against_a_current_password_check`;
    - `builder_refuses_limits_out_of_range`;

    Os dois testes de fila ocupada cobrem login (conta conhecida e inexistente),
    cadastro e a checagem da senha atual (`verify_current_password`, via
    `change_password`): seis recusas com `POOL_EXHAUSTED`, mais que o orçamento
    de 5, não contam tentativa, e a senha certa ainda passa. Sem a liberação
    da tentativa nesse caminho, a sexta recusa vira `RATE_LIMITED`.
  - `sdk-auth/src/env.rs`:
    `hashing_limits_are_bounded_and_never_echo_the_value` e
    `hashing_limits_need_the_tokio_feature`;
  - `sdk-auth-node/src/lib.rs`:
    `hashing_options_are_bounded_and_never_echo_the_value`;
  - `sdk-auth-axum`:
    - `api.rs`: `only_a_full_pool_asks_for_a_retry`;
    - `browser/mod.rs`: `a_full_pool_is_busy_not_down`;
    - `tests/browser_routes.rs`:
      `a_full_hashing_queue_answers_503_with_retry_after`;
  - BFF: `index.test.ts` ("busy backend") e `node.test.ts` ("busy native
    backend": `POOL_EXHAUSTED` vira `ServiceBusyError`, também nas chamadas de
    fluxo).
- **JWKS com última chave boa e prazo:** `sdk-auth-oauth/src/oidc.rs`:
  - `a_rotated_signing_key_is_fetched_once_and_accepted`;
  - `unknown_kids_refetch_at_most_every_five_minutes`;
  - `a_provider_outage_keeps_the_last_good_keys`;
  - `last_good_keys_serve_at_most_a_day_after_expiring`;
  - `keys_are_refreshed_when_their_max_age_ends`;
  - `cache_lifetime_follows_max_age_within_bounds`;
  - `the_token_header_names_its_key`.
- **Logout com access token vencido:**
  `sdk-auth-testing/tests/session_contract.rs`
  (`exercise_logout_with_expired_access`), em memória, no SQLite e no SQLite
  com pool de leitura. O PostgreSQL roda o mesmo caso em
  `sdk-auth-postgres/tests/full_contract.rs` (`logout_with_expired_access`).
- **Piso de sessão:**
  - parse: `sdk-auth/src/env.rs` e `sdk-auth-node/src/lib.rs`
    (`session_floor_is_rfc3339_and_not_far_ahead`);
  - sessões: `sdk-auth/tests/kit.rs`
    (`session_floor_refuses_sessions_created_before_it`) e
    `sdk-auth-testing/tests/auth_contract.rs`
    (`memory_` e `sqlite_rejects_sessions_issued_before_the_restore_floor`);
  - dispositivos confiáveis: `auth_contract.rs` (`memory_` e
    `sqlite_trusted_devices_issued_before_the_floor_need_mfa`, exercício
    `trusted_device_floor`). Depois do pedido de MFA no serviço com piso, um
    login no serviço sem piso, com o mesmo token, ainda pede MFA. Isso só
    acontece se a concessão foi revogada, e não apenas recusada.
- **HSTS, COOP e Permissions-Policy nos três alvos:**
  - `security/conformance` (`expectSecure`): COOP, Permissions-Policy e o
    HSTS padrão byte a byte, no BFF TS e no servidor Rust;
  - `sdk-auth-axum/src/browser/mod.rs`:
    - `hsts_is_on_for_a_public_https_origin_only`;
    - `hsts_is_tunable_within_two_years`;
    - `hsts_is_off_for_every_localhost_name`;
  - `sdk-auth-server/tests/server.rs`
    (`serves_health_browser_routes_and_an_empty_admin_listener`: COOP e
    Permissions-Policy em toda resposta, HSTS só na origem pública `https`);
  - BFF:
    - `index.test.ts` ("security headers", "HSTS on localhost names");
    - `adapters.test.ts`: as respostas do próprio adaptador (`413`, `400`,
      `500`) também levam os cabeçalhos.
- **Chave do hash de rede obrigatória:** `sdk-auth-server/src/config.rs`
  (`only_a_development_origin_may_omit_the_network_key`). O teste também
  recusa a dispensa com origem `https`, com `*.localhost` e sem o
  sinalizador.
- **Guardas de produção do BFF:**
  - `index.test.ts`, "in-memory stores in production":
    - recusa em produção sem opt-in;
    - pega subclasse e cópia de outra instalação pela marca;
    - `NODE_ENV=production` recusa até com origem localhost;
    - `NODE_ENV` ausente, `prod`, `staging` ou outro valor conta como
      produção numa origem pública `https`, inclusive num nome parecido com
      local (`localhost.evil.com`, `127.0.0.1.nip.io`), e não numa origem
      local; `Production`, `PRODUCTION` e ` production ` valem como
      `production`;
    - `NODE_ENV` `development` ou `test` aceita, mesmo com origem pública;
    - runtime sem `process` (borda) conta como `NODE_ENV` ausente;
    - `NODE_ENV` ilegível (`process.env` que lança) conta como ausente;
    - `development` ou `test` numa origem pública `https` com store em
      memória dá um `console.warn` só, que cita
      `allowInMemoryStoresInProduction`, e nenhum com o opt-in nem em
      `*.localhost`;
  - `index.test.ts`, "hardening from the BFF security review":
    - IPv6 com porta sem colchetes lança `invalid network address`, e as formas
      com porta e colchetes seguem valendo;
    - resposta do HIBP sem corpo, vazia ou com HTML é queda: `isBreached`
      rejeita, e com `onUnavailable: 'reject'` o cadastro dá 503 com
      `guardUnavailable: ['breach_check']`;
    - memória do gate humano que falha ao gravar depois de um 429 dá
      `guardUnavailable: ['human_verification']`;
    - `verifyWebhook` com `toleranceSeconds` `NaN`, `-1`, `3601` ou `1.5`, ou
      com `now` que devolve `NaN`, lança `TypeError`;
    - `Retry-After` não finito vira 1 em `RateLimitedError` e `ServiceBusyError`;
  - `stores.test.ts`, "Redis transport":
    - exige `rediss://` fora do loopback;
    - nunca ecoa a URL;
    - só confere cliente que expõe a URL;
  - Redis no Rust: `sdk-auth-redis/src/lib.rs`
    (`plaintext_is_restricted_to_explicit_loopback_development`, agora com
    `[::1]`);
  - `index.test.ts`, "a guard that cannot run":
    - "reports a breach source outage on the observe event, whatever the
      policy decides";
    - "treats breach and human-check code that fails to load exactly like an
      outage, never a silent pass";
- **Loader do binding nativo:** `crates/sdk-auth-node/test/loader.cjs` roda
  sobre cópias fora do repositório, para `@sdk-auth/node` e
  `@sdk-auth/oauth-node`:
  - binário ausente: `SDK_AUTH_NATIVE_BINDING_MISSING`;
  - binário que não carrega: `SDK_AUTH_NATIVE_BINDING_UNLOADABLE`;
  - qualquer outro erro passa intacto.
- **Relógios diferentes entre nós (`MAX_CLOCK_SKEW`, 2 s):**
  - `sdk-auth-core/src/flow.rs`:
    - `a_node_within_the_skew_tolerance_keeps_the_later_time` (inclui o
      limite exato de 2 s);
    - `a_node_further_behind_fails_retryably_and_changes_nothing`;
    - `revision_status_and_expiry_are_judged_before_the_skew`;
    - `a_clamp_near_expiry_stays_before_it`,
      `cancel_on_a_node_behind_keeps_the_later_time` e
      `chained_clamps_never_move_the_time_back` (o snapshot passa no
      `restore`);
    - `the_clock_behind_warning_goes_out_once_an_interval`;
  - `sdk-auth-testing/tests/flow_clock_skew_contract.rs`: dois
    `AuthService` no mesmo store, com `ManualClock` diferentes. Cobre
    senha, recibo de retentativa, cancelamento, segundo fator (o código
    recusado a 10 s de atraso continua valendo no outro nó) e expiração. Roda
    na memória e no SQLite; o PostgreSQL roda em `full_contract.rs`
    (`flow_clock_skew`);
  - `sdk-auth-testing/tests/flow_clock_skew_log.rs`: 100 recusas dão uma
    linha de aviso, só com os campos permitidos, e nenhum id, e-mail, senha
    ou chave de retentativa no log;
  - `session_contract.rs` (`exercise_refresh_last_seen_under_skew`,
    `exercise_access_touch_under_skew`,
    `exercise_refresh_reuse_grace_under_skew`), nos três stores;
  - `sdk-auth-postgres/src/clock_probe.rs`: a conta do desvio; a sonda que
    falha ou expira dá uma linha DEBUG sem nada da URL; contra o servidor de
    teste, com o relógio deslocado em ±1,5 s, um aviso só com números;
  - `sdk-auth-axum/src/browser/mod.rs`
    (`a_flow_clock_behind_is_unavailable_not_rejected`) e o BFF:
    `index.test.ts` e `node.test.ts` ("clock behind": `503`, Flow intacto,
    erro nativo repassado sem virar rejeição).
- **PostgreSQL, Redis e loaders nativos:**
  - `sdk-auth-postgres/src/config.rs`:
    `plaintext_requires_every_host_override_to_be_loopback`,
    `plaintext_judges_pghostaddr_as_sqlx_reads_it`,
    `plaintext_options_dial_the_judged_address`,
    `sqlx_dials_the_query_overrides` e
    `pghostaddr_changed_during_the_parse_is_refused`;
  - `sdk-auth-migrate`: `plaintext_target_follows_the_adapter_loopback_rule`;
  - `sdk-auth-postgres/src/url_query.rs`:
    `nothing_pasted_into_the_query_is_repeated`,
    `an_unknown_key_is_reported_by_position_only`,
    `unsupported_keys_are_refused_by_name`,
    `sqlx_logs_the_value_of_a_key_it_does_not_read` e
    `sqlx_reads_every_accepted_key`;
  - `sdk-auth-postgres/src/pgpass.rs`:
    `a_pgpass_line_sqlx_would_log_refuses_the_configuration` e
    `a_log_only_application_keeps_tracing_events_after_connect_options`;
  - `sdk-auth-redis/src/lib.rs` e `sdk-auth-axum/src/redis_store.rs`:
    `url_fragments_are_refused`, `the_transport_comes_from_the_validated_url`
    e `only_the_protocol_query_parameter_is_accepted`;
  - `crates/sdk-auth-node/test/no-platform-requires.cjs`,
    `loader-specifiers.cjs` e `exports.cjs`, e o `exports.cjs` do
    `@sdk-auth/oauth-node`.

TypeScript: BFF com 170 testes em 5 arquivos, todos passando; `tsc` limpo;
pentest com 15; `conformance:check` limpo. O chunk principal do BFF fica em
20,24 de 20,50 kB gzip.

```bash
cargo test -p sdk-auth-crypto -p sdk-auth -p sdk-auth-oauth -p sdk-auth-axum -p sdk-auth-server -p sdk-auth-redis
cargo test -p sdk-auth-testing --test auth_contract --test session_contract
cargo test -p sdk-auth-core -p sdk-auth-postgres --lib
cargo test -p sdk-auth-testing --test flow_clock_skew_contract --test flow_clock_skew_log
cargo test -p sdk-auth-migrate
cargo test -p sdk-auth-axum --features redis
npm test --workspace @sdk-auth/node
npm test --workspace @sdk-auth/oauth-node
SDK_AUTH_REQUIRE_SERVICES=1 cargo test -p sdk-auth-postgres --test full_contract  # com SDK_AUTH_TEST_POSTGRES_URL (CONFIGURATION.md)
node crates/sdk-auth-node/test/loader.cjs
npx vitest run   # em packages/bff
npm run conformance
```

### Fase 1.2 do plano v3: senha e MFA no servidor Rust — 2026-12-08

**`security/conformance`:** 74 casos, 37 por alvo. Dois novos por alvo:

- 8 rotas sem sessão respondem `401`, e 11 corpos malformados `400`;
- o ciclo de MFA com TOTP calculado em RFC 6238: cadastro, código errado e id
  malformado, login com segundo fator, dispositivo confiável que pula o
  fator, códigos de recuperação de uso único, troca de senha (fora da
  política, sem segundo fator e certa) e MFA desligado.

**Rust:**

- `sdk-auth-axum`: 39 testes, 3 novos:
  - o ciclo de senha e MFA pelo roteador;
  - a prova de `/password/set`, que segue o parser do TS;
  - limites do segundo fator.
- `sdk-auth-server`: 30 testes, com `SDK_AUTH_TOTP_ISSUER` válido e
  recusado.
- `sdk-auth`: o teste do catálogo exige que o servidor leia
  `SDK_AUTH_TOTP_ISSUER`.

**TypeScript:** BFF com 130 testes, UI com 77, pentest com 15. O orçamento
de bundle passa (UI `login` com 18,11 de 18,40 kB gzip).

```bash
cargo test -p sdk-auth-axum -p sdk-auth-server --all-features
cargo build -p sdk-auth-server
npm run conformance
```

### Fase 1.2 do plano v3: conformidade, sessões da conta e imagem — 2026-12-07

**`security/conformance`:** 70 casos, 35 por alvo, contra o BFF TS (binding
nativo e SQLite) e contra o binário `sdk-auth-server` (em memória):

- CSRF, `Origin` e 13 mutações forjadas recusadas com `403` antes de
  qualquer consulta;
- 6 corpos inválidos com `400`;
- capacidades honestas: 16 rotas opcionais sondadas, `404` quando desligadas;
- cadastro, verificação, login, sessão, logout e remember-me;
- anti-enumeração no cadastro, na verificação e no reset;
- links de verificação e de reset de uso único;
- sessões da conta: listar, paginar, revogar uma, as outras e todas;
- nenhuma entrega forjada aceita pela caixa de correio.

**Rust:**

- `sdk-auth-axum`: 36 testes, 2 novos:
  - o ciclo das sessões da conta;
  - 8 leituras concorrentes renovando o access token sob o lease.
- `sdk-auth-server`: 30 testes.

**TypeScript:** BFF com 130 testes e pentest com 15.

**Imagem Docker:**

- `linux/amd64`: 57 MB, usuário `65532:65532`, sem avisos do linter;
- `linux/arm64`: gerada por cross-compile, `--version` sob emulação.

**Compose de exemplo** (`examples/server`):

- saudável, com `/readyz` `200`;
- login desconhecido `401` pelo PostgreSQL;
- PostgreSQL e Redis sem resposta de fora do pod;
- nenhuma chave nem a senha do banco nos logs.

```bash
cargo build -p sdk-auth-server
npm run build:ci --workspace @sdk-auth/node
npm run conformance:check
npm run conformance
docker buildx build --platform linux/amd64,linux/arm64 .
```

No CI, os jobs `conformance` e `server-image` rodam isso. O segundo constrói
a imagem sem push, com o binário montado por `cargo auditable`, e sobe a amd64
até o health check passar. Depois o Trivy varre a imagem (vulnerabilidades e
segredos) e falha em HIGH ou CRITICAL com correção disponível, e o Syft gera
SBOMs CycloneDX e SPDX dela. As duas ferramentas têm versão e SHA-256 fixos.

### Fase 1.2 do plano v3: `sdk-auth-server` — 2026-12-07

Testes do crate (30):

- **21 unitários:**
  - configuração: padrões seguros, variável ausente nomeada, admin só em
    loopback, valores malformados e rotação;
  - fingerprint de rede: vetor do `networkHash` TS, `/64`, `X-Forwarded-For`
    forjado ou curto e user agent limitado;
  - `keygen`: tudo ou nada, sem sobrescrita, caminhos absolutos e linhas
    condicionais comentadas;
  - prontidão: cache, falha e timeout;
  - CLI estrita.
- **4 de entrega** contra um receptor local:
  - assinatura verificada com `verify_webhook`;
  - retry com o mesmo `webhook-id`;
  - `4xx` sem retry e retries limitados;
  - guard de produção recusando o loopback.
- **4 de servidor real** em portas efêmeras:
  - saúde, 404 e 405 em JSON e cabeçalhos de segurança;
  - rotas montadas, e `Origin` estranho recusado antes do core;
  - `401` pelo core;
  - entrega liga cadastro e reset;
  - admin vazio e desligamento.
- **1 de catálogo:** o `keygen` cobre toda variável `random-32`.

O teste `env_schema` do `sdk-auth` agora exige que o servidor leia exatamente
as variáveis `server` do catálogo.

Smoke do binário contra os serviços de teste:

- banco novo `sdk_auth_server_smoke` na 5433 e Redis na 6380;
- `migrate` duas vezes;
- `/readyz` 200;
- `401` pelo Postgres;
- Redis inacessível impede a partida;
- nenhuma chave nos logs JSON.

```bash
cargo test -p sdk-auth-server
cargo test -p sdk-auth --test env_schema
cargo clippy -p sdk-auth-server --all-targets -- -D warnings
cargo clippy -p sdk-auth-server --all-targets --no-default-features --features sqlite -- -D warnings
```

### Fase 1.2 do plano v3: `sdk-auth-axum` — 2026-12-07

Testes do crate:

- 14 testes unitários: store, registros cifrados, cookies, CSRF, JSON e
  bearer.
- 15 testes de rota pelo roteador real contra o SDK em memória: login, logout,
  CSRF e `Origin`, corpo estrito, piso de tempo, reset e refresh concorrente.
  Dois deles repetem login e refresh concorrente sobre o Redis real.
- 3 testes do contrato do `AtomicBlobStore`, em memória e no Redis.

Provas por mutação: remover o lease do refresh faz o teste de leituras
concorrentes falhar, tanto na memória com atraso de leitura quanto no Redis.

```bash
SDK_AUTH_TEST_REDIS_URL=redis://127.0.0.1:6380/0 SDK_AUTH_REQUIRE_SERVICES=1   cargo test -p sdk-auth-axum --features redis
cargo clippy -p sdk-auth-axum --all-targets --features redis -- -D warnings
```

### Argon2 fora das threads async, com limite de concorrência

A investigação acima mostrou que o core chamava o Argon2 de forma síncrona
dentro dos casos de uso `async`. O `OffloadedPasswordEngine` (`block_in_place`)
só ajudava em runtime `multi_thread` e não limitava quantos hashes rodavam ao
mesmo tempo: cada login concorrente virava uma thread de bloqueio com ~19 MiB.

- **Port novo.** `BlockingExecutor` (em `sdk-auth-crypto`, reexportado pelo
  core). O `AuthService` passa hash, verificação e verificação falsa por ele.
  Sem executor, o core continua neutro e roda inline.
- **`TokioBlockingExecutor`.** Roda o job no pool de bloqueio do Tokio, com um
  semáforo: no máximo uma vaga por CPU (mínimo 2). A espera pela vaga é
  assíncrona, então um pico de logins fica na fila sem segurar thread nem
  memória de hash. A vaga só é liberada quando o hash termina, mesmo que quem
  pediu tenha desistido. Funciona também em runtime `current_thread`.
- **Onde liga.** `AuthKit` (feature `tokio`, padrão ligado;
  `max_concurrent_hashes(n)` ajusta o limite) e o binding Node. O
  `OffloadedPasswordEngine` ficou obsoleto (`#[deprecated]`).

## Testes de mutação (cargo-mutants) — 2026-12-10

O `cargo-mutants` troca partes do código (um `<` por `<=`, um corpo por `Ok(())`) e roda os testes: um mutante que passa nos testes, o "perdido", é uma verificação que falta ou uma troca sem efeito. Rodada sobre o código novo da política de senha, no HEAD 3092914, com a versão 27.1.0:

| Crate (funções) | Mutantes | Pegos | Perdidos | Sem efeito | Timeout |
|---|---|---|---|---|---|
| `sdk-auth-validation` (`validate_with_context`, `canonical_password`, `canonical_token`, `edge_bytes`, `email_tokens`, `digit_runs`, os três detectores de padrão, `with_context_words`, `with_app_name`) | 97 | 93 | 1 (equivalente) | 3 | 0 |
| `sdk-auth-error` (`password_rejected`, `password_rejected_reason`, `PasswordRejectedReason`) | 10 | 8 | 0 | 2 | 0 |
| `sdk-auth-core` (`check_password`, `check_new_password`, `reset_password`) | 5 | 5 | 0 | 0 | 0 |

Os pegos nas funções-alvo ficam em 98,9% em `sdk-auth-validation` (93 de 94 que compilam) e em 100% nos outros dois crates. O perdido de `validation` é equivalente: `is_sequential_run` com `< 4` trocado por `<= 4` não muda nada, porque um valor de 4 caracteres tem sempre menos de 5 caracteres distintos e a regra de caracteres distintos o marca com o mesmo código. Os cinco que sobraram da primeira rodada morrem com `crates/sdk-auth-validation/tests/password_mutants.rs` e `crates/sdk-auth-testing/tests/recovery_facade_policy.rs`. Os "sem efeito" são mutantes que não compilam.

Como rodar (a partir de uma cópia limpa do repositório, nunca na árvore de trabalho):

```sh
cargo mutants -p sdk-auth-validation -j 2 --re 'validate_with_context|canonical_password|email_tokens|is_keyboard_walk'
cargo mutants -p sdk-auth-core --test-package sdk-auth-testing -j 2 --timeout 300 --re 'check_password|check_new_password|reset_password'
```

Três cuidados, todos aprendidos nesta rodada:

- **Não aponte `CARGO_TARGET_DIR` para um target compartilhado com outras execuções.** Um artefato de mutante pode ficar nele, e o `cargo test` falha numa árvore sem mutação ("cargo test failed in an unmutated tree") ou o resultado conta mutantes que não rodaram. Use o target que o próprio `cargo-mutants` cria.
- **A cobertura do `sdk-auth-core` está em `sdk-auth-testing`.** Sem `--test-package sdk-auth-testing`, os 5 mutantes do core passam sem que nenhum teste falhe, porque os testes do próprio core não chamam essas funções.
- **Use `--timeout 300`.** O limite automático de 20 s mata mutantes que só travam o teste mais lento e os conta como "timeout", e um mutante perdido pode ficar escondido atrás disso.

### Contrato da senha com o endereço da conta (T113)

`set_password` e `change_password` conferem a política com o e-mail da própria conta, e não só no cadastro. O pré-check do BFF não conhece o endereço (passa `null`); quem barra uma senha feita do endereço é o core. Provas:

- `crates/sdk-auth-testing/tests/set_password_context.rs`: 4 testes (memória e SQLite). Uma conta sem senha (entrou por código no e-mail) recusa `Otp_Only____2026` com o motivo `context`, antes de olhar a prova, e aceita uma boa logo depois. Uma conta com senha recusa `ana..costa____2026` na troca e mantém a senha atual. Com o e-mail trocado por `None` em `set_password`, 2 dos 4 falham; com o e-mail trocado em `change_password`, os outros 2 falham.
- `e2e/tests/password-context-api.spec.ts`: o mesmo caminho pelo navegador, BFF TypeScript sobre o binding e `sdk-auth-server` (HTTP, `POST /auth/password/change`): `400 {"error":"password_rejected","reason":"context"}`, sem o endereço no corpo, e a senha atual continua valendo.

### Rodada semanal (T128)

`.github/workflows/mutants.yml` roda o cargo-mutants 27.1.0 aos domingos (e por `workflow_dispatch`), nunca em pull request, em três jobs: `sdk-auth-validation`, `sdk-auth-crypto` e `sdk-auth-core` (este com `--test-package sdk-auth-testing`), sempre com `--timeout 300` e o target padrão, e só nas funções de segurança do filtro `--re` de cada job. `scripts/mutants-gate.mjs` lê o `outcomes.json` e falha o job quando pegos / (pegos + perdidos + timeout) fica abaixo de 80%; mutantes que não compilam ficam fora da conta. O `mutants.out/` de cada job (com o `outcomes.json`) sobe como artefato `mutants-<crate>`, mesmo com falha. O workflow nunca rodou no GitHub Actions: foi validado só por actionlint e pelo gate sobre um `outcomes.json` real.

## Advisórias de dependências: o que é checado onde

Uma advisória nova pode sair em qualquer dia, sem mudança no repositório.
`deny.toml` é a única lista de exceções (RISK-001, RISK-003): `cargo deny`, o
`cargo audit` do lock e o `cargo audit bin` leem a mesma lista.

| Quando | Onde | O que verifica |
|---|---|---|
| Todo push e PR | `ci.yml`, job `security` | `cargo deny check`: advisórias, crates retiradas (yanked), licenças e fontes |
| Todo push e PR | `ci.yml`, job `server-image` | `cargo audit bin` no binário que a imagem leva (a lista que o cargo-auditable embute), Trivy na imagem e SBOM do Syft |
| Todo dia, 04:11 UTC | `advisories.yml` | `cargo deny check`, `cargo audit` no `Cargo.lock` e `npm audit`, contra bancos novos. Se falhar, abre (ou comenta em) uma issue com o rótulo `advisory` |
| Toda segunda | `scheduled-security.yml` | `cargo deny check`, `npm audit`, fuzzing longo e SBOMs |
| Na release | `release.yml` | binários nativos feitos com cargo-auditable (a lista vai dentro do `.node`) e `SHA256SUMS` de cada artefato |

Quando uma checagem falha: atualizar o lock (`cargo update -p <crate>`
costuma bastar) ou, só para uma exceção revisada, acrescentar o ID em
`deny.toml` com o raciocínio e a data de revisão. Localmente:
`cargo deny check`, `cargo audit --deny warnings` e
`scripts/ci/audit-bin.sh <binário>` (precisa de cargo-audit 0.23.0).
