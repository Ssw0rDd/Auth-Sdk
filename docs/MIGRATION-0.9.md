# Migração 0.8 → 0.9

A 0.9 continua o endurecimento da 0.8. A série 0.x aceita quebras quando elas
fecham uma falha. Cada item diz o que muda, quem é afetado e o que fazer.

## Fila de hash de senha com limite de espera

**O que muda.** O `TokioBlockingExecutor` já limitava quantos hashes Argon2
rodam ao mesmo tempo; o excedente esperava na fila sem limite. Agora a espera
por uma vaga tem teto (2 s por padrão). Passado o teto, a chamada falha na hora
com `POOL_EXHAUSTED` (`AuthError::hashing_busy()`, `retryable = true`), que o
contrato HTTP traduz em `503 temporarily_unavailable` com `Retry-After: 1`. O
login de conta inexistente usa a mesma fila (o `fake_verify` também espera
vaga), então a fila cheia responde igual para conta existente e inexistente.

O BFF TS e o `sdk-auth-axum` respondem igual: todo `503` causado por
`POOL_EXHAUSTED` (fila de hash ou pool de conexões do PostgreSQL) leva
`Retry-After: 1`, inclusive nas rotas com tempo mínimo de resposta. Os demais
`503` (store, Redis, banco fora do ar) continuam sem o cabeçalho.

Uma resposta "ocupado" não conta como tentativa falha: o core devolve a
tentativa a todos os limites que ela tinha gasto (par conta+rede, rede, conta,
cadastro por endereço e por rede, reautenticação). Assim, quem repete a senha
certa durante um pico não bloqueia a própria conta nem a rede do escritório.

Configuração:

| Onde | Vagas (1 a 256) | Espera (100 ms a 30 s) |
|---|---|---|
| Variável de ambiente (`AuthKit::from_env`, `sdk-auth-server`) | `SDK_AUTH_MAX_CONCURRENT_HASHES` | `SDK_AUTH_HASH_QUEUE_TIMEOUT_MS` (padrão 2000) |
| `AuthKitBuilder` | `max_concurrent_hashes` | `hash_queue_timeout` |
| Node (`NodeAuthOptions`, `NodePostgresAuthOptions`) | `maxConcurrentHashes` | `hashQueueTimeoutMs` |

O padrão de vagas não muda: uma por CPU, no mínimo duas. Valor fora da faixa
falha na inicialização com `MISCONFIGURED`, e a mensagem cita a variável, nunca
o valor.

**Quem é afetado.**

- Clientes sob rajada de login: em vez de esperar sem limite, recebem `503`
  com `Retry-After: 1`. Trate como "tente de novo em instantes", com backoff.
- `AuthKitBuilder::max_concurrent_hashes` acima de 256 agora falha no `build`.
- Quem monta o runtime Tokio à mão: a fila cheia usa o timer do runtime. Use
  `enable_all()` (ou `enable_time()`); `#[tokio::main]` já faz isso.
- Backend próprio no BFF (sem o binding nativo): lance `ServiceBusyError`,
  exportado por `@sdk-auth/bff`, quando o serviço estiver só ocupado, para ter
  o mesmo `503` com `Retry-After`. Os adapters de `@sdk-auth/bff/node` já
  traduzem `POOL_EXHAUSTED` nele, inclusive nas chamadas de Flow.

**O que fazer.** Ajuste as vagas à memória do host (cada hash usa ~19 MiB) e a
espera ao tempo que o cliente aceita esperar. Monitore `503` no login como
sinal de capacidade.

## OIDC: renovação das chaves do provedor (JWKS)

**O que muda.** Antes, o JWKS era lido uma vez, na descoberta, e nunca mais: se
o provedor girasse a chave, todo login falhava até reiniciar o processo. Agora:

- O JWKS fica em cache pelo `max-age` do `Cache-Control` da resposta, limitado
  a 5 min..24 h (1 h quando não há `max-age`; na descoberta genérica o cabeçalho
  não é visível e vale 1 h).
- Um ID token com `kid` desconhecido força uma nova leitura, no máximo uma vez a
  cada 5 minutos por provedor, e a verificação roda de novo com o conjunto novo.
  Tokens forjados não conseguem forçar leituras em sequência.
- Se a leitura falhar (rede, 5xx, JSON inválido ou conjunto sem chave
  utilizável), o último conjunto bom continua valendo. O log `warn` traz só o
  id do provedor e o tipo da falha, nunca a URL, o token ou as chaves.
- Esse conjunto vencido vale por no máximo 24 h depois de vencer. Passado
  isso, o login por esse provedor falha com `DEPENDENCY_UNAVAILABLE` até uma
  leitura dar certo: chave velha demais pode ter sido revogada pelo provedor.

**Quem é afetado.** Ninguém precisa mudar código. O `sdk-auth-oauth` passa a
depender de `tracing` para esse aviso.

## Logout com access token expirado revoga a sessão

**O que muda.** Antes, um logout com o access token já vencido não revogava a
sessão no core, e o refresh token continuava válido. Agora o core acha a sessão
pelo digest do token, mesmo vencido (ou com a sessão ociosa), e a revoga. Só vale
para token do mesmo realm cuja sessão não foi revogada nem venceu. Token
desconhecido, forjado, de outro realm ou de sessão já revogada continua
`TOKEN_INVALID` e não muda nada; repetir o logout é inofensivo.

**Quem é afetado.** Adapters de store próprios. O trait `SessionStore` ganhou
`find_access_session(realm, digest, now)`. A implementação padrão devolve
`None`, o que mantém o comportamento da 0.8 (token vencido não desloga). Memory,
SQLite e PostgreSQL já implementam.

**O que fazer.** Em store próprio, implemente `find_access_session`: devolva
dono e id da sessão ligada ao digest quando a sessão não está revogada e
`expires_at > now`, ignorando a validade do próprio access token, o tempo ocioso
e o status do usuário. O exercício
`contracts::session::exercise_logout_with_expired_access` cobre o contrato.

## Piso de sessão pela configuração do processo

**O que muda.** O piso `AuthConfig::session_issued_after` (sessões criadas antes
dele são recusadas na validação e no refresh, mesmo com `revoked_at` vazio)
agora pode vir de fora do código:

- Variável `SDK_AUTH_SESSION_ISSUED_AFTER`, lida por `AuthKit::from_env` e pelo
  `sdk-auth-server`: instante RFC 3339 com fuso (`2026-12-08T10:00:00Z`).
- `AuthKitBuilder::session_issued_after(instante)`. Ele sobrevive a um
  `auth_config` posterior; se os dois definirem piso, vale o mais recente.

Um piso mais de 5 minutos no futuro é recusado com `MISCONFIGURED`, porque
recusaria toda sessão nova até lá. Valor inválido também falha com
`MISCONFIGURED`, citando a variável, nunca o valor.

O piso também vale para dispositivos confiáveis: um login com um dispositivo
confiável concedido antes do piso pede o segundo fator de novo, e essa
concessão é revogada.

O piso recusa sessões antigas, mas não as revoga: a validação recusa sem gravar
`revoked_at` (só o refresh revoga). Se o piso for removido depois, as sessões
anteriores a ele que nunca passaram por refresh voltam a valer. Mantenha o
piso enquanto houver sessões antigas dentro do prazo de validade. Um comando
que revoga de vez tudo o que foi emitido antes de um instante fica para depois.

**Quem é afetado.** No Node, `sessionIssuedAfter` inválido falhava com
`INVALID_INPUT`; agora falha com `MISCONFIGURED:sessionIssuedAfter ...`, e
também recusa piso mais de 5 minutos no futuro.

**O que fazer.** Depois de restaurar um backup, defina o piso no instante do
restore. Depois de vazamento de chave, defina no instante atual. Guarde o valor
fora do banco.

## Cabeçalhos de segurança: COOP, Permissions-Policy e HSTS

**O que muda.** Toda resposta do BFF TS e do servidor Rust (`sdk-auth-axum`)
ganha dois cabeçalhos, com o mesmo valor nos dois:

- `Cross-Origin-Opener-Policy: same-origin`;
- `Permissions-Policy: camera=(), geolocation=(), microphone=(), payment=(), usb=()`.
  As features de passkey (`publickey-credentials-*`) ficam no padrão do
  navegador.

Além disso, as respostas passam a mandar
`Strict-Transport-Security: max-age=31536000` quando a origem pública é `https`
e o host não é local: `localhost`, um nome terminado em `.localhost`,
`127.0.0.1` ou `[::1]` (maiúsculas e um ponto final no host não contam). Em
origem `http` ou local ele nunca é enviado, qualquer que seja a configuração.
Não há `preload`.

| Onde | Desligar | Ajustar |
|---|---|---|
| BFF (`createAuthBff`) | `hsts: false` ou `hsts: { maxAgeSeconds: 0 }` | `hsts: { maxAgeSeconds, includeSubDomains }` |
| `sdk-auth-axum` | `BrowserConfig::hsts(0, false)` | `BrowserConfig::hsts(max_age, include_subdomains)` |
| `sdk-auth-server` | `SDK_AUTH_HSTS_MAX_AGE_SECONDS=0` | `SDK_AUTH_HSTS_MAX_AGE_SECONDS`, `SDK_AUTH_HSTS_INCLUDE_SUBDOMAINS=1` |

O `max-age` vai de 0 a 63072000 (dois anos); fora disso a inicialização falha.

**Quem é afetado.** Quem serve outras aplicações no mesmo host por `http`: o
navegador passa a exigir `https` nesse host por um ano. Quem abre o fluxo de
login em popup e lê `window.opener` de outra origem: o COOP corta esse vínculo.

**O que fazer.** Confirme que o host público só atende por `https` antes do
deploy. Use `includeSubDomains` só quando todos os subdomínios já forem `https`.

O HSTS vai nas respostas do SDK: o router de browser do `sdk-auth-axum`, o BFF
e o `sdk-auth-server`. O navegador o aplica ao host inteiro depois da primeira
resposta, mas uma visita que nunca passa por uma rota do SDK não o recebe. Para
cobrir as rotas do seu app, mande o mesmo valor nelas
(`BrowserConfig::strict_transport_security()` no axum) ou no proxy.

## Servidor: chave de network-hash obrigatória

**O que muda.** O `sdk-auth-server` não sobe sem
`SDK_AUTH_NETWORK_HASH_KEY_B64`. Sem ela o servidor não distingue redes: o
bloqueio de senha cobre a conta inteira, o que permite travar a conta de
alguém de qualquer lugar, e o cadastro fica sem limite por rede. Só uma origem
pública `http` em loopback (`localhost`, `127.0.0.1` ou `[::1]`, com
`SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1`) dispensa a chave. Uma
origem `https` sempre exige a chave, mesmo com essa flag.

**Quem é afetado.** Deploys do servidor que não definiam a variável. Quem usa o
`keygen` (como no `examples/server`) já tem a chave.

**O que fazer.** Gere 32 bytes aleatórios (`openssl rand -base64 32`, ou o
`keygen`) e defina `SDK_AUTH_NETWORK_HASH_KEY_B64` (ou `_FILE`).

## BFF: guardas de produção e IPv6 por /64

**O que muda.**

- **Stores em memória.** Em produção, o BFF recusa os stores em memória
  (`transactions`, `sessions`, `pendingFlows`, `trustedDevices`): eles perdem
  tudo a cada reinício e não funcionam com mais de uma réplica. O BFF considera
  produção:
  - `NODE_ENV=production` (maiúsculas e espaços não importam);
  - ou `publicOrigin` `https` num host que não seja loopback, `localhost.` nem
    `*.localhost` (a mesma regra do HSTS), com `NODE_ENV` ausente, vazio ou
    com qualquer valor que não seja `development` nem `test` (`prod`,
    `staging`). Muitos containers não definem `NODE_ENV`. Um runtime sem
    `process` (edge) conta como `NODE_ENV` ausente.

  Para aceitar mesmo assim, passe `allowInMemoryStoresInProduction: true`. A
  recusa também pega uma subclasse e um store de outra cópia do pacote. Só
  `NODE_ENV` igual a `development` ou `test` (sem diferenciar maiúsculas)
  desliga a segunda condição, mesmo numa origem pública; por isso não o use
  em produção. A memória padrão da verificação humana fica de fora: ela só
  decide quando pedir o desafio, e perdê-la não derruba nenhuma sessão.
- **Guardas que não rodam.** Quando a verificação humana ou a checagem de
  senha vazada não consegue responder, o evento do `observe` daquela
  requisição traz `guardUnavailable`, uma lista com `'human_verification'`
  e/ou `'breach_check'` (as duas, se as duas falharam na mesma requisição). Isso vale para provedor fora do ar, tempo esgotado ou
  resposta inválida, e também para o código do guarda que não carregou (um
  chunk lazy que o empacotador deixou de fora). O campo aparece mesmo quando
  `onUnavailable` deixou a requisição passar, então uma senha não conferida
  não passa mais em silêncio.
- **Redis.** `createRedisAtomicBlobStore` recusa um cliente cuja URL não seja
  `rediss://`, salvo em loopback. O erro nunca mostra a URL. Um cliente sem URL
  conhecida não é conferido.
- **IPv6.** `networkHash` agrupa endereços IPv6 pelo `/64`, como o servidor
  Rust já fazia, e trata o IPv4 mapeado (`::ffff:a.b.c.d`) como IPv4. Antes
  disso, tira porta, colchetes e zone id, como o servidor faz ao ler o socket
  e o `X-Forwarded-For` (`[fe80::1%eth0]:443` vira `fe80::/64`;
  `203.0.113.7:443` vira `203.0.113.7`). Para o comportamento antigo, passe
  `{ groupIpv6By64: false }`. Um IPv6 com porta e sem colchetes
  (`::ffff:203.0.113.7:51234`) passa a lançar `invalid network address`, em
  vez de virar um balde só dele: escreva `[v6]:porta`.

**Quem é afetado.**

- BFF em produção com stores em memória: deixa de subir. Isso inclui um
  container sem `NODE_ENV` cuja origem pública é `https`.
- Quem consome o `observe`: o evento pode ter o campo novo
  `guardUnavailable`. Alerte quando ele aparecer.
- Redis sem TLS fora do loopback, inclusive `redis://host` com
  `socket: { tls: true }`: escreva `rediss://`.
- Quem entrega ao `networkHash` um IPv6 com porta sem colchetes: corrija o
  formato, ou a chamada lança.
- Clientes IPv6, e endereços que chegavam com porta: a impressão de rede muda
  uma vez, então os contadores por rede e o estado da verificação humana
  desses clientes recomeçam do zero.

**O que fazer.** Use os stores cifrados com Redis em produção. Se você já
agrupava por `/64` antes de chamar `networkHash`, o resultado só se mantém
se o valor estava escrito exatamente como `2001:db8:1:2::/64` (com o sufixo
`/64` e sem zeros à esquerda). Outra grafia, como `2001:db8:1:2::`, passa a
dar outra impressão; nesse caso, entregue o endereço cru.

## BFF: `verifyWebhook` recusa tolerância inválida

**O que muda.** `verifyWebhook` lança `TypeError` quando `toleranceSeconds`
não é um inteiro de 0 a 3600, ou quando `now()` não devolve um número
finito. Antes, um `NaN` desligava a checagem de horário, e uma assinatura
antiga passava. Sem a opção, a tolerância continua 300 s.

**Quem é afetado.** Quem lê a tolerância de configuração sem validar: uma
variável vazia vira `NaN`.

**O que fazer.** Valide o número na inicialização, ou não passe a opção.

## Pacotes nativos: erro claro quando falta o binário

**O que muda.** `@sdk-auth/node` e `@sdk-auth/oauth-node` passam a ter
`loader.cjs` como `main`. Ele carrega o `index.js` gerado pelo napi. Quando
nenhum binário serve para a plataforma, o erro passa a ter o código
`SDK_AUTH_NATIVE_BINDING_MISSING` e explica como compilar (com OpenSSL, com
OpenSSL embutido ou sem passkeys). Quando o binário existe mas não carrega
(falta a `libssl`, outra arquitetura, versão errada), o código passa a ser
`SDK_AUTH_NATIVE_BINDING_UNLOADABLE` e a mensagem cita a falha real. O erro
original fica em `cause`. Os
pacotes empacotam só binários com nome de plataforma
(`sdk-auth-node.<plataforma>.node`).

**Quem é afetado.** Quem importava `@sdk-auth/node/index.js` (ou
`@sdk-auth/oauth-node/index.js`) pelo caminho. Os dois pacotes declaram
`exports` com só a raiz e o `package.json`, então esse import falha com
`ERR_PACKAGE_PATH_NOT_EXPORTED`: importe `@sdk-auth/node`.

**Também muda.** Os loaders deixam de procurar pacotes por plataforma
(`@sdk-auth/node-<plataforma>`, `@sdk-auth/oauth-node-<plataforma>` e o pacote
WASI). Nenhum deles foi publicado, e quem registrasse um desses nomes teria
o próprio código nativo carregado. Agora só valem arquivos ao lado do
`index.js` (os `.node` e um `<nome>.wasi.cjs`, que os pacotes não trazem) e o
`NAPI_RS_NATIVE_LIBRARY_PATH`. O `npm run build` dos dois
pacotes passa por `scripts/release/build-native.mjs`, que gera o loader e
remove esses `require`. Um `napi build` chamado direto devolve o loader
antigo, e o `npm test` falha.

Quem instalou por conta própria um pacote de plataforma com um desses nomes
deve apontar `NAPI_RS_NATIVE_LIBRARY_PATH` para o `.node` ou copiá-lo para a
pasta do pacote.

## `sdk-auth-migrate`: uso em argumento inválido

**O que muda.** Com argumentos inválidos, o `sdk-auth-migrate` imprime o uso no
stderr e sai com código 2, sem tocar em nenhum banco. Antes ele saía com 1 e
`migration failed: invalid_input`.

## PostgreSQL: texto puro só com a conexão inteira em loopback

**O que muda.** Com `SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST` (ou
`--allow-insecure-localhost` no `sdk-auth-migrate`), a 0.8 olhava só o host
da URL. A 0.9 julga a conexão que o sqlx vai abrir e recusa com
`MISCONFIGURED` quando:
- a conexão usa socket Unix: um `host=/var/run/postgresql`, um host com `/`
  ou `%2F`, ou uma URL sem host;
- algum `host=` ou `hostaddr=` da URL não é de loopback, mesmo que um valor
  posterior o sobrescreva;
- `PGHOSTADDR` traz um IP fora do loopback.

O endereço julgado fica fixado nas opções. Com TLS, que é o padrão, nada
muda. O `sdk-auth-migrate` passa a decidir pelo mesmo código do adapter,
`PostgresConfig::connect_options()`, que agora é público. O `Debug` das
opções devolvidas mostra a senha, então não registre esse valor.

**Quem é afetado.** Ambientes de desenvolvimento que usam socket Unix ou
`PGHOSTADDR` junto com o sinalizador de texto puro.

**O que fazer.** Use `postgres://usuario@127.0.0.1:5432/banco` (ou `[::1]`),
sem `host=` de socket, e tire ou ajuste o `PGHOSTADDR`.

## PostgreSQL: só os parâmetros de URL que o sqlx lê

**O que muda.** A URL do PostgreSQL passa a aceitar só os parâmetros que o sqlx
0.9 lê:
- `sslmode` (o SDK decide o modo de qualquer jeito);
- `sslrootcert`/`ssl-root-cert`/`ssl-ca`, `sslcert` e `sslkey`;
- `host`, `hostaddr`, `port`, `dbname`, `user`, `password`;
- `application_name` (o do SDK vence) e `statement-cache-capacity`;
- `options` e `options[...]`.

Qualquer outro parâmetro faz a configuração falhar com `MISCONFIGURED`. O
motivo: o sqlx loga em WARN cada parâmetro que não reconhece, com o valor, e
assim um `sslpassword=...` ou um `pasword=...` digitado errado ia para o log
em texto claro. Nenhum desses parâmetros funcionava antes, porque o sqlx os
ignorava.

Alguns parâmetros do libpq são removidos da URL com um aviso no log, e a
conexão segue:
- `channel_binding` com `disable` ou `prefer`;
- `connect_timeout` (vale `PostgresPoolConfig::connect_timeout`, 5 s por
  padrão);
- `target_session_attrs` com `any`, `read-write` ou `primary`;
- `sslnegotiation=postgres`;
- `gssencmode` com `disable` ou `prefer`.

Outros são recusados com uma mensagem própria, porque o sqlx não faz o que eles
pedem:
- `channel_binding=require`: o sqlx autentica com SCRAM sem channel binding;
  o TLS `verify-full` continua autenticando o servidor;
- `target_session_attrs` com `read-only`, `standby` ou `prefer-standby`;
- `sslcrl` e `sslcrldir`: o sqlx não consulta lista de revogação;
- `sslnegotiation=direct`;
- `gssencmode=require`.

A mensagem nunca repete a URL nem um valor. Um parâmetro desconhecido aparece
só pela posição, no log.

**Quem é afetado.** Quem copiou a URL de um painel ou de outra ferramenta:
- Neon acrescenta `&channel_binding=require`;
- URLs no estilo Prisma, inclusive o pooler do Supabase, trazem `schema`,
  `pgbouncer`, `connection_limit`, `pool_timeout`, `socket_timeout`,
  `statement_cache_size`, `sslaccept`, `sslidentity` ou `sslpassword`;
- URLs JDBC e do Heroku para Java trazem `ssl=true`, `sslfactory` ou
  `currentSchema`;
- ajustes do libpq como `keepalives*`, `tcp_user_timeout`,
  `client_encoding`, `sslsni` ou `service`.

Vale para tudo que conecta pelo `sdk-auth-postgres`: `PostgresAuthStore`,
`PostgresMigrator`, `AuthKit`, `@sdk-auth/node`, `sdk-auth-server` e
`sdk-auth-migrate`.

**O que fazer.** Tire da URL os parâmetros que a mensagem citar. Para um
`search_path` próprio, use `options=-c search_path=...` (codificado na URL).

## Redis: só `protocol` na query da URL

**O que muda.** O rate limiter Redis e o blob store do axum aceitam na query
só `protocol` (`2`, `3`, `resp2` ou `resp3`). Qualquer outra chave dá
`MISCONFIGURED`, sem repetir o nome dela. O crate `redis` lê o número do banco
só do caminho: um `?db=3` abria o banco 0 sem aviso, e duas instalações com o
mesmo `namespace` passavam a dividir contadores. Uma URL com fragmento também
dá `MISCONFIGURED`: o crate lia `rediss://...#insecure` como "não verificar o
certificado".

**Quem é afetado.** URLs Redis com query, como `?db=3` ou `?ssl_cert_reqs=...`,
ou com fragmento.

**O que fazer.** Ponha o banco no caminho (`rediss://host:6380/3`) e tire as
outras chaves. A verificação de certificado não se desliga pela URL.

## PostgreSQL: pgpass com linha malformada recusa a configuração

**O que muda.** Sem senha na URL, no parâmetro `password` e em `PGPASSWORD`, o
sqlx lê o pgpass (`PGPASSFILE` e depois `~/.pgpass`, ou
`%APPDATA%\postgresql\pgpass.conf` no Windows). Ele registrava em WARN, com a
senha, cada linha que não conseguia ler. A 0.9 confere esses arquivos antes e
recusa com `MISCONFIGURED` quando uma linha está malformada, mesmo uma de
outro host. Um aviso no log dá o número da linha, nunca o texto. O
`PGHOSTADDR` também é relido depois do parse: se mudar no meio, o texto puro é
recusado.

**Quem é afetado.** Quem usa pgpass com alguma linha fora do formato
`host:porta:banco:usuário:senha` (com `\:` e `\\` como escapes).

**O que fazer.** Corrija ou apague a linha indicada; comentários começam com
`#` na primeira coluna.

## Dependências com advisories

**O que muda.** O `Cargo.lock` da 0.9 sobe:
- `quinn-proto` para 0.11.19 (RUSTSEC-2026-0523 e RUSTSEC-2026-0524);
- `quinn-udp` para 0.5.16 (RUSTSEC-2026-0538);
- `rustix` para 1.1.6 (RUSTSEC-2026-0486);
- `serde`, `serde_core` e `serde_derive` para 1.0.230, porque a 1.0.229 foi
  retirada.

Os dois do quinn chegam pelo `reqwest`.

**Quem é afetado.** Quem depende dos crates pelo git ou por caminho: o seu
`Cargo.lock` não muda sozinho.

**O que fazer.** Rode
`cargo update -p quinn-proto -p quinn-udp -p rustix -p serde -p serde_core -p serde_derive`
e confira com `cargo audit` ou `cargo deny check advisories`.

## Relógios entre nós: passo de Flow atrasado vira `503` retentável

**O que muda.** Cada nó data Flows e sessões com o próprio relógio. A 0.9
aceita até 2 s de diferença entre dois nós (`MAX_CLOCK_SKEW`, no core):

- Um passo de Flow (avançar, cancelar, senha, segundo fator) num nó até 2 s
  atrás do nó que fez o passo anterior agora passa. O Flow guarda o horário
  mais recente. Antes, falhava com `INVALID_INPUT`, não retentável.
- Mais atrás que isso, o passo falha com `DEPENDENCY_UNAVAILABLE`,
  `retryable = true` e a mensagem "authentication flow clock is behind". O
  BFF responde `503 temporarily_unavailable`, como o `sdk-auth-axum` faria
  com o mesmo código (ele não tem rotas de Flow). O Flow, a
  sessão e o código do segundo fator ficam como estavam. O processo registra
  no máximo um aviso por minuto, só com números de tempo, a operação e o
  realm.
- O refresh e a validação de acesso mantêm um `last_seen_at` até 2 s à
  frente e trocam um mais à frente pelo próprio horário. Um `consumed_at` mais de 2 s no futuro fica
  fora da janela de reuso do refresh.
- Ao conectar, o `PostgresAuthStore` compara uma vez o relógio do nó com o do
  banco. Ele avisa no log quando a diferença passa de 1 s mais metade da ida
  e volta. A comparação roda em segundo plano e nunca falha a conexão.

**Quem é afetado.**
- Quem roda mais de um nó sem NTP.
- Quem tratava pelo código o erro de um passo de Flow: nesse caso,
  `INVALID_INPUT` deixa de aparecer. No Node, o erro chega como
  `DEPENDENCY_UNAVAILABLE:authentication flow clock is behind`.
- Quem implementa `SessionStore` por conta própria: o `authenticate_access`
  também precisa reescrever um `last_seen_at` mais de 2 s à frente
  (`SessionCheck::touches` faz a conta).

**O que fazer.**
- Rode NTP ou chrony em todos os nós que compartilham o store.
- Trate `DEPENDENCY_UNAVAILABLE` com `retryable = true` como "tente de novo".
- Um nó mais de 2 s adiantado faz os outros recusarem com `503` os Flows que
  ele tocou, e o aviso aparece nos nós certos. Corrija o relógio do nó
  adiantado: o aviso não diz qual dos dois está errado.
