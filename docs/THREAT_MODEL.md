# Modelo de ameaças

## Atualização 2026-12-21 — 0.11 (uma chave raiz)

Vale para o Rust, o `sdk-auth-server`, o `@sdk-auth/node` e o
`createSdkAuthFromEnv`. Decisão na ADR 0021
(`adr/0021-root-key-and-derived-keys.md`), configuração em `CONFIGURATION.md`
("Root key") e adoção em `MIGRATION-0.11.md`.

- **Ameaça.** Uma chave usada para duas finalidades, colada no lugar errado ou
  trocada sem caminho de volta. E a troca de chave em que uma instância velha,
  ainda no ar, apaga ou deixa de abrir o que a nova selou.
- **Controles.**
  - A raiz só alimenta o HKDF. Cada finalidade tem a sua subchave, e saber uma
    não ajuda a achar a raiz nem as outras.
  - O id `root:N` acompanha o que foi selado. Um id desse formato em
    `SDK_AUTH_*_KEY_ID`, em `vaultKeys` ou em `activeKeyId` é recusado: uma raiz
    em standby nunca sela, nem pelo nome.
  - Raiz igual a uma chave de finalidade, raiz de zeros e raiz de teste
    publicada impedem o início. A comparação é em tempo constante no Rust.
  - O banco guarda 16 bytes de conferência de cada geração que já esteve ativa.
    Outra chave com o mesmo número impede o início, antes de selar algo. Uma raiz
    em standby é conferida e nunca gravada: uma errada não toma o número.
  - Com `SDK_AUTH_PASSWORD_SEAL`, cada hash de senha é cifrado e preso ao realm
    e à conta. Quem escreve no banco sem ter a raiz não entra copiando o hash da
    própria conta para outra, nem gravando um calculado fora. Um selo que não
    abre responde como senha errada, gasta o mesmo tempo e soma em
    `sdk_auth_integrity_failures_total`.
  - No Unix, o arquivo da raiz legível por outros usuários é recusado.
  - Um binding antigo, que ignoraria a raiz sem avisar, é recusado pelo BFF.
  - As cópias em memória são zeradas depois do uso, também quando o início é
    recusado. A variável de ambiente é do sistema: prefira a forma `_FILE`.
- **O que não cobre.**
  - O selo cobre só o hash de senha, e vem desligado. Quem escreve no banco
    ainda pode inserir o digest de um token de acesso, uma sessão ou um código de
    recuperação que ele mesmo gerou, ou trocar o e-mail de uma conta e pedir a
    redefinição. Fechar isso exige uma etiqueta por linha, que não existe ainda.
  - O selo não tem data: um hash antigo da mesma conta, guardado de um backup,
    ainda abre se for posto de volta.
  - Em `accept-legacy`, um hash sem selo ainda entra, e o `reseal` sela o que
    encontrar, também o que já foi plantado.
  - Quem lê a memória do processo ou o arquivo da raiz tem todas as chaves. A
    raiz concentra o que antes eram seis segredos, que quase sempre moravam no
    mesmo lugar.
  - A conferência da raiz com o banco pega engano de operação, não um invasor
    que escreve no banco: ele pode apagar a linha de `crypto_key_checks`. Um BFF
    TypeScript sem o `@sdk-auth/node` não tem banco, e só o `kcv` do log serve
    para comparar as instâncias.
  - No Windows, o arquivo herda a ACL do diretório, e o modo não é conferido.

## Atualização 2026-12-15 — 0.11 (senha vazada não serve de prova)

Vale para o kit Rust (core, `sdk-auth-axum`, `sdk-auth-server`) com
`SDK_AUTH_COMPROMISED_PASSWORD=require_change`, o padrão. Configuração em
`CONFIGURATION.md` ("Breached password after a sign-in"), passos de
atualização em `MIGRATION-0.11.md` e a decisão na ADR 0023
(`adr/0023-a-leaked-password-proves-nothing.md`).

- **Ameaça.** Quem tem a senha vazada e uma sessão viva da vítima toma a conta
  sem passar pelo reset: troca a senha ou o e-mail, desliga o MFA, registra uma
  passkey ou vincula um provedor. A sessão pode ser a que o login abriu antes
  da consulta, ou a que um segundo fator concluiu depois dela. Essas operações
  pedem a senha atual de novo, e a senha vazada era justamente essa prova.
- **Controles.**
  - Senha marcada como vazada não serve de prova. Toda operação que pede a
    senha atual de novo responde `403 password_change_required` quando a senha
    está certa e marcada:
    - troca de senha, e definição de senha numa conta que já tem uma;
    - início e troca do TOTP, códigos de recuperação, desligar o MFA;
    - exclusão da conta, troca de e-mail, exportação dos dados;
    - passkeys, vínculo e desvínculo de provedor;
    - o step-up de todas as operações do IAM.

    Só o reset troca a senha, e o link dele vai para o endereço da conta, que
    quem só tem a senha não controla.
  - Uma sessão recente de senha mais segundo fator, aceita no lugar da senha,
    é recusada do mesmo jeito quando a senha dela está marcada.
  - Ordem: senha certa, depois a marca, depois o segundo fator. Senha errada
    segue `401` sem ler a marca, então o `403` não vira oráculo para quem não
    sabe a senha. O `403` sai antes do segundo fator, então o código TOTP ou de
    recuperação não é gasto.
  - A recusa não tem efeito colateral: não revoga sessão, não manda e-mail, não
    grava auditoria e não conta como falha. Se revogasse, quem sabe a senha
    derrubaria as sessões da vítima a cada tentativa. Se mandasse link, cada
    tentativa gastaria o orçamento de reset da vítima, sem que o link servisse
    a quem tentou.
  - O segundo fator relê a marca da senha do desafio antes de verificar a
    prova. Concluído depois da descoberta, ele não cria sessão e responde
    `403`. O desafio no core não é consumido e fica até o reset ou a expiração.
    As rotas do navegador apagam o registro pendente e o cookie dele, e mandam
    o link de redefinição para o endereço da conta. Quem busca o endereço é o
    core: o registro do navegador não o guarda.
  - A descoberta revoga as sessões e consome os desafios de segundo fator
    pendentes da conta numa transação só. Ela trava a conta e confere a revisão
    da senha antes de escrever, na ordem de locks da ADR 0019. Uma troca de
    senha entre a consulta e a revogação preserva as sessões e os desafios
    novos.
  - A reautenticação com uma senha sem marca enfileira a consulta, na mesma
    fila e com os mesmos tetos do login.
- **Janela que sobra.**
  - O commit de um login sem segundo fator que chega depois da revogação: essa
    sessão sobrevive, o login seguinte é recusado e o `/session` dela traz
    `passwordChangeRequired`.
  - A marca perdida, como na 0.10.
  - Um prompt de segundo fator aberto quando a senha é achada falha com `401`,
    porque a revogação já consumiu o desafio, e não manda link. O link sai no
    login seguinte, junto com o `403`.
- **Limites aceitos.**
  - Em `require_change`, marcas ilegíveis (Redis das marcas fora do ar, ou um
    `BreachMarks` próprio que devolve erro) recusam com `503` a gestão da conta,
    o MFA, o segundo fator do login e o step-up do IAM, além do login. A
    alternativa seria aceitar uma senha que pode estar marcada.
  - Em `flag`, a senha vazada continua servindo de prova, de propósito: é o
    modo em que a aplicação pede a troca dentro da sessão.
  - O `403` do segundo fator gasta o orçamento de reset da vítima, como o
    `403` do login. No navegador, sai no máximo um link por registro pendente,
    porque a recusa apaga o registro. Um host que chama
    `request_password_reset_for_challenge` direto com o mesmo token fica só
    sob o orçamento de reset (5 por hora por endereço).
  - Um `browser::router` sem `delivery` em `require_change` não manda link em
    nenhum caminho. Nesse caso, use `flag`.
- **Prova.**
  - `sdk-auth-testing/tests/reauth_breach.rs`: cada família de prova, senha
    errada sem leitura de marca, recusa sem efeito colateral, `flag`, marcas
    ilegíveis, fila e tetos, segundo fator depois da descoberta, desafio
    consumido, revisão velha.
  - `sdk-auth-testing/tests/auth_contract.rs`: revogação e consumo numa
    transação e revisão velha, na memória e no SQLite. Os mesmos contratos
    estão em `sdk-auth-postgres/tests/full_contract.rs`, que roda no job
    `distributed` do CI, contra o PostgreSQL 16, 17 e 18.
  - `sdk-auth-axum/tests/browser_breach.rs`: `403` nas rotas de conta e de MFA,
    `503` com marcas ilegíveis, link no `/mfa/complete`, desafio mantido no
    `503`, e o `401` sem link do prompt aberto na hora da descoberta.

## Atualização 2026-12-13 — 0.10 (senha vazada descoberta depois do login)

Com a checagem de vazamento ligada, o login com a senha certa também consulta a
senha da conta (`SDK_AUTH_COMPROMISED_PASSWORD`, padrão `require_change`).
Configuração em `CONFIGURATION.md` ("Breached password after a sign-in").

- **Ameaça.** Credential stuffing com senhas de listas: quem acerta uma senha
  vazada de uma conta que a reutiliza.
- **Controles.**
  - A consulta roda fora do caminho do login, em tarefas do kit: o login não
    espera a fonte, e quem observa a rede não correlaciona a consulta com um
    login. Só o SHA-1 da senha chega ao mesmo verificador do cadastro (prefixo
    de 5 caracteres, `Add-Padding`); o e-mail nunca sai.
  - A resposta vira uma marca por realm, usuário e revisão da senha. No Redis,
    a chave é `<namespace>:pwmark:` mais um BLAKE3 com chave privada: sem
    e-mail, sem hash de senha, valor `clean` ou `compromised`. Troca de senha
    (reset, troca, definição) muda a revisão e, com ela, a marca; o rehash não.
  - A marca `compromised` dura 400 dias e não é consultada de novo: a senha não
    sai das listas, e uma marca que expirasse com o período de recheque (1 a 90
    dias) deixaria o login seguinte abrir sessão antes da nova consulta.
  - Em `require_change`, o `403 password_change_required` só sai depois de
    `verify_password` correto e antes do segundo fator e de qualquer commit,
    então não cria sessão nem avança Flow. Senha errada, e-mail inexistente e
    conta sem senha seguem `401` idêntico: o `403` não vira oráculo de conta ou
    de senha para quem não sabe a senha. Conta desabilitada não recebe o `403`.
  - Em `require_change`, a descoberta revoga as sessões abertas da conta,
    registradas como `sessions_revoked` do sistema, e só se a revisão da senha
    ainda for a que foi consultada (uma troca de senha no meio preserva as
    sessões novas).
  - Marcas ilegíveis recusam o login de conta ativa em `require_change` (`503
    temporarily_unavailable`); conta desabilitada segue respondendo como
    desabilitada, e em `flag` o login segue. Uma queda da fonte nunca recusa o
    login, em nenhum `SDK_AUTH_BREACH_CHECK`.
  - Uma revogação que falha depois de a marca gravada é tentada 3 vezes na
    tarefa do kit (pausas de 1 s e 2 s); depois disso vira erro no log e conta
    em `revocations_failed`. O login recusado nunca revoga: quem sabe a senha
    vazada derrubaria as sessões da vítima a cada tentativa.
  - Auditoria e log sem PII: `password_compromised` com `{"stage":"login"}`,
    `sessions_revoked` com o motivo, contadores sem rótulo e um `Debug` da fila
    que omite o digest. O digest fica em memória (`Zeroizing`) até a tarefa
    pegar.
- **Janela que sobra.** O login que enfileira a consulta abre sessão. A
  revogação alcança as sessões abertas quando a marca chega, não a de um
  commit que chega depois. O login seguinte é recusado, e o `/session` dessas
  sessões traz `passwordChangeRequired`. Na 0.10, a revogação também não
  alcançava a sessão que um segundo fator concluía depois (contas com TOTP); a
  0.11 fechou essa janela (veja acima). Uma marca perdida (reinício com marcas em memória,
  `FLUSHDB`, despejo no Redis, réplicas sem Redis) devolve um login livre por
  conta até a próxima consulta; o Redis das marcas precisa de `noeviction`.
- **Limites aceitos.**
  - Quem sabe a senha vazada gasta, a cada login, o orçamento de reset da
    vítima (5 por hora por endereço), como o `/password/reset` anônimo já
    permite. A recusa do reset por limite é logada em `debug`; qualquer outra
    recusa, como aviso.
  - Duas réplicas que acham a mesma senha ao mesmo tempo gravam duas marcas e
    dois eventos `password_compromised`. Marcas de revisões antigas ficam órfãs
    até o TTL.
  - O `GET /session` lê a revisão da senha e a marca em toda chamada.
  - Se as 3 tentativas de revogação falham, as sessões abertas valem até
    expirar (o login seguinte já é recusado). O contador
    `revocations_failed` é o aviso.
- **Para a 0.11.**
  - No BFF TypeScript com backend próprio, o `403` espera o envio do link de
    redefinição, sem piso de tempo e sem log (a rota `/password/reset/request`
    usa o piso). Só ocorre depois da senha certa, então não é oráculo, mas um
    envio lento atrasa o `403`.
- **Prova.** `sdk-auth-testing/tests/login_breach.rs` (marca, revogação,
  revisão trocada no meio, marca perdida, marcas ilegíveis, TTL de cada marca),
  `sdk-auth-axum/tests/browser_breach.rs` (`403` sem cookie, `401` idêntico,
  sessão revogada, logs), `sdk-auth/tests/kit_login_stage.rs` (política nomeada,
  pânico da fonte) e `sdk-auth-redis/tests/distributed_contract.rs` (TTL das
  marcas lido do Redis).

## Atualização 2026-12-08 — plano v4, Fase 1 (0.9: endurecimento)

Cada controle cita o teste que o prova. A lista completa, por camada, está em
`QUALITY_GATES.md` ("Fase 1 do plano v4").

- **Pico de logins e fila de hash.** Hash, verificação e verificação falsa
  (conta inexistente) do Argon2 passam pela mesma fila limitada:
  - `SDK_AUTH_MAX_CONCURRENT_HASHES`, de 1 a 256 vagas;
  - espera de até `SDK_AUTH_HASH_QUEUE_TIMEOUT_MS`, de 100 a 30000 ms
    (padrão 2000).

  Com a fila cheia, a chamada falha na hora com `POOL_EXHAUSTED`, que é
  retentável:
  - o axum e o servidor Rust respondem `503` com `Retry-After: 1`;
  - o BFF TS traduz para `ServiceBusyError` e responde igual;
  - nunca vira `401`, então ninguém lê "senha errada";
  - a recusa por fila cheia não conta como tentativa falha, então o usuário
    não se bloqueia sob carga.

  Conta inexistente espera na mesma fila, então a fila cheia não revela se a
  conta existe. Prova: `sdk-auth/tests/kit.rs`
  (`unknown_accounts_wait_in_the_same_bounded_queue`,
  `busy_hashing_never_counts_as_a_failed_attempt`) e
  `sdk-auth-axum/tests/browser_routes.rs`
  (`a_full_hashing_queue_answers_503_with_retry_after`).
- **Adivinhação lenta e distribuída da senha.** As janelas deslizantes deixam
  tentar para sempre, devagar e de muitas redes. Depois de 100 senhas erradas
  seguidas em 30 dias, a senha deixa de ser conferida até uma redefinição
  (`403 password_reset_required`), igual para um endereço sem conta.
  - **O bloqueio vira arma contra o dono?** Não no navegador que ele já usou: o
    cookie `__Host-ska-device` (HMAC-SHA256 da raiz sobre realm, 128 bits
    aleatórios, revisão da senha e e-mail) e o dispositivo confiável ficam fora
    do limite. Num navegador novo, o dono precisa redefinir a senha ou usar
    outro método.
  - **Cookie roubado:** não abre nada. Vale 10 tentativas por hora naquela conta,
    fora do limite de 100, até a senha mudar ou a geração de `lookup` sair. O
    dispositivo confiável roubado vale o mesmo.
  - **Quem sabia a senha antiga:** cada login gera outro cookie, então dava para
    juntar vários. Uma senha nova invalida todos.
  - **Sessão roubada:** as confirmações de senha daquela sessão têm a própria
    contagem de 100, que não para as outras sessões do dono.
  - **Limites:**
    - O limite é por período: um acerto do dono ou 30 dias sem erros zeram a
      contagem.
    - Quem entra várias vezes sem senha (Google, passkey) junta cookies que
      valem até a próxima troca de senha; já está dentro da conta.
    - Quem leva um endereço ao `403` e volta depois pode ver o `401` de novo, o
      que só acontece se alguém entrou, redefiniu a senha ou abriu a conta. Isso
      revela que a conta existe.
    - O contador guarda o e-mail normalizado: até 30 dias sem uso, ou 400 dias
      se o limite foi atingido. A exclusão definitiva da conta o apaga.
    - Sem o resumo da rede (`network_hash`), o bloqueio de 15 minutos por conta
      e rede vale para todos, inclusive o navegador do dono.
    - O cookie guarda uma conta só, a última que entrou. O dono não é avisado
      quando o limite é atingido. Sem raiz ativa ou sem entrega de redefinição,
      o limite fica desligado e o log avisa.
  - Prova: `sdk-auth-testing/tests/login_ceiling.rs`,
    `sdk-auth-axum/tests/browser_routes.rs`
    (`too_many_wrong_passwords_ask_for_a_reset_except_in_the_owners_browser`) e
    `packages/bff/src/index.test.ts` (`the device cookie`).
- **Tempo da falha de login como oráculo.** Depois de trocar o custo do Argon2,
  a senha errada de uma conta antiga demora mais ou menos que a de uma conta
  inexistente. Toda recusa do login por senha que as rotas respondem com o mesmo
  `401` (senha errada, conta inexistente, não verificada ou desativada, fluxo
  expirado) espera até um prazo comum: 250 ms, ou 1,25 vez a mais lenta das
  últimas 32, no máximo 5 s. Limites:
  - uma falha mais lenta que o prazo aparece, e quem manda 32 recusas rápidas
    devolve o prazo ao mínimo. Só um mínimo de 1,25 vez o hash mais pesado da
    base esconde sempre; o log avisa quando uma recusa passa do prazo;
  - fila de hash cheia sobe o prazo de todos, até 5 s. O login certo não espera;
  - um host sem `BlockingExecutor` com timer fica sem o piso.

  Prova:
  `sdk-auth-testing/tests/login_failure_floor.rs` e os testes de
  `sdk-auth-core/src/failure_floor.rs`.
- **Chave de assinatura OIDC rotacionada ou provedor fora do ar.** O cache do
  JWKS:
  - vive pelo `max-age`, entre 5 min e 24 h (padrão 1 h);
  - busca de novo para um `kid` desconhecido, no máximo a cada 5 min;
  - numa queda do provedor, mantém as últimas chaves boas por no máximo um dia
    depois de vencerem; passado isso, recusa ID tokens até uma busca dar
    certo;
  - recusa conjunto de chaves vazio;
  - busca sem seguir redirect, com timeouts de 5 e 10 s e teto de 256 KiB.

  Prova: `sdk-auth-oauth/src/oidc.rs`
  (`a_provider_outage_keeps_the_last_good_keys`,
  `last_good_keys_serve_at_most_a_day_after_expiring`,
  `unknown_kids_refetch_at_most_every_five_minutes`).
- **Logout com access token vencido.** Revoga a sessão no core, com o
  refresh token junto (detalhe na seção `sdk-auth-axum` de 2026-12-07). Prova:
  `exercise_logout_with_expired_access` no contrato de sessão, rodado na
  memória, no SQLite e no PostgreSQL.
- **Piso de sessão (`SDK_AUTH_SESSION_ISSUED_AFTER`,
  `AuthConfig::session_issued_after`).** Feito para depois de um restore ou de
  uma chave vazada. Aceita RFC 3339 com fuso, no máximo
  5 min no futuro; um valor inválido impede a partida com `MISCONFIGURED`,
  sem ecoar o valor. O piso vale assim:
  - o refresh de uma sessão criada antes do piso falha e revoga a sessão;
  - o `validate_access` recusa o access token com `SESSION_REVOKED`;
  - desde a 0.9, também vale para dispositivos confiáveis: um login com uma
    concessão criada antes do piso pede o segundo fator de novo, e as
    concessões do usuário anteriores ao piso são revogadas, não só recusadas.

  Prova: `sdk-auth/tests/kit.rs`
  (`session_floor_refuses_sessions_created_before_it`) e
  `sdk-auth-testing/tests/auth_contract.rs`
  (`*_rejects_sessions_issued_before_the_restore_floor`,
  `*_trusted_devices_issued_before_the_floor_need_mfa`).

  **Limite: recusa, não revoga.** A validação recusa sem gravar
  `revoked_at`. Remover o piso faz voltar a valer as sessões anteriores a
  ele que nunca passaram por refresh. Por isso, o piso fica configurado
  enquanto houver sessão antiga dentro da validade.
- **Cabeçalhos iguais nos três alvos.** BFF TS, `sdk-auth-axum` e
  `sdk-auth-server` mandam os mesmos bytes:
  - `Cross-Origin-Opener-Policy: same-origin`;
  - `Permissions-Policy: camera=(), geolocation=(), microphone=(), payment=(), usb=()`;
  - HSTS `max-age=31536000` por padrão, ajustável até dois anos;
    `includeSubDomains` só por opção; nunca `preload`.

  O HSTS fica desligado para `localhost`, `*.localhost`, a forma com ponto
  final e IPs de loopback. Prova: a suíte `security/conformance` exige os
  bytes exatos nos dois alvos; `sdk-auth-axum/src/browser/mod.rs`
  (`hsts_is_off_for_every_localhost_name`) e o `index.test.ts` do BFF
  ("HSTS on localhost names").
- **Chave do hash de rede obrigatória.** Sem
  `SDK_AUTH_NETWORK_HASH_KEY_B64`, o servidor não sobe. A dispensa exige o
  sinalizador de desenvolvimento
  (`SDK_AUTH_PUBLIC_ORIGIN_ALLOW_INSECURE_LOCALHOST=1`) *e* uma origem `http`
  de loopback. Uma origem `https`, um nome `*.localhost` ou o sinalizador
  sozinho nunca dispensam a chave. Prova:
  `sdk-auth-server/src/config.rs`
  (`only_a_development_origin_may_omit_the_network_key`).
- **Guardas de produção.**
  - Stores em memória são recusados em produção, salvo com
    `allowInMemoryStoresInProduction`. A marca também pega subclasse e cópia de
    outra instalação do pacote. Com `NODE_ENV` ausente, comum em contêineres
    e runtimes de borda, uma origem pública `https` conta como produção; só
    `NODE_ENV` igual a `development` ou `test` desliga a guarda; `Production`,
    `prod` e `staging` não.
  - No BFF, o Redis exige `rediss://` fora do loopback, e o erro nunca ecoa a
    URL. No Rust, o Redis em texto puro só vale com o sinalizador explícito
    de desenvolvimento e um host de loopback (`127.0.0.1`, `localhost`,
    `[::1]`).
  - Um `max-age` de HSTS fora de zero a dois anos impede a criação.
  - Quando o verificador humano ou a fonte de senhas vazadas não responde
    (fora do ar, timeout ou código que não carregou), o evento de `observe`
    da requisição leva `guardUnavailable`, qualquer que seja a política. Um
    chunk ausente conta como queda, nunca como aprovação silenciosa. Com
    `onUnavailable: 'allow'`, o padrão da checagem de senha vazada, a senha
    passa sem checagem, mas agora fica visível. Quem exige a checagem usa
    `'reject'`.

  Prova: `index.test.ts` ("in-memory stores in production", "security
  headers", "a guard that cannot run"), `stores.test.ts` ("Redis transport") e
  `sdk-auth-redis/src/lib.rs`
  (`plaintext_is_restricted_to_explicit_loopback_development`).
- **Binding nativo que não carrega.** O loader dos dois pacotes nativos
  separa os casos:
  - binário ausente: `SDK_AUTH_NATIVE_BINDING_MISSING`, com o comando de
    build;
  - binário presente que não carrega: `SDK_AUTH_NATIVE_BINDING_UNLOADABLE`,
    com a falha original.

  Qualquer outro erro passa intacto. Prova:
  `crates/sdk-auth-node/test/loader.cjs`, rodado sobre cópias fora do
  repositório.
- **Texto puro do PostgreSQL decidido pela conexão discada.** Com
  `SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST`, a regra julga as opções que o
  sqlx montou, não uma segunda leitura da URL. Exige:
  - nenhum socket Unix: nem host com `/` na URL ou em `host=`, nem o
    diretório de socket padrão de uma URL sem host;
  - host de loopback, e todo `host=` e `hostaddr=` da URL de loopback, mesmo
    os que um valor posterior sobrescreve;
  - `hostaddr` de loopback, venha da URL ou de `PGHOSTADDR`. O endereço
    julgado fica fixado nas opções, então o endereço discado é o conferido.

  O `sdk-auth-migrate` conecta pela mesma função
  (`PostgresConfig::connect_options`) e decide o TLS igual ao adapter. Prova:
  `sdk-auth-postgres/src/config.rs`
  (`plaintext_requires_every_host_override_to_be_loopback`,
  `plaintext_judges_pghostaddr_as_sqlx_reads_it`,
  `plaintext_options_dial_the_judged_address`,
  `sqlx_dials_the_query_overrides`) e `sdk-auth-migrate`
  (`plaintext_target_follows_the_adapter_loopback_rule`).
- **Parâmetros da URL do PostgreSQL.** Só chegam ao sqlx os parâmetros que
  ele lê:
  - os inofensivos do libpq saem com aviso;
  - os que pedem uma garantia que o sqlx não dá são recusados com
    `MISCONFIGURED`: `channel_binding=require`, `sslcrl`, `sslcrldir`,
    `gssencmode=require`, `sslnegotiation=direct` e standby em
    `target_session_attrs`;
  - qualquer outro também é recusado com `MISCONFIGURED`.

  Antes, o sqlx registrava em WARN o valor de cada parâmetro que não
  reconhecia, como um `sslpassword=...`. Agora nenhuma mensagem, `Debug` ou
  log repete um valor, e um parâmetro desconhecido aparece só pela posição.
  Prova: `sdk-auth-postgres/src/url_query.rs`
  (`nothing_pasted_into_the_query_is_repeated`,
  `an_unknown_key_is_reported_by_position_only`,
  `unsupported_keys_are_refused_by_name`,
  `sqlx_logs_the_value_of_a_key_it_does_not_read`).
- **pgpass malformado.** Sem senha na URL, no parâmetro `password` e em
  `PGPASSWORD`, o sqlx lê o pgpass (`PGPASSFILE` e depois o arquivo padrão) e
  registra em WARN, com a senha, cada linha que não consegue ler. O SDK
  confere antes cada arquivo que o sqlx leria, com as mesmas regras de linha,
  e recusa com `MISCONFIGURED`; o log dá só o número da linha. Não há
  dispatcher de tracing com escopo: qualquer um, mesmo temporário, desliga de
  vez o repasse do tracing ao crate `log`. Prova:
  `sdk-auth-postgres/src/pgpass.rs` (processo filho com canário; processo só
  com `log` ainda recebe eventos depois do `connect_options`).
- **Transporte do Redis montado pelo SDK.** Depois de validar a URL, o
  `sdk-auth-redis` e o blob store do axum montam o endereço eles mesmos:
  `rediss` sempre com verificação de certificado e de nome, e `redis` só em
  loopback. Nenhuma opção que o crate `redis` leia da URL, nesta versão ou
  numa futura, desliga a verificação. Sozinho, o crate a desligaria com
  `#insecure`. Fragmento, `valkey`, `valkeys` e esquemas de socket Unix
  continuam recusados, e a query só aceita `protocol` (o crate lê o banco só
  do caminho, então `?db=` abria o banco 0).
  Prova: `url_fragments_are_refused`,
  `the_transport_comes_from_the_validated_url` e
  `only_the_protocol_query_parameter_is_accepted`, em
  `sdk-auth-redis/src/lib.rs` e em `sdk-auth-axum/src/redis_store.rs`.
- **Loaders nativos sem pacote de plataforma.** O `index.js` que o napi gera
  para os dois pacotes nativos tentava `@sdk-auth/<pacote>-<plataforma>` em
  27 plataformas, mais um pacote WASI. Nenhum desses nomes foi publicado, e
  quem registrasse um deles no npm teria o próprio código nativo carregado.
  Agora o build passa por `scripts/release/build-native.mjs`, que remove
  esses `require` e falha diante de um formato que não conhece. Ficam só os
  `.node` locais e `NAPI_RS_NATIVE_LIBRARY_PATH`. O teste
  `loader-specifiers.cjs` executa o loader dos 8 alvos de release, e o CI
  confere com `git diff` que o build reproduz o loader commitado. Prova:
  `crates/sdk-auth-node/test/no-platform-requires.cjs` e
  `crates/sdk-auth-node/test/loader-specifiers.cjs`.
- **Advisories de dependências.** O `cargo audit` sobre o `Cargo.lock` e
  sobre o binário do servidor só lista as duas exceções do `deny.toml`
  (RUSTSEC-2023-0071 e RUSTSEC-2026-0543). A 0.9 sobe `quinn-proto` para
  0.11.19, `quinn-udp` para 0.5.16 e `rustix` para 1.1.6, e troca o `serde`
  1.0.229 (retirado) pelo 1.0.230.

- **Relógios diferentes entre nós.** Cada nó data Flows e sessões com o
  próprio relógio. `MAX_CLOCK_SKEW` (2 s, no core) é a diferença aceita entre
  dois nós:
  - Uma transição de Flow num nó até 2 s atrás da anterior grava o horário da
    anterior, então o `updated_at` nunca recua.
  - Mais atrás que isso, a transição falha com `DEPENDENCY_UNAVAILABLE`
    retentável e não muda o Flow, a sessão nem o código do segundo fator. O
    BFF responde `503` (o axum mapeia o código igual): nunca `401`, e não
    conta como login recusado. Antes da 0.9, o mesmo caso dava `INVALID_INPUT`, não
    retentável.
  - A expiração do Flow não tem tolerância.
  - Esse caso gera no máximo um aviso por minuto por processo ("authentication
    flow clock differs from the last writer"). O aviso leva só `skew_ms`,
    `tolerance_ms`, `operation`, `realm_id` e quantos avisos foram
    suprimidos. Qualquer um dos dois nós pode estar errado: um nó adiantado
    faz os nós certos recusarem os Flows que ele tocou, e é neles que o aviso
    aparece. O limitador é um só por processo, para todos os realms: `skew_ms`
    é o da última recusa e `suppressed` soma todos os realms.
  - O refresh e a validação de acesso mantêm um `last_seen_at` até 2 s à
    frente, gravado por um nó adiantado. Um valor mais à frente dá lugar ao
    horário do nó que faz o refresh ou o acesso: assim que um nó certo vê a
    sessão, o relógio errado deixa de esticar a ociosidade.
  - Um `consumed_at` mais de 2 s no futuro fica fora da janela de reuso do
    refresh. Reapresentar o token revoga a família, o lado seguro.
  - Ao conectar, o store PostgreSQL compara uma vez, em segundo plano, o
    relógio do nó com o `clock_timestamp()` do banco. Ele avisa quando a
    diferença passa de 1 s mais metade da ida e volta. O aviso leva só
    números, e a sonda nunca falha a conexão.

  Prova:
  - `sdk-auth-core/src/flow.rs`
    (`a_node_within_the_skew_tolerance_keeps_the_later_time`,
    `a_node_further_behind_fails_retryably_and_changes_nothing`);
  - `flow_clock_skew_contract.rs`,
    `exercise_refresh_last_seen_under_skew`,
    `exercise_access_touch_under_skew` e
    `exercise_refresh_reuse_grace_under_skew`, rodados na memória, no
    SQLite e no PostgreSQL;
  - `flow_clock_skew_log.rs` e `sdk-auth-postgres/src/clock_probe.rs`;
  - o `index.test.ts` do BFF ("clock behind").
- **Riscos residuais.**
  - **Logout com token vencido:** qualquer access token já emitido para uma
    sessão viva consegue encerrá-la até o purge apagar a linha (até 30 dias
    sem purge agendado). O impacto é deslogar aquela sessão. Aceito; está no
    backlog limitar a idade do token aceito.
  - **Rotação de JWKS sem publicação prévia:** durante uma busca em
    andamento, ou nos 5 min seguintes a outra busca, logins com o `kid` novo
    falham. Afeta só disponibilidade, e ninguém de fora provoca a busca.
    Aceito; está no backlog.
  - **Sem comando para revogar antes de um instante:** o piso recusa, mas não
    apaga. Ele precisa ficar configurado até a última sessão antiga vencer.
    O comando está no backlog (plano v4, Fase 2.5).
  - A confiança TLS do PostgreSQL segue a URL e o ambiente do processo
    (`sslrootcert`, `PGSSLROOTCERT`, `SSL_CERT_FILE`, `SSL_CERT_DIR`). A do
    Redis segue só o ambiente (`SSL_CERT_FILE`, `SSL_CERT_DIR`), porque a URL
    não muda mais o transporte. Os sinalizadores de texto puro aceitam
    `localhost`, que passa pelo resolvedor. Fica com o host; detalhe em
    "Responsabilidade do host".
  - Os guards de verificação humana e de senha vazada continuam fora do Rust
    (plano v4, Fase 3).
  - Os digests sem chave (SDK-019) seguem abertos. A Fase 2 do plano v4
    trata deles.
  - **Limites de tempo deslocados pelo desvio entre nós:** com uma
    diferença S entre os relógios, todo limite decidido por um nó se desloca
    até S, para mais ou para menos:
    - o bloqueio por tentativas (o `now` de cada nó; no Redis, o TTL do
      bloqueio conta pelo relógio do Redis) acaba até S antes num nó
      adiantado e dura até S a mais num atrasado;
    - tentativas datadas por um nó adiantado ficam até S a mais na janela;
    - expiração de sessão, desafios e tokens, e os pisos, se deslocam do
      mesmo jeito.
    - os carimbos do próprio nó adiantado (refresh e acesso) esticam a
      ociosidade e a expiração absoluta em até S, até um nó certo ver a
      sessão;
    - num nó S > 2 s atrás, a janela de reuso do refresh abre S depois do
      consumo, em [S − 2 s, S + graça]: um token consumido reapresentado ali,
      nesse nó, recebe um par novo em vez de revogar a família, enquanto o
      sucessor não foi usado.

    Só pesa com S perto dos intervalos (o menor cooldown é de segundos). Com
    NTP, S fica em milissegundos. Aceito; o requisito é NTP em todos os nós
    (ver "Responsabilidade do host").
  - **Memória do hash por padrão:** sem `SDK_AUTH_MAX_CONCURRENT_HASHES`, o
    número de hashes simultâneos é o de CPUs que o processo vê, cerca de
    19 MiB cada. Num contêiner sem cota de CPU, é o número de CPUs do nó: 16
    logins simultâneos num nó de 16 vCPU pedem uns 300 MiB, e um limite de
    memória menor derruba o processo por OOM, sem login nem conta. Defina a
    variável e dimensione a memória (base + vagas × 20 MiB). A 0.10 limita o
    padrão por um orçamento de memória.
  - **Ambiente trocado e restaurado durante a partida:** o SDK relê o
    `PGHOSTADDR` depois que o sqlx monta as opções e recusa uma mudança. Um
    endereço julgado fica fixado, mas um `PGHOSTADDR` que aparece e some
    entre as duas leituras não aparece. O mesmo vale para `PGPASSWORD`,
    `PGPASSFILE`, `HOME` e `APPDATA` entre a checagem do pgpass e a leitura do
    sqlx. Exige código do próprio processo mudando o ambiente (no Node,
    `process.env`).
  - **`PostgresConfig::connect_options()` público:** o `Debug` do
    `PgConnectOptions` do sqlx mostra a senha. Não registre o valor
    devolvido.

## Atualização 2026-12-08 — plano v3, Fase 1.2 (senha e MFA no servidor Rust)

- **Mesmas regras nos dois lados.** A conformidade agora cobre, nos dois
  alvos e com TOTP calculado de verdade:
  - cadastrar o TOTP;
  - confirmar com código errado e com id malformado;
  - o login pedindo o segundo fator, e o dispositivo confiável pulando-o e
    rotacionando a concessão;
  - códigos de recuperação de uso único, invalidados ao gerar outros;
  - esquecer o dispositivo confiável;
  - trocar a senha, recusando sem o segundo fator;
  - desligar o MFA.
- **Prova forte.** Trocar a senha com MFA ligado, gerar códigos novos,
  substituir o TOTP e desligar o MFA exigem a senha atual e um segundo
  fator, conferidos pelo core. A prova de `/password/set` aceita só os
  quatro tipos conhecidos; campos a mais recusam o pedido.
- **Sessão depois de trocar credenciais.** Trocar a senha ou desligar o MFA
  encerra a sessão deste navegador, junto com o desafio de segundo fator e o
  fluxo pendentes.
- **Dispositivo confiável esquecido.** Revogar o dispositivo deste navegador
  apaga o registro local e o cookie na mesma resposta. Um id de outra conta
  responde `404`, igual a um id inexistente.
- **Segredos na memória.** O corpo JSON das rotas é apagado ao sair de escopo,
  agora também nos objetos aninhados (a prova de `/password/set` leva a
  senha). O segredo TOTP e os códigos de recuperação saem uma única vez, com
  `Cache-Control: no-store`.
- **Erro que confunde o usuário.** Senha nova fora da política responde
  `400` nos dois lados. Antes, no TS, respondia `401`, como se a senha
  atual estivesse errada.

## Atualização 2026-12-07 — plano v3, Fase 1.2 (conformidade, sessões e imagem)

- **Duas implementações que divergem.** O BFF TS e o servidor Rust passam
  pela mesma suíte caixa-preta (`security/conformance`), por HTTP cru:
  - pedidos forjados (`Origin`, `Sec-Fetch-Site`, CSRF e cookies ausentes
    ou repetidos);
  - corpos inválidos;
  - credenciais erradas e enumeração de contas;
  - links de uso único;
  - sessões da conta.

  Um desvio de segurança num dos lados falha a suíte.
- **Capacidade que não corresponde à rota.** A suíte confere nos dois sentidos:
  toda capacidade anunciada responde, e toda desligada responde `404`. No
  TS, ela achou rotas de passkey servidas com a capacidade desligada:
  listar, renomear, revogar e registrar passkey na conta sem backend de login
  por passkey (uma credencial que não serviria para entrar). Achou também o
  login por passkey checando o CSRF antes da capacidade. Os dois foram
  corrigidos.
- **Revogar sessão alheia.** O core só revoga sessões do dono do token. O id
  de uma sessão de outra conta responde `404`, igual a um id inexistente, então
  a rota não serve para descobrir ids.
- **Sessão revogada que continua no navegador.** Revogar a sessão atual, ou
  todas, apaga o registro local e o cookie na mesma resposta. O `/logout/all`
  também descarta o desafio de segundo fator e o fluxo pendentes.
- **Refresh concorrente.** As rotas de conta leem a sessão sob o lease dela.
  Oito leituras concorrentes no meio da janela de refresh passam sem revogar
  a sessão por reúso do refresh token.
- **Cursor que derruba o login.** Um cursor de sessão que acabou responde
  `400`, nunca `401`, que levaria o navegador a sair.
- **Contêiner.**
  - Roda com usuário sem privilégio, sobre distroless (sem shell nem gerenciador
    de pacotes), e funciona com raiz somente leitura.
  - O compose de exemplo tira todas as capabilities e liga `no-new-privileges`.
  - O admin vem desligado, e as chaves ficam num volume montado somente leitura.
  - Imagens base fixadas por digest.
- **Banco e Redis no exemplo de compose.** Só escutam no loopback do pod e não
  são alcançáveis de outros contêineres. As flags de texto puro continuam
  valendo só para loopback.
- **Riscos residuais.**
  - **Compose de exemplo:** a senha do PostgreSQL fica no ambiente, visível a
    quem controla o daemon do Docker, que já equivale a root no host.
  - **Fora do pod:** produção deve usar TLS (`VerifyFull` no PostgreSQL,
    `rediss://` no Redis).

## Atualização 2026-12-07 — plano v3, Fase 1.2 (`sdk-auth-server`)

- **Admin exposto.** O listener de administração só aceita endereço de
  loopback. Qualquer outro é recusado na partida, e `off` desliga o listener.
  Até a Fase 1.3 ele não serve nada.
- **Endereço forjado no `X-Forwarded-For`.** O servidor só usa a entrada que o
  proxy mais externo acrescentou: a n-ésima a partir da direita, com
  `SDK_AUTH_TRUSTED_PROXY_HOPS=n`. As entradas à esquerda, digitadas pelo
  cliente, nunca contam. Cabeçalho ausente, curto, longo demais (mais de 64
  entradas) ou inválido gera nenhum fingerprint, e o lock cobre a conta
  inteira. Sem `SDK_AUTH_NETWORK_HASH_KEY_B64`, configurar hops é erro: ficaria
  em silêncio sem efeito.
- **Rotação de IPv6.** O fingerprint usa a rede `/64`, que um assinante
  normalmente controla inteira. Trocar de endereço dentro dela não escapa do
  lock.
- **SSRF pelo webhook de entrega.**
  - A URL precisa ser `https`, sem credenciais. O host é resolvido a cada
    envio, e qualquer endereço interno (privado, loopback, link-local, CGNAT,
    metadados de nuvem, NAT64/6to4 em volta deles) é recusado.
  - A conexão fica presa ao IP checado (sem DNS rebinding), e redirect e proxy
    do ambiente são ignorados.
  - O token do link vai no corpo. O receptor deve validar a assinatura antes
    de confiar no corpo e nunca registrar o token em log. O buffer do corpo é
    zerado depois do envio; a cópia interna do cliente HTTP não é.
- **Prontidão como amplificador.** O `/readyz` é público, mas faz no máximo
  uma passada de sondas por segundo, sob lock, com limite de 2 s. Mil
  chamadas viram uma ida ao banco.
- **Vazamento em log.** O log de acesso tem método, rota (template), status e
  duração. Nunca tem query, cabeçalho, cookie, endereço ou corpo, e rota
  desconhecida aparece como `unmatched`. Erros de configuração citam a
  variável, nunca o valor. O smoke conferiu que nenhuma chave gerada aparece
  nos logs.
- **Chaves geradas.** O `keygen`:
  - nunca imprime chave;
  - cria cada arquivo com `create_new`, então arquivo ou link existente
    falha;
  - recusa tudo se um arquivo já existe, também do outro formato (raiz ou uma
    chave por finalidade);
  - apaga o que escreveu se falhar no meio;
  - no Unix, usa os modos `0700`/`0600`.
- **Dependência fora do ar.** Com Redis configurado e inacessível, o servidor
  não sobe e o `/readyz` responde `503`. Nunca cai para estado local, o que
  dividiria sessões entre réplicas.
- **Riscos residuais.**
  - **TLS e limites de borda:** o servidor não termina TLS nem limita conexões
    por IP. Isso é do proxy na frente.
  - **Windows:** os arquivos de chave herdam a ACL do diretório.
  - **Link de entrega:** se as três tentativas falharem, ele se perde. Não há
    fila persistente, e o usuário pede de novo.
  - **Várias réplicas:** sem Redis, cada réplica tem o próprio estado de
    navegador. O servidor avisa no log, mas não impede.

## Atualização 2026-12-07 — plano v3, Fase 1.2 (`sdk-auth-axum`)

- **Token no navegador.** As rotas Rust seguem o BFF TS: o navegador só recebe
  um identificador aleatório de 256 bits em cookie `__Host-`/`HttpOnly`. Os
  tokens ficam no store, cifrados com XChaCha20-Poly1305. A AAD é a chave de
  armazenamento, então um valor copiado para outra chave não abre.
- **Quem lê o store.** As chaves de armazenamento são fingerprints BLAKE3 com
  chave própria do cookie. Quem lê o Redis não obtém cookie nem token.
- **Corrida de refresh entre abas e réplicas.** A rotação do refresh token
  roda sob lease por sessão; sem ele, duas leituras reapresentariam o mesmo
  token e o core revogaria a sessão como roubada. O lease do Redis guarda um
  token aleatório, é renovado enquanto o dono trabalha e só é liberado por
  compare-and-delete, então um dono lento nunca libera o lease de outro.
- **Falha do store.** Qualquer erro do Redis vira `503`. Uma leitura que
  falhou nunca é tratada como "sem sessão", e uma queda curta não desloga
  ninguém. Um registro que nenhuma chave abre (rotacionada ou adulterada) é
  apagado e o cookie sai, para o navegador não ficar preso.
- **Enumeração de contas.** Cadastro, reenvio de verificação e pedido de reset
  respondem igual, com o mesmo tempo mínimo. A entrega roda em segundo plano
  e só registra o tipo da mensagem em caso de erro, nunca o endereço.
- **Cookie tossing e cabeçalhos repetidos.** Cookie ou cabeçalho (`Origin`,
  `X-CSRF-Token`, `Authorization`) enviado duas vezes conta como ausente.
- **Riscos residuais.**
  - `MemoryBlobStore` vale para um processo só; várias réplicas precisam do
    Redis. O limite é por tipo de registro: estranhos ainda podem encher os
    passos anteriores ao login (OAuth, passkey e fluxo), que respondem `503` até
    vencerem, mas não tomam o lugar das sessões.
  - Os guards de verificação humana e de senha vazada ainda não existem no
    Rust.
  - Desde a 0.9, um logout com o access token já expirado também revoga a
    sessão no core: o core acha a sessão pelo digest do token, mesmo vencido,
    e a revoga, com o refresh token junto. Só vale para token do
    mesmo realm cuja sessão não foi revogada nem venceu; token desconhecido,
    forjado, de outro realm ou de sessão já revogada continua `TOKEN_INVALID`
    e não muda nada, então repetir o logout é inofensivo.

## Atualização 2026-12-07 — plano v3, Fase 1.1

- **Esgotamento de memória pelo Argon2.** Cada hash usa ~19 MiB. Antes, cada
  login concorrente virava uma thread de bloqueio, sem teto: mil logins
  simultâneos pediriam ~19 GB. Agora o `TokioBlockingExecutor` limita os
  hashes simultâneos a uma vaga por CPU; o excedente espera na fila sem segurar
  thread nem memória. A vaga só é devolvida quando o hash termina, então
  cancelar a requisição não burla o limite.
- **Digests sem chave (SDK-019), reavaliado.** Tokens e API keys têm 256 bits
  aleatórios, então quem só lê o banco não consegue invertê-los. Uma chave nos
  digests protegeria contra quem consegue *escrever* no banco e insere um
  digest calculado por ele. Mas esse mesmo atacante já toma qualquer conta
  trocando o `password_hash` por um Argon2 calculado offline. Uma chave só nos
  digests não fecha essa porta. A defesa real é o par "pepper de senha (HMAC
  com chave fora do banco antes do Argon2) + digests com chave", com rotação.
  Fica registrado como item próprio, com ADR, e não como migração isolada.
- **Precisão do throttling no Redis.** O Redis guarda milissegundos; um
  bloqueio pode terminar até 1 ms antes. Sem efeito prático no limite de
  tentativas.

## Atualização 2026-12 — Fase D do plano v2 (eventos, webhooks e guards)

- **SSRF pelo webhook.**
  - O endpoint precisa ser `https`, sem credenciais nem fragmento.
  - Antes de cada passada, o dispatcher resolve o host e recusa:
    - loopback, faixas privadas, link-local, CGNAT e multicast;
    - ULA e documentação;
    - IPv4 mapeado em IPv6, NAT64, 6to4 e Teredo.
  - O IP aprovado fica fixado na conexão, o que fecha o DNS rebinding.
  - O cliente não usa proxy do ambiente e não segue redirect: um 3xx conta
    como falha.
  - Um teste usa um receptor que redireciona para outro endereço local e
    confere que nada chega a ele.
- **Webhook forjado ou repetido.**
  - A assinatura HMAC-SHA256 cobre id, timestamp e corpo.
  - A verificação compara em tempo constante e recusa timestamp fora de 5
    minutos.
  - O receptor deduplica pelo `webhook-id`, porque a entrega é
    *at-least-once*.
  - O segredo anterior continua valendo durante a rotação.
- **Vazamento pelo payload.**
  - O evento leva o `metadata` da auditoria, que nunca contém token, senha,
    digest nem segredo TOTP.
  - O `LoginSucceeded` e o `NewDeviceSignIn` levam user agent e
    `network_hash`, que é um HMAC do endereço e não o IP. Quem recebe o
    webhook passa a guardar esses dados pseudônimos.
- **Receptor fora do ar.** Uma falha não bloqueia o fluxo de autenticação: o
  evento fica no outbox e volta depois. Depois do limite de tentativas, ele vai
  para o hook de dead-letter, em vez de crescer sem fim.
- **Robôs no cadastro e no login.**
  - O desafio humano é ligado depois que a rede leva 429, ou sempre.
  - O token é conferido no servidor contra o hostname do BFF e, no Turnstile,
    contra a ação.
  - Se o provedor cai, a resposta é 503 (`fail_closed`), a menos que o host
    escolha `fail_open`.
  - O BFF não manda ao provedor nenhum dado da conta.
- **Senha vazada.** Só os 5 primeiros caracteres hex do SHA-1 saem do servidor,
  com padding na resposta. Se a fonte cai, o padrão deixa passar, porque a
  política de senha do core continua valendo. O host pode escolher recusar.
- **Aviso de novo dispositivo.** `NewDeviceSignIn` permite avisar o usuário. O
  sinal é fraco por natureza: user agent e rede mudam sem ataque, e um atacante
  pode copiá-los. Use o evento como aviso, nunca como bloqueio.

## Atualização 2026-12 — Fase C do plano v2 (ciclo de vida da conta)

- **Conta desabilitada que ainda entra.** Desabilitar revoga sessões e
  dispositivos confiáveis e fecha todos os desafios pendentes na mesma
  transação. Os três stores recusam criar sessão, aceitar access token e
  rotacionar refresh de conta desabilitada; isso cobre logins em voo (OAuth,
  OTP, MFA, passkey). No PostgreSQL, uma sessão criada em corrida com a
  desabilitação fica inútil, porque toda leitura de token checa `disabled_at`.
- **Recadastro durante a carência.** A conta continua existindo até a exclusão
  definitiva, então o e-mail e as identidades federadas continuam presos a ela.
- **Restauração indevida.** O link de restauração só vale enquanto há exclusão
  agendada; ele nunca levanta um bloqueio de administrador. Bloquear depois do
  pedido também consome o link.
- **Dados pessoais após a exclusão.** A exclusão definitiva apaga a conta em
  cascata, apaga papéis IAM e desafios de OTP, e limpa metadados de auditoria e
  payload do outbox da conta.
- **Sequestro por troca de e-mail.** A troca exige prova fresca (senha, sessão
  MFA ou passkey recente, ou login recente em conta sem senha) e confirmação no
  endereço novo. A confirmação revoga todas as sessões e todos os desafios de
  reset e verificação. O endereço antigo recebe um link de desfazer por 7 dias;
  desfazer também revoga os dispositivos confiáveis. Se o endereço novo já
  existe, o pedido não envia nada, e a resposta é igual. Trocar ou redefinir a
  senha fecha a confirmação pendente, e um pedido cuja sessão acabou no caminho
  não grava nada: quem tinha a senha antiga não leva a conta depois.
- **Conta criada com o e-mail de outra pessoa.** O primeiro login por código num
  endereço nunca verificado apaga a senha e encerra sessões, dispositivos,
  passkeys e desafios de antes: quem cadastrou o endereço alheio não fica com
  acesso. Já o link de verificação do cadastro mantém a senha, porque confirma
  aquele cadastro. Quem não se cadastrou não deve abri-lo. **Limite:** com
  `require_verified_email` desligado, quem cadastrou o endereço alheio pode
  também ligar um TOTP. O login por código é recusado para conta com TOTP, e
  redefinir a senha não tira o segundo fator. O endereço continua não
  verificado, e o dono da caixa não entra. A biblioteca não tem operação que tire
  o TOTP de outra pessoa: o operador pode só bloquear a conta
  (`disable_account`).
- **Token velho de reset ou verificação.** Mudar o e-mail consome os desafios
  pendentes. Um link enviado ao endereço antigo deixa de valer.
- **Senha em conta só social.** Definir senha exige login recente e falha se a
  conta já tiver senha, sem sobrescrever.
- **Exportação como vazamento.** Exportar exige prova fresca. O JSON é montado
  campo a campo: não leva hash de senha, semente TOTP, códigos de recuperação,
  chave pública de passkey, digest de token nem `network_hash`. A auditoria vai
  sem `metadata`. O BFF responde com `no-store`.
- **Session fixation.** O BFF nunca adota um id de sessão vindo do navegador:
  cada login, conclusão de MFA e login federado grava um id novo e aposenta o
  anterior. Um teste planta um cookie antes do login e confere isso.

## Atualização 2026-12 — Fase B do plano v2 (sessões e hot paths)

- **Deadlock entre refresh e revogação.** O refresh travava o token antes da
  sessão; reset, "sair de todos" e a exclusão em cascata travam na ordem
  inversa. Agora todos seguem a ADR 0019 (usuário, sessão, tokens). O contrato
  de refresh paralelo e a corrida refresh × reset × "sair de todos" rodam
  contra o PostgreSQL real.
- **Sessão esquecida aberta.** `session_idle_timeout` (desligado por padrão)
  encerra a sessão sem uso; access e refresh são recusados.
- **Refresh perdido na rede.** Sem janela, repetir o refresh revoga a sessão
  (detecção de reuso). Com `refresh_reuse_grace` (até 60 s), a repetição só vale
  se o token emitido no lugar nunca foi usado, e esse token é aposentado. Se
  ele aparecer depois, conta como reuso e revoga a sessão. Limitação: o access
  token emitido junto com o token aposentado vale até expirar (10 min por
  padrão).
- **Revogação em voo.** `validate_access` não trava a sessão. Uma requisição
  que começou antes de uma revogação confirmada ainda pode passar; a próxima
  já é recusada.
- **Conta desabilitada.** O esquema v14 traz `users.disabled_at`. A leitura do
  access token e o refresh já recusam usuário desabilitado. A Fase C liga o
  bloqueio.
- **Oráculo entre realms.** O id de credencial de passkey era único no banco
  inteiro; um realm descobria que um id existia em outro. Agora é único por
  realm.
- **Crescimento sem fim.** `purge_expired` apaga em lotes, com `SKIP LOCKED`,
  sessões encerradas, tokens e desafios vencidos e contadores ociosos. Ele
  recusa retenção menor que a maior janela de tentativa mais o bloqueio.
  Auditoria e outbox não são apagados.
- **Fila no BFF.** Com `needsRefresh`, a leitura de sessão não pega lease nem
  grava. A rotação continua sob lease, então dois requests nunca rotacionam o
  mesmo refresh token.

## Atualização 2026-12 — onda 1 de endurecimento

- **Bloqueio de conta por terceiros.** O bloqueio duro de senha passa a ser por
  (conta, rede) e por rede. Por conta, só um teto alto com atraso progressivo.
  Quem só conhece o e-mail não tranca mais o dono que entra de outra rede.
  Token de dispositivo confiável válido ignora a chave por conta. Limitação: sem
  `network_hash` informado pelo host, a chave (conta, rede) degrada para uma
  chave por conta.
- **TOTP por força bruta.** As falhas de segundo fator contam por conta entre
  desafios (10 por hora). Antes, cada login com a senha certa abria 5 tentativas
  novas.
- **Abuso de entrega.** Pedido de verificação e de reset tem limite por endereço,
  registrado antes da busca da conta: a resposta não revela existência.
- **Enumeração por tempo no BFF.** A entrega roda em segundo plano, e as
  respostas genéricas têm piso de tempo configurável.
- **Vazamento de cookie por listagem do KV.** As chaves do BFF no Redis são
  HMAC do ID; o digest do código de reset é HMAC com chave.
- **Deadlock em vínculo federado.** `begin` e `complete` travam o usuário antes
  do desafio.
- **Cadeia de suprimentos.** `deny.toml` é a única lista de exceções; CI usa
  `--locked`, ferramentas com versão fixa e imagens por digest; fuzz semanal
  cobre os quatro alvos.
- **Criação de contas em massa.** Contas novas por rede têm limite
  (`signup_network_attempts`), no cadastro por senha e no primeiro login
  federado. O e-mail de vínculo federado gasta o orçamento de entrega do
  endereço. Limitação: sem `network_hash`, o limite por rede não se aplica.
- **Testes que passavam sem rodar.** Os contratos de PostgreSQL e Redis falham
  no CI se o serviço faltar (`SDK_AUTH_REQUIRE_SERVICES=1`). Contratos novos
  provam que N tentativas paralelas nunca passam do limite e que refresh, reset
  e "sair de todos" em corrida não deixam sessão anterior ao reset viva. Um
  teste de modelo compara memory, SQLite e PostgreSQL em sequências aleatórias.

## Atualização 0.8 (2026-10-17)

- Unlink de identidade externa exige a mesma prova fresca do link e nunca
  remove o último meio de acesso (senha, passkey ativa ou outra identidade
  ativa). OTP de e-mail não conta como meio restante. A linha revogada
  permanece sob a chave única e só a mesma conta a reativa, com prova.
- E-mail do provider tem grau tipado (`Hint`, `ProviderVerified`,
  `Authoritative`). Só `Authoritative` cadastra ou seleciona candidato a link;
  endereço mutável ou externo ao provider nunca identifica ninguém. Origem e
  instante da evidência ainda não são persistidos.
- Um único `IdentityResolver` decide federação e OTP a partir de fatos
  (dono do subject, grau do e-mail, dono do e-mail) e política; stores só
  informam o que existe.
- Piso `session_issued_after`, guardado fora do banco, recusa sessão criada
  antes do instante configurado em `validate_access` e `refresh`. Isso fecha a
  janela em que um dump restaurado reativa sessão revogada; sem o piso, a
  janela continua aberta.
- Listagem de identidades devolve apenas id, provider, issuer, subject, e-mail
  verificado no link e datas; nenhum bearer ou prova.

## Atualização 0.7

- Identidade externa usa issuer HTTPS exato mais subject estável; e-mail,
  username, UPN e `preferred_username` nunca autenticam nem são chave durável.
- E-mail verificado igual exige link explícito com sessão e prova fresca; não há
  auto-link. Primeiro login sem conta grava usuário sem senha, identidade,
  sessão, audit e outbox atomicamente.
- Constraints de e-mail e issuer/subject mais retry tipado impedem duplicação em
  corridas. Login local de conta sem senha usa fake verification.
- Sessão de provedor permanece AAL1 até existir profile de assurance explícito;
  claims do provedor não promovem MFA ou phishing resistance implicitamente.
- O caminho padrão isola WebAuthn/OpenSSL dos crates portáveis e possui gate
  zero-setup em Windows, Linux e macOS.
- O pacote Node público exigirá prebuilds assinados, checksums e proveniência;
  distribuição a partir de build local não verificado não faz parte do contrato.
- Respostas HTTP de recuperação/verificação pertencem ao BFF e devem ser
  indistinguíveis para contas existentes e inexistentes. O dispatch opcional
  nunca pode atravessar a fronteira confiável do host.
- Browser não recebe access/refresh, PKCE verifier, nonce pendente, link token,
  challenge MFA ou ceremony token. Cookies carregam apenas IDs aleatórios.
- Stores BFF distribuídos selam estado com AES-256-GCM e AAD contextual; replay
  de ciphertext sob outro tipo/ID falha autenticação.
- Refresh rotation da sessão backend é persistida durante a inspeção; token
  predecessor não permanece como única cópia após uma resposta bem-sucedida.
- Inspeções concorrentes são serializadas por sessão em todas as réplicas;
  múltiplos refreshes simultâneos não podem acionar revogação falsa por replay.
- Código browser é assumido público. Ausência de source maps e minificação
  reduzem exposição acidental, sem substituir controles server-side.

## Atualização 0.6

- PostgreSQL usa TLS `verify-full`, pool limitado, timeouts e transações para
  todas as mudanças que combinam estado, audit e outbox.
- Rate limit é sliding-window exato; conta e rede são buckets independentes.
- Redis oculta subjects com BLAKE3 keyed e falha fechado sem fallback local.
- Outbox usa claims opacos, lease expirável e ack vinculado ao claim.
- IAM serializa mutações por realm para preservar último owner e limites sob corrida.
- Migração offline bloqueia escritores SQLite e startup PostgreSQL até `complete`.

- WebAuthn exige UV, RP ID imutável, origens exatas e estado exclusivamente
  server-side, expirável e single-use.
- Credential ID é único; registro é ligado à sessão e ao usuário que o iniciou.
- Counter positivo não monotônico revoga a passkey e bloqueia criação de sessão.
- Email não é autenticador: não existe magic-link login nem bypass de step-up.
- Password reset preserva passkeys e MFA, mas revoga sessões e trusted devices.
- Estado e credencial do provider persistem `provider_id` e versão e falham
  fechados quando incompatíveis.

- Journaled mutations gravam estado, audit append-only e, quando aplicável,
  outbox na mesma unidade atômica; falha de qualquer escrita causa rollback.
- Audit e outbox são tabelas e APIs distintas para impedir que acknowledgement
  de entrega apague evidência operacional.
- Ciphertexts registram versão, algoritmo e key ID; valores desconhecidos falham
  fechados.
- O provider software não declara FIPS. Um provider validado dependerá do módulo
  e ambiente de execução específicos.
- Assurance é conservador: trusted-device não eleva AAL; TOTP e recovery code não
  são classificados como phishing-resistant.
- BLAKE3 continua como digest legado de tokens em 0.4. A migração para HMAC será
  dual-read para não revogar credenciais silenciosamente.

## Ativos

Senhas, seeds TOTP, recovery codes, passkeys, estado WebAuthn, chaves do vault, bearer tokens, API keys,
sessões, estado OAuth/BFF, papéis, permissões, service accounts, eventos e
isolamento entre realms.

## Adversários considerados

- cliente controlando todos os campos de entrada;
- atacante com senha, token ou banco roubado;
- credential stuffing, enumeração e brute force de MFA;
- replay de refresh, challenge, TOTP, recovery code ou trusted token;
- replay de cerimônia WebAuthn, origin/RP mismatch e authenticator clone;
- concorrência intencional em tokens de uso único;
- tentativa de acesso cross-realm/IDOR;
- privilege escalation por role, scope excessivo ou mutação IAM concorrente;
- replay de API key durante rotação e uso de principal desabilitado;
- leitor do banco sem a chave externa do vault;
- dependência, CI ou binding comprometido.
- indisponibilidade/manipulação de Redis para liberar brute force;
- dispatcher concorrente, crashado ou malicioso tentando ack de claim alheio;
- pool exhaustion, lock contention, schema drift e migração parcial;

## Controles

- Argon2id e verificação falsa para reduzir enumeração por timing;
- tokens aleatórios de 256 bits persistidos somente como BLAKE3 digest;
- TOTP RFC 6238 com janela ±1 e maior counter aceito persistido;
- recovery codes de 80 bits, digest e consumo único;
- XChaCha20-Poly1305 com nonce aleatório, key ID e AAD contextual;
- trusted tokens rotativos, validade absoluta e revogação em replay;
- nenhuma sessão antes da prova MFA;
- email não substitui MFA;
- passkeys com user verification obrigatória e verifier-name binding;
- ceremony state armazenado somente no servidor, com handle de 256 bits, TTL,
  limite de tentativas e consumo atômico;
- allow-list exata de origens HTTPS e identidades Android por signing certificate;
- credential IDs globais únicos, blobs limitados e provider formats versionados;
- signature counter positivo monotônico; anomalia revoga a credencial e gera audit;
- reset de senha preserva fator, revoga sessões e trusted devices;
- senha mais segundo fator para substituir/desativar MFA ou regenerar códigos;
- rate limit sliding exato para login: bloqueio duro por (conta, rede) e por
  rede, atraso progressivo por conta, segundo fator limitado entre desafios e
  entrega limitada por endereço; sucesso libera só a própria tentativa;
- Lua Redis atômico, chaves keyed-BLAKE3 e falha fechada;
- operações de consumo e criação dentro da mesma transação;
- SQL parametrizado, foreign keys e isolamento obrigatório por realm;
- eventos sem segredo em outbox transacional;
- RBAC exato e deny-by-default, sem wildcard ou herança implícita;
- catálogo isolado por realm e limites de cardinalidade contra abuso de memória;
- API keys aleatórias de 256 bits, digest BLAKE3, expiração máxima de 365 dias,
  scopes obrigatórios e grace period de rotação limitado a 24 horas, que uma
  segunda rotação não estende;
- roles, scopes e status do principal reavaliados em toda autorização; a chave
  de uma conta bloqueada ou com exclusão agendada não autoriza;
- somente usuário com email verificado, sessão, senha e MFA frescos opera IAM;
- permissão administrativa revalidada dentro da transação da mutação;
- ninguém concede, retira ou liga uma permissão do papel reservado que não tem:
  gerir papéis ou atribuições não basta para virar dono do realm;
- proteção atômica do bootstrap e do último owner humano com a conta ativa,
  também contra a exclusão da própria conta;
- outbox `FOR UPDATE SKIP LOCKED`, lease limitado e acknowledgement claim-bound;
- schema checksummed, conjunto de tabelas validado e import status fail-closed;
- `unsafe` proibido no código próprio, exceto código gerado pela fronteira N-API;
  WebAuthn/OpenSSL são dependências externas isoladas e auditadas por supply-chain gates.

## Compromisso do banco

Um dump expõe metadados IAM, public keys passkey, ceremony state ainda válido,
ciphertext TOTP e digests. Não expõe private keys do authenticator, seeds, recovery
codes, bearer tokens ou API keys em texto. Se banco e key material forem comprometidos,
confidencialidade do TOTP é perdida; o host deve rotacionar chaves, fatores e
sessões conforme seu plano de incidente.

## Limitações

- TOTP é resistente a replay, não a phishing em tempo real. Passkeys/WebAuthn
  são o autenticador phishing-resistant preferido.
- SHA-1 é usado somente dentro de HMAC-TOTP por interoperabilidade; não é usado
  como hash geral ou assinatura.
- Trusted device não elimina verificação de senha.
- PostgreSQL ou Redis distribuem throttling entre réplicas, mas não substituem
  rate limit global/WAF contra DoS volumétrico.
- JavaScript não oferece zeroização confiável de strings e buffers.
- Memory adapter não é durável nem multiprocesso.
- RBAC 0.3 não modela atributos, relações, contexto ou ownership. O host deve
  fazer a checagem de objeto/tenant depois do grant genérico.
- API keys são bearer credentials e não são phishing-resistant; use validade
  curta, escopo mínimo, TLS, rotação e secret manager.
- Login passkey 0.5 é username-first. A etapa de descoberta pode expor diferenças
  entre conta inexistente, conta sem passkey e conta com passkey; rate limit do
  host e mensagens genéricas continuam obrigatórios. Usernameless/conditional UI
  foi adiado por maturidade da API upstream.
- Attestation é `none`; a SDK não afirma AAL3, hardware-bound ou enterprise provenance.
- OpenSSL aumenta superfície nativa e exige patching operacional rápido.
- Redis Cluster/Sentinel, leitura em réplica e active-active multi-region estão
  fora da 0.6. Redis é um acelerador de segurança, não source of truth de IAM.
- Outbox é at-least-once; consumidores não idempotentes podem repetir efeitos.

## Responsabilidade do host

TLS, cookies, CSRF, CORS, CSP, proxy confiável, WAF, rate limit global, secret
manager/HSM, rotação operacional de chaves, SMTP, backup, retenção, SIEM,
autorização HTTP/por recurso e resposta a incidentes ficam fora da biblioteca.

Todos os nós que compartilham um store precisam de relógio sincronizado (NTP
ou chrony). Cada nó decide expirações e bloqueios com o próprio relógio, e a
biblioteca tolera até 2 s de diferença entre dois nós (`MAX_CLOCK_SKEW`).
Acima disso, passos de Flow falham com `503` até os relógios se acertarem. O
aviso "clock difference between this node and PostgreSQL exceeds the
tolerance" no log da partida aponta um nó fora de sincronia.

Restore de um dump anterior reativa sessão revogada depois desse dump quando
o processo não tem piso fora do banco. `AuthConfig::session_issued_after`, e
`sessionIssuedAfter` na fachada Node, ficam na configuração do processo. Sessão
criada antes desse instante é recusada em `validate_access` e no refresh, mesmo
com `revoked_at` vazio. Sem esse piso, o restore continua voltando ao estado
antigo. O piso não substitui revogação explícita nem cobre queda depois de um
commit já confirmado.

A regra de texto puro do PostgreSQL e do Redis decide só se a conexão usa TLS.
No PostgreSQL, em quem o TLS confia vem da URL e do ambiente do processo. A
triagem de parâmetros da 0.9 deixa passar os de confiança (`sslrootcert` e
afins) como estão. No Redis, só o ambiente decide. Quem controla a URL ou o
ambiente controla essa confiança:

- No PostgreSQL, os parâmetros `sslrootcert`, `ssl-root-cert` e `ssl-ca` da
  URL somam uma raiz às do sistema. O valor pode ser um caminho ou o próprio
  PEM, escrito na URL. `PGSSLROOTCERT` faz o mesmo pelo ambiente.
- `SSL_CERT_FILE` e `SSL_CERT_DIR` trocam o repositório de certificados do
  sistema, no PostgreSQL e no Redis. Com qualquer um dos dois definido, só
  valem as raízes que eles apontam.
- No PostgreSQL, o parâmetro `options` da URL, as formas `options[...]` e
  `PGOPTIONS` definem configurações da sessão no servidor, como `search_path`.
  Não mudam o transporte, mas mudam onde e como as consultas rodam.

Trate `SDK_AUTH_POSTGRES_URL`, `SDK_AUTH_REDIS_URL` e o ambiente do processo
como segredos do mesmo nível das chaves:

- entregue as URLs por secret manager ou pela forma `_FILE`;
- restrinja quem altera o ambiente do deploy;
- não defina variáveis `PG*`, `SSL_CERT_FILE` ou `SSL_CERT_DIR` sem saber o
  que elas trocam.
- aponte `NAPI_RS_NATIVE_LIBRARY_PATH` só para um binário que você mesmo
  compilou, porque o loader carrega o que estiver ali;
- deixe o pgpass bem formado e legível só pelo dono.

Os sinalizadores de texto puro (`SDK_AUTH_POSTGRES_ALLOW_INSECURE_LOCALHOST`,
`SDK_AUTH_REDIS_ALLOW_INSECURE_LOCALHOST`) aceitam o nome `localhost`. Esse
nome passa pelo resolvedor do sistema, que normalmente responde pelo
`/etc/hosts`. Um resolvedor mal configurado pode mandar a consulta ao DNS e
levar a conexão sem TLS para outra máquina. Com TLS, o certificado barra o
desvio; sem TLS, nada barra. Em CI, staging e qualquer ambiente parecido com
produção, use os literais `127.0.0.1` ou `[::1]`. O mesmo vale para a exceção
de loopback do Redis no BFF.
