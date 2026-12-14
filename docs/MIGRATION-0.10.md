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

## Senhas vazadas no servidor Rust (HIBP)

**O que muda.**

- O `sdk-auth-server` e todo kit do crate `sdk-auth` passam a consultar o
  HIBP Pwned Passwords a cada senha nova (cadastro, definição, troca e
  redefinição), depois das regras locais e antes do hash. Sai só o prefixo de
  5 dígitos hex do SHA-1, com `Add-Padding`; o resto é comparado no processo.
- Uma senha vazada recebe
  `400 {"error":"password_compromised","reason":"compromised"}`, como no BFF.
- O padrão é `api`: se a fonte não responder em 1,5 s, a senha é aceita e sai
  um único aviso no log por queda.
- A feature `breach-check` entrou nas features padrão do `sdk-auth`. Com ela,
  tanto o `AuthKit::from_env` quanto o `AuthKit::builder()` começam com o HIBP
  em `api`. Desligar é explícito: `SDK_AUTH_BREACH_CHECK=off` ou
  `AuthKitBuilder::breach_check_off()`. Quem compila sem as features padrão
  não consulta nada até chamar `AuthKitBuilder::breach_check`.
- Ao subir, o kit escreve uma linha INFO, `password breach check`, com o modo
  e o host da fonte (nunca a URL).
- O `sdk-auth-core` não faz chamada de rede: o `AuthService` só consulta a
  fonte que recebe pelo builder.

**Quem é afetado e o que fazer.**

- **Servidor ou aplicação sem saída para a internet** (NetworkPolicy que nega
  egress, rede isolada): no modo `api`, nada quebra. Cada senha nova espera o
  timeout (1,5 s por padrão) e é aceita, e o log mostra um único WARN por
  queda, não um por pedido. Para não pagar essa espera, escolha um:
  - libere HTTPS para `api.pwnedpasswords.com`;
  - aponte `SDK_AUTH_BREACH_CHECK_URL` (ou `HibpBreachChecker::with_url` no
    código) para um espelho interno da API de faixas (https, terminando em
    `/`; endereço privado é aceito, link-local e metadata de nuvem não);
  - desligue com `SDK_AUTH_BREACH_CHECK=off` ou `.breach_check_off()`.
- **Quem monta o kit em código** (`AuthKit::builder()`): passa a consultar o
  HIBP sem mudar uma linha. Para manter o comportamento da 0.9, chame
  `.breach_check_off()` ou compile o `sdk-auth` com
  `default-features = false`.
- **Testes que montam kit em código:** chame `.breach_check_off()` ou passe
  uma fonte local em `.breach_check(...)`, para não depender da rede.
- **Quem quer recusar quando a fonte cai:** `SDK_AUTH_BREACH_CHECK=strict`. A
  rota responde `503 temporarily_unavailable` com `Retry-After: 5`, e o
  cadastro recusado assim não gasta o limite de tentativas.
- **Testes de integração que sobem o servidor:** use `off` ou um servidor
  local com `SDK_AUTH_BREACH_CHECK_URL=http://127.0.0.1:<porta>/range/` e
  `SDK_AUTH_BREACH_CHECK_ALLOW_INSECURE_LOCALHOST=1`, para não depender da
  rede.
- **Quem trata o `/capabilities`:** `passwordBreachCheck` passa a ser `true`
  quando há fonte.
- **Fonte própria:** implemente `PasswordBreachChecker`. Ela recebe o SHA-1
  em `Zeroizing<[u8; 20]>`, nunca a senha, e devolve `Ok(true)` para vazada
  ou `Err(BreachUnavailable)` quando não sabe.

Veja [CONFIGURATION.md](CONFIGURATION.md#breached-password-check).

### Senha vazada descoberta depois do login (Rust)

**O que muda.** Com a checagem ligada, um login com a senha certa também
consulta a senha da conta, fora do caminho do login, uma vez a cada 30 dias
por senha enquanto ela estiver limpa. Uma senha vazada não é consultada de
novo: a marca dura até a troca da senha. Se ela estiver vazada, o próximo
login certo recebe
`403 {"error":"password_change_required"}`, sem sessão, e um link de
redefinição sai pelo caminho do reset (`SDK_AUTH_COMPROMISED_PASSWORD`, padrão
`require_change`). Uma senha errada continua `401`.

**O primeiro login ainda abre sessão.** A consulta não está no caminho do
login, então o login que a enfileira abre sessão normalmente. Em
`require_change`, quando a consulta acha a senha vazada, as sessões que a conta
tem abertas nesse momento são revogadas (registro `sessions_revoked` com
`{"stage":"login","reason":"password_compromised"}`), e o login seguinte é
recusado. Não são revogadas as sessões que a consulta alcança por corrida: a
que um segundo fator conclui depois de a consulta responder (o caso comum de
uma conta com TOTP) e a de um commit que chega depois dela. O `/session` dessas
traz `user.passwordChangeRequired: true`, e o login seguinte é recusado do mesmo
jeito. Em `flag` nenhuma sessão é revogada.

**Quem é afetado e o que fazer.**

- **Quem tem usuários com senhas antigas e vazadas:** depois da atualização,
  eles recebem o `403` e o link de redefinição. A tela de login precisa tratar
  `password_change_required` (o `@sdk-auth/browser` já tem o código) e mandar
  a pessoa para o e-mail.
- **Quem prefere não bloquear:** `SDK_AUTH_COMPROMISED_PASSWORD=flag` deixa o
  login seguir, e `/session` traz `user.passwordChangeRequired: true` para a
  aplicação pedir a troca. `off` mantém o login da 0.9.
- **`sdk-auth-server` sem `SDK_AUTH_DELIVERY_WEBHOOK_URL`:** não há como mandar
  o link, então o servidor usa `flag` e avisa no log ao subir. Um
  `browser::router` do axum sem `delivery` em `require_change` também avisa no
  log, e o `403` sai sem link.
- **Binding Node (`@sdk-auth/node`):** o binding não tem fonte de vazamentos
  na 0.10, então a checagem depois do login roda só no servidor Rust.
  `compromisedPassword` aceita apenas `off` ou ausente; `require_change` ou
  `flag` para a partida com `MISCONFIGURED`. Não repasse esses valores ao
  binding.
- **Quem desliga a checagem** (`SDK_AUTH_BREACH_CHECK=off`) e nomeia uma
  política diferente de `off`: a partida para com `MISCONFIGURED`.
- **Várias réplicas:** com `SDK_AUTH_REDIS_URL`, as marcas ficam no Redis e
  cada senha é consultada uma vez, não uma por réplica. Sem Redis, as marcas
  ficam na memória de cada processo: somem no reinício e não são divididas.
- **Marca perdida devolve um login livre:** se a marca some (reinício com
  marcas em memória, `FLUSHDB`, ou despejo no Redis), o login seguinte com a
  senha vazada abre sessão e enfileira a consulta de novo; só depois a senha é
  marcada de novo e, em `require_change`, as sessões são revogadas de novo.
  Configure `maxmemory-policy noeviction` no Redis que guarda as chaves
  `<namespace>:pwmark:*` (o namespace padrão é `sdk-auth`), ou use um banco do
  Redis só para elas. Políticas `allkeys-*` despejam a marca como qualquer
  outra chave.
- **`SDK_AUTH_BREACH_CHECK=strict` não muda este estágio:** `strict` faz uma
  queda da fonte recusar **senhas novas**. O estágio do login nunca recusa por
  queda da fonte, em nenhum modo.
- **Marcas ilegíveis recusam o login em `require_change`:** com o Redis das
  marcas fora do ar, ou um `BreachMarks` próprio que devolve erro, o login com a
  senha certa responde `503 temporarily_unavailable` (`DEPENDENCY_UNAVAILABLE`
  no core, retentável), porque a marca pode existir. Em `flag` o login segue. Uma marca que não pôde ser gravada não
  recusa nada: a descoberta não é registrada nem revoga sessões, e o login
  seguinte enfileira a consulta de novo.
- **Kit montado em código:** `AuthKitBuilder::compromised_password` com
  `require_change` ou `flag`, sem fonte de vazamentos ou fora de um runtime
  Tokio (as consultas rodam em tarefas dele), para o `build` com `MISCONFIGURED`
  citando `SDK_AUTH_COMPROMISED_PASSWORD`. Sem chamar o método, o kit sobe com o
  estágio desligado e avisa no log quando falta o runtime.
- **Custo do `GET /session`:** com o estágio ligado, cada chamada lê a revisão da
  senha da conta (uma busca por e-mail no store) e a marca (uma ida ao Redis
  quando as marcas estão lá), para toda sessão, haja ou não alguém marcado.
  Conte isso na carga do store e do Redis se o `/session` é consultado com
  frequência; `SDK_AUTH_COMPROMISED_PASSWORD=off` tira esse custo.
- **Store próprio:** implemente `AuditStore::append_audit` para que a
  descoberta entre no audit log e no outbox. Sem ele, a senha é marcada mesmo
  assim, e o log avisa uma vez por processo que a descoberta não foi
  registrada. Implemente também `IdentityStore::account_status`: com a senha
  já marcada como vazada, um store que não responde faz o login falhar com o
  erro dele, em vez de abrir sessão.

## `observe.operation` com o modelo da rota

**O que muda.** No BFF TypeScript, o campo `operation` do evento de `observe`
deixa de levar o caminho cru e passa a ser o modelo da rota, com o método:
`POST /auth/password`, `GET /auth/session` e, nas rotas de provedor,
`POST /auth/oauth/{provider}/start` ou `GET /auth/oauth/{provider}/callback`
(o mesmo valor para qualquer provedor). O que o BFF não serve, seja caminho
desconhecido, método que a rota não aceita ou um método inventado, vira
`unmatched`. O prefixo é o `basePath` configurado.

**Por quê.** O caminho cru era texto escolhido por quem faz a requisição:
usado como rótulo de métrica, dava cardinalidade ilimitada e deixava um
atacante escrever na sua série.

**Quem é afetado e o que fazer.** Quem usa `operation` como rótulo ou filtro:

- séries por provedor (`/auth/oauth/google/start`) viram uma só com
  `{provider}`; se precisa do provedor, leia-o do seu próprio contexto;
- caminhos de sondagem e rotas com método errado (405) agora aparecem como
  `unmatched`: alerte sobre o volume de `unmatched`, não sobre cada caminho;
- o evento é emitido do mesmo jeito; o primeiro pode sair uns milissegundos
  depois, porque a tabela de rotas carrega sob demanda.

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

## Parâmetros do Argon2 pela tabela da OWASP

O piso deixou de ser fixo (19456 KiB e 2 passadas, sem teto). Agora vale a
tabela de equivalência da OWASP, com tetos:

| Passadas (t) | Memória mínima (KiB) |
|---|---|
| 1 | 47104 |
| 2 | 19456 |
| 3 | 12288 |
| 4 | 9216 |
| 5 a 10 | 7168 |

Tetos: 1 GiB (1048576 KiB), 10 passadas e de 1 a 8 lanes (p).

- **Quem usa o padrão (19456 × 2 × 1):** nada muda.
- **Configurações que passam a ser recusadas:** p acima de 8, memória acima de
  1 GiB ou mais de 10 passadas. Antes elas geravam hash; agora o processo não
  sobe e o erro é `MISCONFIGURED` (`argon2id parameters are outside the OWASP
  equivalence table`). Escolha uma linha da tabela.
- **Configurações que passam a ser aceitas:** menos memória com mais passadas,
  como 7168 × 5 (o padrão do Keycloak) ou 12288 × 3. As linhas de 4 e 5
  passadas não aparecem no apêndice C do ASVS 5.0;
  `Argon2Settings::meets_asvs_appendix_c()` diz quando é o caso.
- **Hashes já gravados:** continuam verificando. O `needs_rehash` não mudou:
  um hash com memória, passadas ou lanes abaixo do configurado é refeito no
  próximo login. Trocar de linha (de 19456 × 2 para 7168 × 5, por exemplo)
  deixa um dos parâmetros abaixo do novo valor, então os hashes vão sendo
  refeitos conforme cada usuário entra.
- **Onde configurar:** `SDK_AUTH_ARGON2_MEMORY_KIB`, `SDK_AUTH_ARGON2_ITERATIONS`
  e `SDK_AUTH_ARGON2_PARALLELISM` no servidor e no kit (as três ou nenhuma; só
  uma ou duas impedem a partida) e `argon2: { memoryKib, iterations, parallelism }`
  no `NodeAuthService`. O servidor registra um aviso na partida quando a
  configuração é uma das linhas 4 e 5.
- **Números das variáveis:** as variáveis inteiras lidas pelo Rust aceitam só
  de 1 a 10 dígitos ASCII. `+7168`, `00000019456` (11 dígitos), espaços e `_`
  passam a ser recusados, como já eram no host TypeScript.
- **Valor em bytes no lugar de KiB** (por exemplo, 19456000): agora é recusado
  pelo teto de memória, em vez de pedir 18 GiB ao alocador.
- **Aviso de memória na partida:** o servidor registra um aviso quando a memória
  por hash vezes `SDK_AUTH_MAX_CONCURRENT_HASHES` (ou um por CPU, no mínimo dois)
  passa de 8 GiB, com o pico estimado. É só aviso: nada é recusado. Ele sai só
  no servidor: o `AuthKitBuilder::from_env`, usado sem o servidor, e o binding
  Node não avisam, então calcule `memoryKib * maxConcurrentHashes` ao escolher.
- **Hash gravado com custo absurdo:** ao verificar, um hash que declara t acima
  de 64, memória acima de 4 GiB, p acima de 64 ou um custo que o próprio Argon2
  não executa (t ou p igual a zero, memória abaixo de 8 por lane, número maior
  que 32 bits) deixa de ser executado: conta
  como senha errada, no mesmo caminho de tempo de uma conta desconhecida, e o
  log registra um aviso sem dados pessoais. Os tetos são folgados de propósito,
  porque instalações antigas podem ter hashes com t acima de 10, e esses
  continuam verificando.
- **Janela de enumeração por tempo depois de trocar de linha:** as contas que
  ainda não refizeram o hash verificam com os parâmetros antigos, e o hash falso
  das contas desconhecidas usa os novos. A diferença de tempo vai de 6% a 95%
  (de 1,6 a 26 ms) e não segue o produto memória × passadas; só as linhas de 3
  a 5 passadas ficam a menos de 2 ms entre si. Mesmo assim, poucas tentativas
  por e-mail bastam para usá-la como oráculo e enumerar contas até o próximo
  login de cada uma. O piso de tempo nas falhas do login, previsto para a 0.11,
  fecha essa janela.

## Limite por rede na conclusão do reset de senha

`ResetPasswordRequest` (Rust) ganhou o campo `device: DeviceContext`, e
`NodeAuthService.resetPassword` aceita `device` como quarto argumento
(opcional). A conclusão do reset passou a gastar `reset:net:{rede}` (30 por
hora, a política `signup_network_attempts`) antes de consultar a fonte de
vazamentos e de gerar o hash, seja qual for o token.

- **Quem usa as rotas do navegador, o servidor ou o BFF:** nada a fazer; eles já
  enviam a impressão digital da rede.
- **Quem chama `reset_password` direto em Rust:** preencha `device` (use
  `DeviceContext::default()` para manter o comportamento antigo, que fica sem o
  limite por rede). Passe a impressão digital da rede, calculada com chave
  própria, para ter o limite.
- **Troca e definição de senha:** a fonte de vazamentos passou a ser consultada
  depois da prova (senha atual e segundo fator, ou a prova de autenticador).
  Um palpite errado da senha atual não gera mais consulta. Uma senha vazada
  continua recusada com `compromised` quando a prova está certa.

## Presets de sessão e ociosidade de 72 horas

Os tempos de sessão passaram a ser julgados por um nível (`SessionPreset`,
`SDK_AUTH_SESSION_PRESET`): `aal1` (o padrão), `aal2`, `aal3` ou `custom`. A
ociosidade, que estava desligada, agora é de 72 horas no padrão.

| Preset | Access | Sessão | Remember-me | Ociosidade |
|---|---|---|---|---|
| `aal1` (padrão) | 10 min | 7 d | 30 d | 72 h |
| `aal2` | 10 min | 12 h | não há | 30 min |
| `aal3` | 5 min | 8 h | não há | 15 min |
| `custom` | livre | livre | livre | livre, ou desligada |

As faixas aceitas de cada variável estão em `docs/CONFIGURATION.md`. Os tetos de
`aal2` e `aal3` são os do NIST SP 800-63B-4; a ociosidade de 72 h do `aal1` é uma
decisão de risco (o ASVS 5.0 7.1.1 pede a justificativa) e segue a referência de
mercado de 3 dias de ociosidade e 30 de prazo absoluto.

- **O preset ajusta os tempos, mas não torna a sessão AAL2 ou AAL3.** Para isso o
  MFA precisa ser obrigatório para a conta, e isso é política do app.
- **Sessões paradas por mais de 72 h terminam**, inclusive as que já existem:
  o `last_seen_at` já era gravado. Elas caem no primeiro uso depois da
  atualização, e o refresh devolve o mesmo erro de sessão expirada.
- **Access, sessão e remember-me não mudam** no `aal1`.
- **App móvel que só renova a sessão uma vez por semana:** suba a ociosidade
  (até 7 dias no `aal1`) ou use `custom`.
- **Manter o comportamento da 0.9:** `SDK_AUTH_SESSION_PRESET=custom` e
  `SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS=0`. O servidor registra um aviso na
  partida, porque o ASVS 5.0 7.3.1 (ociosidade) não é atendido.
- **Host Rust com `AuthConfig` própria:** o campo novo `session_preset` quebra o
  literal de struct (use `..AuthConfig::default()`), e quem montava
  `session_idle_timeout: None` com o padrão passa a receber `Misconfigured`: declare
  `session_preset: SessionPreset::Custom`. Os limites do preset valem em
  `validate()` (por exemplo, `access_token_ttl` acima de 3600 s no `aal1`). Para
  partir de um nível, use `AuthConfig::default().with_session_preset(...)` e depois
  ajuste, ou `with_session(preset, SessionOverrides { .. })`, que já confere as
  faixas.
- **Remember-me no `aal2` e no `aal3`:** o pedido com `rememberMe: true` é aceito e
  ignorado (o mesmo prazo, e o cookie sem `Max-Age`), porque o NIST pede que um
  navegador lembrado não substitua a autenticação. No login nativo do Node, o
  resultado traz `persistent: false`; quem monta a página deve tirar a caixa de remember-me.
- **Node:** `sessionPreset`, `accessTtlSeconds`, `sessionTtlSeconds`,
  `rememberMeTtlSeconds`, `idleTimeoutSeconds` e `touchIntervalSeconds`
  nas opções de `NodeAuthService` e `connectPostgres`; `rememberMeAvailable()` diz se
  o login pode ser lembrado. Fora da faixa, o construtor lança `MISCONFIGURED` com o
  nome da opção.
