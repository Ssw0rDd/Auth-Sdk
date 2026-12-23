# Migração 0.10 → 0.11

A série 0.x aceita quebras quando elas fecham uma falha. Cada item diz o que
muda, quem é afetado e o que fazer. Este arquivo cresce com a 0.11.

## Uma chave raiz

**O que muda.** `SDK_AUTH_ROOT_KEY_B64`, com `SDK_AUTH_ROOT_KEY_GENERATION`,
substitui as seis chaves por finalidade, no Rust, no `sdk-auth-server` e no
`createSdkAuthFromEnv` ([ADR 0021](adr/0021-root-key-and-derived-keys.md),
[configuração](CONFIGURATION.md#root-key)). O `sdk-auth-server keygen` passou a
gerar a raiz.

**Quem é afetado e o que fazer.**

- **Quem já tem as chaves por finalidade:** nada é obrigatório. Sem a raiz,
  tudo funciona como antes, e o servidor avisa no log que essas variáveis vão
  sair um dia.
- **Quem chama o `keygen` num script:** acrescente `--legacy` para receber os
  mesmos arquivos de antes. Sem a opção, saem `SDK_AUTH_ROOT_KEY_B64` e
  `SDK_AUTH_DELIVERY_WEBHOOK_SECRET`. O `keygen` recusa um diretório que já
  tenha chaves de qualquer um dos dois formatos.
- **Quem copiou `examples/production`, `examples/kubernetes` ou
  `examples/server`:** os modelos novos pedem só a raiz. Numa instalação
  existente, não troque o seu `compose.yaml` pelo novo: siga a adoção abaixo.

**Para adotar a raiz sem derrubar ninguém.** A ordem importa. Uma instância
sem a raiz não abre o que ela selou, e o `sdk-auth-server` **apaga** o registro
de navegador que não consegue abrir.

1. Gere a raiz num diretório novo (`sdk-auth-server keygen --out <dir>`) e guarde
   uma cópia fora do banco. Use só o arquivo da raiz: o `SDK_AUTH_REALM_ID` que o
   comando imprime é para uma instalação nova, e trocar o seu esconde as contas.
2. Em **todas** as instâncias, acrescente a raiz em standby e mantenha as chaves
   atuais:

   ```sh
   SDK_AUTH_ROOT_KEY_B64_FILE=/run/secrets/SDK_AUTH_ROOT_KEY_B64
   SDK_AUTH_ROOT_KEY_GENERATION=1
   SDK_AUTH_ROOT_KEY_STATE=standby
   ```

3. Confira no log de cada uma a linha `keyring ... generations=[1:standby]` com o
   mesmo `kcv`. Num kit Rust próprio, ela exige um subscriber do `tracing`.
4. Remova `SDK_AUTH_ROOT_KEY_STATE` e implante de novo. A raiz passa a selar.
   Ninguém sai, e nenhum contador zera. O banco passa a reconhecer essa chave: outra
   chave com o mesmo número impede o início. Guarde uma cópia fora do banco e do
   host e confira com `sdk-auth-server verify-backup <arquivo>`.
5. As chaves antigas podem ficar. Para remover cada uma, espere **todas** as
   instâncias passarem do passo 4 e então:

   | Chave | Antes de remover | O que acontece ao remover |
   |---|---|---|
   | `SDK_AUTH_VAULT_KEY_B64` | rode `sdk-auth-server reseal` em cada realm (num host próprio, `rewrap_mfa_secrets` até devolver 0); 10 minutos depois, rode de novo e confira `resealed 0 ... under root:1` | nada; sem o passo anterior, os segundos fatores antigos param de abrir |
   | `SDK_AUTH_BFF_KEY_B64` | espere 30 dias, ou o maior prazo que você configurou para "lembrar de mim" e dispositivo confiável | quem ainda tem um registro antigo entra de novo, com o segundo fator |
   | `SDK_AUTH_BFF_INDEX_KEY_B64` | nada | todos os navegadores saem uma vez e deixam de ser dispositivos confiáveis; durante a implantação gradual, podem sair mais de uma vez |
   | `SDK_AUTH_NETWORK_HASH_KEY_B64` | nada | as contagens por rede zeram, e o aviso de dispositivo novo sai mais uma vez |
   | `SDK_AUTH_REDIS_PRIVACY_KEY_B64` | nada | as contagens e bloqueios no Redis zeram, e as marcas de senha vazada são refeitas no login seguinte |
   | `SDK_AUTH_EMAIL_OTP_KEY_B64` | nada | os códigos pendentes deixam de valer |

**Esquema v15.** Só acrescenta a tabela `crypto_key_checks`. Rode a migração antes
de implantar. Um processo da 0.10 que já está no ar continua lendo e gravando no
mesmo PostgreSQL, mas o **migrador** da 0.10 recusa o banco novo
(`SCHEMA_INCOMPATIBLE`): veja [Para voltar atrás](#voltar-esquema-v15). Em
SQLite, guarde uma cópia do arquivo antes de migrar. Loja própria em
Rust: implemente `RootKeyStore` e, para selar senhas,
`IdentityStore::password_hashes`. `ChangePassword::expected_password_hash` virou
`expected_revision`: compare a revisão da senha, não o texto guardado.
Para importar de SQLite para PostgreSQL, importe **antes** do primeiro início com
a raiz ativa: ele grava uma linha, e o importador só aceita um banco vazio.

**Senha selada (opcional).** Com a raiz ativa em todas as instâncias,
`SDK_AUTH_PASSWORD_SEAL` prende cada hash de senha à sua conta. Os passos estão
em [CONFIGURATION](CONFIGURATION.md#sealed-passwords). Só ligue depois de decidir
ficar na 0.11, e em **todos** os processos que usam o banco: **uma versão anterior não lê uma senha selada**, e não há comando
que tire o selo.

<a id="voltar-esquema-v15"></a>
**Para voltar atrás.**

- **O esquema v15 fica.** Não rode o passo de migração da 0.10 num banco que a
  0.11 já migrou:
  - PostgreSQL com Compose: suba só o servidor, com
    `docker compose up -d --no-deps sdk-auth`. No Kubernetes, não aplique o Job
    de migração. Num host Node, tire `migrate: true`.
  - SQLite: o servidor e o kit Rust da 0.10 sempre migram ao abrir, então não
    abrem o arquivo novo. Volte com a cópia feita antes da migração; o que foi
    gravado depois dela se perde. Um host Node sem `migrate: true` abre o arquivo.
- Com `SDK_AUTH_PASSWORD_SEAL` já usado, não há volta para uma versão anterior.
- Com a raiz em standby, remova também as três variáveis.
- Depois de ativa, uma versão anterior não abre `root:N`. Antes de trocar a
  versão:
  1. volte para `SDK_AUTH_ROOT_KEY_STATE=standby` com as chaves antigas (com o
     documento, `"active": 0` e sem `lookup`) em todas as instâncias;
  2. rode `sdk-auth-server reseal` e confira que a linha cita a chave antiga (se
     ele falhar por haver senha selada, pare: não há volta);
  3. espere o prazo da tabela para os registros de navegador, ou apague no Redis
     as chaves do BFF: todos entram de novo. No BFF TypeScript da 0.10, um
     registro de dispositivo confiável que não abre responde `503` ao login
     daquele navegador, então não pule este passo;
  4. remova as variáveis da raiz junto com a troca: o Node 0.10 recusa uma
     variável `SDK_AUTH_*` que não conhece.

## Piso de tempo nas falhas de login

**O que muda.** Um login por senha recusado (senha errada, conta inexistente,
não verificada ou desativada) demora pelo menos 250 ms, ou 1,25 vez a mais lenta
das últimas 32 recusas (no máximo 5 s). Fecha a janela descrita na migração da 0.10: depois de trocar o custo do
Argon2, o tempo da resposta dizia se a conta existia. O login certo, o
`password_change_required`, o bloqueio por tentativas e a fila de hash cheia não
esperam.

**Quem é afetado e o que fazer.**

- Servidor Rust, `AuthKit` e Node: nada. Para mudar o mínimo, use
  `SDK_AUTH_LOGIN_FAILURE_FLOOR_MS` (0 a 5000), `loginFailureFloorMs` ou
  `AuthConfig::login_failure_floor`. Testes com muitas senhas erradas ficam mais
  lentos: use 0 neles.
- `AuthConfig` ganhou o campo `login_failure_floor`: um literal sem
  `..AuthConfig::default()` deixa de compilar.
- Quem monta o próprio runtime do Tokio precisa do timer (`enable_all` ou
  `enable_time`): sem ele, a espera de uma falha entra em pânico.
- Um `BlockingExecutor` próprio compila sem mudanças, mas fica sem o piso até
  implementar `wait_until`.

## Limite de senhas erradas seguidas

**O que muda.** Depois de 100 senhas erradas seguidas para um endereço, de
qualquer rede, o login responde `403 password_reset_required`, com a senha certa
ou não, até uma redefinição. Um navegador que já entrou na conta com a senha
atual guarda o cookie `__Host-ska-device` e continua entrando.

**Quem é afetado e o que fazer.**

- **`sdk-auth-server` e `createSdkAuthFromEnv`:** o limite liga sozinho com a
  raiz ativa e a entrega de redefinição configurada. Sem isso, nada muda e um
  aviso sai no início. `SDK_AUTH_LOGIN_MAX_CONSECUTIVE_FAILURES=0` desliga o
  limite, o aviso e o cookie.
- **Sessões abertas antes da atualização:** o cookie nasce no login, então esses
  navegadores só ficam fora do limite depois de entrar de novo.
- **Telas próprias:** trate `password_reset_required` e leve a pessoa ao
  "Esqueci a senha". O `@sdk-auth/browser` conhece o código e o `@sdk-auth/ui`
  tem o texto; um `BrowserAuthClient` da 0.10 lê o código novo como erro genérico.
- **Política de cookies:** some `__Host-ska-device` à lista de cookies
  essenciais. Ele dura um ano, sobrevive à saída e só serve à segurança do login.
- **Rust:** `LoginRequest` ganhou `device_token` (use `None` ou o cookie) e
  `ErrorCode` ganhou `PasswordResetRequired`. O core e o kit nascem sem limite:
  veja [a configuração](CONFIGURATION.md#too-many-wrong-passwords).
- **Dispositivo confiável:** passa a ter 10 senhas erradas por hora, também com o
  limite desligado. Antes, só a rede e o par conta e rede o seguravam.
- **Conta não verificada:** a senha certa agora conta como tentativa, igual à
  errada, até o e-mail ser confirmado.
- **Loja própria em Rust:** `PurgeExpired` ganhou `attempts_before`, o corte dos
  contadores de tentativa; `before` vale para o resto.
- **Backend próprio no BFF:** nada é obrigatório. `BackendSession.deviceToken` e
  `PasswordResetRequiredError` são opcionais.

## Rotas de conta no servidor Rust

**O que muda.** O `sdk-auth-axum` e o `sdk-auth-server` passam a atender a troca
de e-mail, a exclusão e a restauração da conta, a exportação dos dados, a
entrada com código por e-mail, as passkeys, a entrada com Google e GitHub, as
identidades vinculadas e, para quem monta o `sdk-auth-axum`, a entrada em
passos (`/flow`).

**Quem é afetado e o que fazer.**

- **Exportação:** `POST /account/export` já nasce ligada e pede prova recente.
  Se o seu proxy libera rota por rota, decida se quer liberar essa.
- **Troca de e-mail, exclusão e entrada por código:** continuam respondendo `404`
  até você dizer que entrega as mensagens. No servidor, crie os modelos no seu serviço de e-mail e
  defina `SDK_AUTH_DELIVERY_WEBHOOK_EXTRA_KINDS`. Com `Delivery` próprio,
  implemente `supports`.
- **Entrada com Google e GitHub:** desligada até você definir
  `SDK_AUTH_GOOGLE_CLIENT_ID` e `SDK_AUTH_GOOGLE_CLIENT_SECRET` (ou
  `SDK_AUTH_GITHUB_*`). Com o Google ligado, o servidor consulta a configuração
  OpenID dele ao iniciar e não sobe sem rede.
- **Passkeys:** desligadas até você definir `SDK_AUTH_PASSKEY_RP_ID` num servidor
  compilado com a feature `passkey`, ou ligar o WebAuthn no `AuthKit`. O domínio
  é definitivo: passkeys criadas para um não servem em outro.
- **`/passkey/login/complete` recusado (também no BFF TypeScript):** encerra a
  cerimônia e apaga o cookie `pending`. Uma tela própria que reenviava outra
  credencial na mesma cerimônia precisa chamar `/passkey/login/start` de novo. O
  `@sdk-auth/browser` já faz isso.
- **Contas com a exclusão vencida:** o `sdk-auth-server` agora apaga de vez, a
  cada 15 minutos, as contas cujo prazo de arrependimento terminou, mesmo com a
  rota desligada. Se outro serviço no mesmo banco agenda exclusões e você
  precisa guardar algo antes, faça isso antes de atualizar. Quem monta o
  próprio servidor com o `sdk-auth-axum` chama `AuthKit::spawn_account_purge`
  ou `purge_deleted`; sem isso, os dados ficam no banco.

## Recifrar o segundo fator não mexe no contador (Rust)

**O que muda.** `MfaStore::update_rewrapped_factor` gravava também o
`last_accepted_counter` que tinha lido antes. Se alguém entrasse com um código
TOTP entre a leitura e a gravação, o contador voltava e o mesmo código valia de
novo até expirar. Agora só o segredo cifrado e o `updated_at` são gravados, na
memória, no SQLite e no PostgreSQL. Um segundo fator que nenhuma chave
configurada abre também não para mais os outros: `rewrap_mfa_secrets` move o que
abre e só falha (`CRYPTO_FAILURE`) quando restam no realm apenas os que não
abrem, citando a chave que falta. Para isso, `MfaStore::factors_needing_rewrap`
ganhou `after: Option<MfaFactorId>` e devolve em ordem de `id`.

**Quem é afetado e o que fazer.** Quem escreveu um store próprio: não grave
`last_accepted_counter` nesse método, e devolva só os fatores com `id` maior que
`after`, em ordem crescente. O contrato
`sdk_auth_testing::contracts` (`exercise_vault_rewrap`) confere isso.

## Segundo fator e provas com senha vazada (BFF TypeScript)

**O que muda.** Um backend próprio que lança `PasswordChangeRequiredError` fora
do login recebia `401 authentication_failed`. Agora o `@sdk-auth/bff` responde
`403 password_change_required`, como o servidor Rust:

- nas trocas da conta que pedem a senha e em `/link/complete`, a sessão continua
  e nenhum link é mandado;
- em `/mfa/complete`, a entrada termina, o cookie do desafio é apagado e o link
  de redefinição sai pelo método novo e opcional
  `PasswordResetBackend.requestForChallenge`;
- em `/flow/password` e `/flow/mfa`, como em `/password` e `/mfa/complete`. O
  segundo fator encerra o fluxo.

**Quem é afetado e o que fazer.** Só quem tem um backend próprio que lança esse
erro. Trate o `403` nessas rotas e, para mandar o link no segundo fator,
implemente `requestForChallenge`. Sem ele a resposta é a mesma, e a pessoa pede
o link.

## Senha vazada não serve de prova (Rust)

**O que muda.** Vale com `SDK_AUTH_COMPROMISED_PASSWORD=require_change`, o
padrão, no core, no `sdk-auth-axum` e no `sdk-auth-server`. A senha marcada
como vazada deixa de servir de prova. Toda operação que pede a senha atual de
novo responde `403 {"error":"password_change_required"}`
(`PASSWORD_CHANGE_REQUIRED` no core) quando a senha está certa e marcada:

- troca de senha (`change_password`);
- definição de senha (`set_password`) numa conta que já tem senha, com a prova
  `Password` ou `CurrentMfaSession`: a prova é conferida antes e recusa com
  `403`, sem chegar ao conflito de conta com senha;
- início e troca do TOTP, geração de novos códigos de recuperação e
  desligamento do MFA;
- pedido de exclusão da conta, troca de e-mail e exportação dos dados;
- registro e revogação de passkey;
- vínculo e desvínculo de provedor;
- o step-up de todas as operações do IAM e a autorização de leitor do audit
  log.

Nas rotas do navegador, isso vale para `/password/change`,
`/mfa/totp/enrollment/start`, `/mfa/totp/replacement/start`,
`/mfa/recovery-codes/regenerate`, `/mfa/disable` e `/password/set` (este
quando a conta já tem senha e a prova é `password` ou `current_mfa_session`).

- Uma sessão recente de senha mais segundo fator, usada no lugar da senha
  (`AuthenticatorManagementProof::CurrentMfaSession` no core, ou
  `{"kind":"current_mfa_session"}` na prova do `/password/set` do
  `sdk-auth-axum`), é recusada do mesmo jeito quando a senha dela está
  marcada. A sessão recente de passkey não muda.
- O `403` sai antes do segundo fator: o código TOTP ou de recuperação não é
  gasto.
- A recusa não tem efeito colateral. A sessão continua, nenhum link é mandado,
  nada vai para o audit log e a tentativa não conta como falha.
- Só o reset troca a senha. Uma sessão aberta com uma senha vazada nunca a
  troca. O motivo e as alternativas descartadas estão na ADR 0023
  ([adr/0023-a-leaked-password-proves-nothing.md](adr/0023-a-leaked-password-proves-nothing.md)).
- Uma senha errada continua `401` e não lê a marca.
- Marcas ilegíveis (Redis das marcas fora do ar, ou um `BreachMarks` próprio que
  devolve erro) recusam essas operações com `503 temporarily_unavailable`
  (`DEPENDENCY_UNAVAILABLE` no core, retentável), inclusive o step-up do IAM.
- Em `flag`, nada disso muda: a senha vazada continua servindo de prova, e a
  troca dentro da sessão funciona. Em `off` não há marca.

**Quem é afetado e o que fazer.**

- **Quem mandava o usuário com `passwordChangeRequired: true` para
  `/password/change`:** em `require_change` essa troca agora responde `403`.
  Mande-o para `/password/reset/request`. O `403` dessas rotas não traz link:
  o cliente inicia o reset.
- **Telas de conta e de MFA:** trate `password_change_required` nessas rotas
  (o código já existe no `@sdk-auth/browser`). Mostre o caminho do reset, não
  "senha errada".
- **Rotas próprias do host** (passkeys, exportação, troca de e-mail, exclusão,
  federação, IAM): `AuthError::http_status()` já dá `403` para
  `PASSWORD_CHANGE_REQUIRED`. Quem mapeia o erro à mão deve tratar o código.
- **Operadores do IAM com senha vazada:** o step-up passa a recusar. O
  operador redefine a senha antes de administrar.
- **Para manter o comportamento antigo:** `SDK_AUTH_COMPROMISED_PASSWORD=flag`.
  A senha vazada volta a servir de prova, mas o login com ela também passa a
  seguir, com `/session` trazendo `user.passwordChangeRequired: true`. Não há
  chave só para as operações.

## O segundo fator relê a marca (Rust)

**O que muda.**

- Em `require_change`, o core lê a marca da senha que o desafio seguiu antes de
  verificar o segundo fator (`complete_login` e `/mfa/complete`).
- Com a senha marcada, a conclusão responde `403 password_change_required` e
  não cria sessão. O TOTP e o código de recuperação não são gastos.
- No core, o desafio não é consumido: ele fica até o reset consumi-lo ou até
  expirar.
- No navegador, a resposta apaga o registro pendente e limpa o cookie dele.
  Com `delivery`, um link de redefinição vai para o endereço da conta, sob os
  limites do reset.
- Marcas ilegíveis dão `503`, e o desafio e o cookie continuam, para a mesma
  tela tentar de novo.
- Em `flag`, a conclusão não lê a marca: a sessão abre, e `/session` traz
  `passwordChangeRequired`.
- A descoberta agora também acaba os desafios de segundo fator pendentes da
  conta, junto com as sessões. Um prompt aberto nesse momento falha com
  `401 authentication_failed` (`SECOND_FACTOR_INVALID` no core), sem link, e o
  login seguinte recebe o `403` com o link.
- Na 0.10, a sessão que um segundo fator concluía depois da descoberta
  sobrevivia até o login seguinte. Isso acabou.

**Quem é afetado e o que fazer.**

- **Tela do segundo fator:** trate `403 password_change_required`. Diga que um
  link de redefinição foi enviado e volte ao login. O `401` continua como hoje.
- **Host que monta o segundo fator em código e manda os próprios e-mails:**
  ao receber `PASSWORD_CHANGE_REQUIRED` de `complete_login`, chame
  `kit.recovery().request_password_reset_for_challenge(realm_id, &challenge_token)`
  antes de descartar o token do desafio. Se vier um `ChallengeDispatch`, entregue-o
  como o do reset. O método devolve `None` fora desse caso: política diferente
  de `require_change`, senha sem marca ou desafio inválido.
- **`browser::router` sem `delivery` em `require_change`:** nenhum caminho
  manda link, nem o login, nem o segundo fator, nem as rotas da conta. Configure
  a entrega ou use `flag`.
- **Para manter o comportamento antigo:** `SDK_AUTH_COMPROMISED_PASSWORD=flag`.
  O segundo fator volta a concluir sem ler a marca, e a descoberta não revoga
  sessões nem acaba desafios. Como na primeira seção, `flag` também deixa o
  login com a senha vazada seguir.

## A reautenticação enfileira a consulta (Rust)

**O que muda.**

- Em `require_change` e em `flag`, a senha certa numa das operações da primeira
  seção enfileira a consulta de vazamento quando ainda não há marca, como o
  login.
- A fila é a mesma do login, com a mesma deduplicação e o mesmo teto (1024).
  `BreachMetrics::dropped` conta o que não coube.
- Em `require_change`, uma senha achada vazada assim revoga as sessões da conta,
  inclusive a atual.

**Quem é afetado e o que fazer.** Conte as leituras novas na carga do store e
do Redis das marcas:

- uma leitura de marca por reautenticação, também em `flag`;
- em `require_change`, uma leitura por segundo fator concluído;
- em `require_change`, uma leitura de conta e uma de marca quando a prova é a
  sessão recente com segundo fator.

`SDK_AUTH_COMPROMISED_PASSWORD=off` tira todas.

**Para manter o comportamento antigo:** não há chave só para a
reautenticação. `SDK_AUTH_COMPROMISED_PASSWORD=off` desliga a consulta depois
do login inteira, inclusive a do login.

## Store próprio: revisão no desafio e revogação numa transação

**O que muda.** Duas mudanças de port, sem implementação padrão. Os stores de
memória, SQLite e PostgreSQL já as têm.

- `MfaChallengeLookup::Active` ganhou o campo `password_revision: u64`: a
  revisão da senha para a qual o desafio foi emitido, a mesma que
  `complete_mfa_login` confere.
- `SessionStore` ganhou o método obrigatório
  `revoke_compromised_password_access(RevokeCompromisedPasswordAccess)`, que
  devolve `RevokedAccess { sessions, challenges }`. O worker da descoberta
  chama só ele, e não mais `revoke_all_sessions`.

**Quem é afetado e o que fazer.** Quem implementa `AuthStore` por conta
própria:

- **`load_mfa_login_challenge`:** devolva a revisão que o desafio já grava. Um
  `match` com `MfaChallengeLookup::Active { challenge, factor }` precisa de
  `..` ou do campo novo.
- **`revoke_compromised_password_access`:** faça numa transação só, na ordem
  de locks de `docs/adr/0019-lock-order.md`:
  1. trave a conta;
  2. se ela não existe, ou se a revisão atual da senha não é
     `command.revision`, devolva `RevokedAccess::default()` sem escrever nada;
  3. senão, revogue todas as sessões ativas da conta e consuma todos os
     desafios de segundo fator do login ainda pendentes;
  4. grave `command.audit` só quando uma sessão foi revogada.

  A conferência da revisão e as duas escritas precisam da mesma transação: um
  login no meio delas deixaria uma sessão viva ou revogaria a de uma senha nova.
  O módulo `sdk_auth_testing::contracts::auth` traz os contratos
  (`exercise_revoke_compromised_password_access` e
  `exercise_compromised_access_with_a_stale_revision`).
- **`disable_account` e `delete_account`:** continuem consumindo os desafios de
  segundo fator pendentes da conta, como o contrato desses métodos já pede. O
  segundo fator lê a marca sem conferir o estado da conta e conta com isso:
  sem esse consumo, o desafio de uma conta desativada responderia `403` ou
  `503` pela marca, em vez de ser recusado como inválido.
- **Para manter o comportamento antigo:** não há. Revogar só as sessões, fora
  de transação, era o que a 0.10 fazia, e é a falha que esta versão fecha.

## Senha nova fecha a troca de e-mail pendente

**O que muda.** Trocar ou redefinir a senha, ou descobrir que ela vazou, também
consome a confirmação de troca de e-mail que estiver pendente. Os links de
desfazer continuam valendo. Quem tinha pedido a troca pede de novo.

**Store próprio.** `IdentityStore::replace_email_change` recebe o `session_id`
de quem pediu, entre `realm_id` e `challenge`. Na mesma transação, com a conta
travada:

- em `replace_email_change`, recuse com `INVALID_CREDENTIALS` se a sessão foi
  revogada ou expirou;
- em `change_password`, `reset_password` e `revoke_compromised_password_access`,
  consuma os desafios de confirmação (`EmailChangeKind::Confirm`) da conta. Não
  os some em `RevokedAccess::challenges`.

O contrato é `exercise_new_password_closes_email_change`, em
`sdk_auth_testing::contracts::account`.

## Código por e-mail numa conta nunca verificada

**O que muda.** Entrar com um código prova que a caixa de entrada é sua. Se o
endereço ainda não estava verificado, a conta pode ter sido criada por outra
pessoa. Por isso esse primeiro login apaga a senha e encerra sessões,
dispositivos confiáveis, passkeys e desafios pendentes. O link de redefinição de
senha continua valendo, porque vai para a mesma caixa.

**Quem é afetado.** Quem se cadastrou com senha, nunca abriu o link de
verificação e entra por código: precisa definir a senha outra vez em
`/password/set` (`setPassword`). Redefinir a senha não verifica o endereço, então
quem só redefiniu também passa por isso uma vez. Conta já verificada não muda.
Conta com TOTP também não: o login por código continua recusado (limite descrito
em [THREAT_MODEL](THREAT_MODEL.md)).

**Store próprio.** Faça essa limpeza em `EmailOtpStore::complete_email_otp`, na
mesma transação e antes de criar a sessão nova. `SetInitialPassword` e
`DisableAccount` trazem agora `session_id`: com a conta travada, recuse
(`invalid_credentials`) o que foi pedido por uma sessão que já acabou. Em
`DisableAccount` ele é `None` quando a administração bloqueia a conta. Se começar
uma cerimônia de passkey não trava a conta no seu store, como no PostgreSQL, a
conclusão do registro precisa travar a conta primeiro e conferir a sessão que o
começou; os contratos não cobrem esse caso. Os contratos são
`exercise_email_otp_ends_unproven_access` e
`exercise_email_otp_ends_unproven_passkey`.

## Papéis reservados e último dono do realm

**O que muda.** Vale para todos os stores, e um store próprio precisa fazer o
mesmo dentro da transação de cada operação:

- **Chave pessoal.** Uma chave de API de pessoa não autoriza enquanto a conta
  estiver bloqueada ou com exclusão agendada.
- **Rotação.** O prazo da chave antiga é o menor entre o novo, a expiração dela
  e o prazo que ela já tinha. Chave com prazo vencido não gira mais.
- **Permissões do papel reservado.** Para conceder, retirar, ligar ou desligar
  uma delas (direto num papel, ou por um papel que a contém), quem faz a mudança
  precisa tê-la. Senão, `PERMISSION_DENIED`. Permissões da sua aplicação não
  entram nessa regra. Os escopos de uma chave de conta de serviço também não:
  basta `iam.api_keys:manage` e que a conta de serviço já tenha a permissão.
- **Último dono.** O último dono com a conta ativa não agenda a própria exclusão
  nem deixa o papel: `CONFLICT`, que as rotas respondem como
  `409 last_realm_owner`. Um dono bloqueado não conta. Bloquear pela
  administração (`disable_account`) continua permitido.

**O que fazer.** Se você delega `iam.roles:manage` ou `iam.assignments:manage`,
conceda também as permissões `iam.*` que essa pessoa deve poder repassar. Trate
`last_realm_owner` onde você já trata `last_access_method`. Os contratos ficam em
`sdk_auth_testing::contracts::iam`.

## A mensagem do `AuthError` pertence ao erro (Rust)

**O que muda.** `AuthError` guarda a mensagem como `Cow<'static, str>`, e
`AuthError::message()` devolve `&str` emprestado do erro, não mais
`&'static str`. O construtor novo `AuthError::with_message` aceita um texto
montado em tempo de execução. Assim, o erro de um segredo lido por `_FILE`
(`<NOME>_FILE: ...`), que já dizia qual variável falhou, deixa de vazar alguns
bytes a cada falha: um host que repete `from_env` num laço não acumula mais
memória. O texto e o JSON do erro não mudam. `AuthError::new` continua
`const` e com a mesma assinatura. O erro agora também desserializa de um
buffer que não seja `'static`.

**Quem é afetado e o que fazer.** Quem usa a mensagem depois de soltar o erro,
por exemplo `result.err().map(|error| error.message())`, ou guarda o retorno
num campo `&'static str`:

- empreste o erro em vez de consumi-lo:
  `result.as_ref().err().map(AuthError::message)`;
- ou copie o texto: `error.message().to_owned()`.

Quem só compara, formata ou registra a mensagem enquanto o erro existe não
muda nada.

- **Para manter o comportamento antigo:** não há. Uma mensagem `&'static str`
  exigia vazar o texto montado na hora, e é isso que esta versão tira.

## Contadores do breach check: `limited` e structs fechadas (Rust)

**O que muda.** `BreachCheckCounts` ganhou o campo `limited`: os pedidos
recusados com `429` porque o titular (a rede, ou a conta) já tinha
`BREACH_LOOKUPS_PER_HOLDER` consultas em curso. Antes esses pedidos não
entravam em contagem nenhuma, e uma rajada de um mesmo titular não aparecia.
Só senha nova tem titular, então nas consultas depois do login `limited` fica
em 0. O contador é um número por estágio: não diz qual rede ou conta foi
recusada, e a recusa não escreve log.

Para que o próximo campo não quebre de novo, `BreachCheckCounts` e
`BreachMetrics` passaram a ser `#[non_exhaustive]`.

**Quem é afetado e o que fazer.** Quem monta uma dessas structs fora do SDK,
em geral num teste, campo a campo (`BreachCheckCounts { clean: 2, .. }`), ou
a desestrutura sem `..`:

- comece de `BreachCheckCounts::default()` (ou `BreachMetrics::default()`) e
  atribua os campos que interessam;
- num padrão, acrescente `..`.

Quem só lê os campos de `breach_check_counts()` ou `breach_metrics()` não muda
nada.

- **Para manter o comportamento antigo:** não há. Ignorar o campo novo deixa a
  recusa por titular tão invisível quanto na 0.10.
