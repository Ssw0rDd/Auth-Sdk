# ADR 0012 — Segurança da conta pelo BFF, sem bearer no navegador

- Status: aceito para implementação; não constitui aprovação de produção
- Release: linha de desenvolvimento 0.7.0-alpha
- Data: 2026-09-19

## Contexto

O host consumidor tinha controles visuais de senha, 2FA e sessões sem operações
correspondentes. O SDK já oferecia TOTP, recuperação e revogação por proprietário,
mas o binding/BFF não expunha estado da conta, sessões nem troca autenticada de
senha. Inferir MFA de uma sessão AAL2 confundiria evidência de um login com o
estado atual do fator. Consultas diretas do host nas tabelas de identidade
duplicariam autorização e semântica de credenciais.

## Decisão

- Acrescentar capacidades opcionais ao `AccountManagementBackend` e ao adapter
  Node. Adapters antigos continuam compatíveis; capacidade ausente retorna 404,
  nunca sucesso simulado.
- Expor GET `/auth/account/security`, GET `/auth/sessions`, POST
  `/auth/sessions/revoke` e POST `/auth/password/change`. Contratos completos em
  `docs/openapi/bff.yaml`; leituras sem cache, mutações com origem/CSRF e sessão.
- Estado é lido do Core: e-mail verificado, presença de senha local e fator TOTP.
  `emailVerified` é aditivo na projeção pública. Ausência não significa verificado.
- A lista contém no máximo 32 sessões ativas por página, ordenadas por criação
  e ID, cursor de sessão pertencente ao usuário. O binding não expõe tokens,
  fingerprints de rede nem user agent. Revogação confere usuário e realm; só o
  servidor decide se a sessão revogada era a atual.
- Troca de senha exige senha atual e prova fresca TOTP/recuperação quando há
  fator. A política nativa valida a nova senha. O comando de persistência compara
  o hash verificado, a sessão ainda ativa e a configuração do fator antes da
  alteração, na mesma transação/mutex das revogações e do evento.
- Revogar sessões e dispositivos confiáveis, consumir resets pendentes e logins
  MFA pendentes, descartar inscrição TOTP pendente e preservar o fator ativo.
  No PostgreSQL, consumir o desafio MFA antes da varredura de sessões evita
  deixar de fora a sessão de uma conclusão que já possuía o lock do desafio.
- O BFF só apaga a referência/cookie após sucesso confirmado. Falha de prova e
  indisponibilidade não são tratadas como sucesso nem expõem detalhes internos.
- O host usa os mesmos cartões, inputs e modal existentes. A confirmação de 2FA
  controla o switch; seeds e códigos ficam apenas na memória da tela. Não usar
  serviço externo de QR, storage, analytics ou replay para esses dados.

## Invariantes verificados

1. Recursos de outros usuários não podem ser listados/revogados.
2. Senha/prova incorreta não altera a credencial nem confirma sucesso.
3. Duas trocas da mesma credencial não vencem juntas em memória/SQLite e no
   contrato PostgreSQL do binding consumido pelo host (20/09/2026).
4. Troca revoga acessos anteriores, preserva MFA e inutiliza resets pendentes.
5. Desafio MFA iniciado com a senha anterior não pode concluir após a troca.
   O teste falhou nos dois adapters antes da invalidação e passou depois.
6. Campos extras dos adapters são removidos das projeções públicas do BFF;
   respostas inválidas/longas falham sem ecoar conteúdo sensível.

O host repetiu em PostgreSQL descartável dois testes/20 asserções do binding
realmente resolvido: sessão/refresh/reset revogados, desafio anterior recusado,
MFA ativo preservado e grant confiável anterior incapaz de dispensar o fator.
`listTrustedDevices` preserva grants revogados com `revokedAt`; o teste não deve
confundir revogação com remoção física. Os testes passaram na suíte do host consumidor de
745 testes em 20/09. A extensão de rehash abaixo tem contratos próprios;
criação tardia de sessão permanece separada.

### Rehash concorrente — 20/09/2026

O login lia/verificava um PHC e, quando necessário, escrevia o rehash sem conferir
se a credencial ainda era a mesma. Uma troca/reset concluído durante o cálculo
podia ser sobrescrito pelo hash da senha antiga; o login antigo então criava uma
sessão. Quatro testes memória/SQLite e dois PostgreSQL reproduziram precisamente
esse resultado antes da correção (`InvalidCredentials` esperado, sucesso obtido).

`IdentityStore::rehash_password(RehashPassword)` é uma extensão aditiva: compara
realm, usuário e PHC verificado na mesma operação que grava a nova representação.
Memory usa seu mutex; SQLite/PostgreSQL usam um único UPDATE parametrizado com
condição no hash. Conta ausente ou credencial modificada retorna `false`, e o Core
recusa o login antes de criar sessão/desafio. Não há fallback à escrita antiga;
adapters externos que ainda não implementaram a capacidade falham fechados.
O método legado permanece apenas para compatibilidade de implementações do trait,
não tem chamadas na árvore do SDK e não deve ser usado para rehash. O comando novo
não implementa `Debug`, pois contém hashes de credenciais.

Rehash normal não equivale a troca de senha: não revoga sessões existentes.
O contrato confirma sucesso normal, preservação das sessões, isolamento de realm,
usuário inexistente, PHC obsoleto e somente um vencedor entre duas gravações com
o mesmo PHC esperado. Dois logins simultâneos que rehasham a mesma representação
podem exigir nova tentativa de um deles; não repetir automaticamente a prova.

Validação: 30 testes de autenticação existentes e seis de rehash passaram em
memória/SQLite; três contratos PostgreSQL passaram com TLS em banco descartável,
sem skips. Clippy dos dois targets passou com `-D warnings`. PostgreSQL é um teste
explicitamente ignorado na suíte sem infraestrutura, mas o job `distributed` e
o runner `bun scripts/test-container.ts --sdk-rehash` exigem executá-lo com
`--ignored`; falta de URL no teste selecionado é erro, não sucesso silencioso.

O harness pausa apenas o motor de hashing, em thread/runtime próprios. Bloquear
um worker Tokio no teste causava starvation/pool timeout, corrigido antes de usar
a falha como evidência. A fixture PostgreSQL também passou a respeitar a URL TLS
em vez de ativar transporte plaintext; nenhuma política da aplicação foi relaxada.

Não altera schema, respostas públicas ou dados existentes. Distribuir o Core e
os adapters/binding juntos; uma instância antiga continua vulnerável e não deve
permanecer no pool de autenticação após a atualização. Rollback binário é possível
sem desfazer dados, mas reintroduz a falha e não autoriza reabrir produção. Esse CAS
não cobre troca/reset que ocorre DEPOIS do rehash e ANTES da criação da sessão,
nem login sem rehash: ambos continuam gates obrigatórios abaixo.

A revisão independente de 20/09 não identificou falha nova de alta confiança
nesse CAS e confirmou como ALTO o risco restante de emissão tardia. Após build
release com WebAuthn e OpenSSL MD já existente, smoke/contrato nativo e os 745
testes do host consumidor passaram com o binário resolvido pelo consumidor. SHA-256:
`93b2cf5ade5e52f1455050fe638210d1b502c3ddf236ca82ab86ddb5f5152b27`.
O crate `sdk-auth-testing` também passou integralmente: 50 testes. Nenhuma dessas
evidências libera os caminhos ainda pendentes ou o SDK alpha para produção crítica.

Uma execução isolada em 19/09 apresentou segmentation fault nativo sob Bun 1.3.14
no Windows, antes das suítes. Execuções posteriores com o mesmo binário passaram;
causa e reprodução do crash ainda não estabelecidas. Não declarar corrigido nem
atribuir ao runtime apenas pelo cabeçalho do crash.

Em 23/10, o binding atual copiou `Uint8Array` de vault, email OTP e Redis para
memória Rust antes de iniciar o future PostgreSQL. Um build **release Windows**
com WebAuthn, Cargo offline e OpenSSL local concluiu; SHA-256 do DLL:
`9fdcb396aa9fe6dfaf813d2f15bf1b67be3960ecc49cca4232c094d35e809587`.
O pacote Node rodou smoke, Flow, entrada N-API e segurança da conta com uma cópia
temporária desse DLL; o teste de entrada também passou no Bun. No host
consumidor, 51/51 testes passaram com esse mesmo release e PostgreSQL 17 descartável.
Isso verifica o processamento atual das chaves nesses caminhos, mas a causa do
crash de 19/09 permanece não demonstrada e a imagem Linux ainda precisa ser
construída e testada. O `.node` Windows antigo no pacote local não foi substituído;
o Dockerfile da API compila o binding da fonte e copia o `.so` novo para o pacote.

### Reset e MFA pendente — 23/09/2026

Reset por e-mail revogava sessões/dispositivos, mas deixava utilizáveis o desafio
de login que já havia validado a senha antiga e a inscrição TOTP pendente. Quatro
regressões memória/SQLite e duas PostgreSQL falharam antes da correção. O contrato
novo do binding realmente resolvido pelo host consumidor também falhou com o binário anterior:
`completeLogin` aceitava o desafio depois do reset, quando deveria rejeitá-lo.

Os três adapters agora consomem desafios MFA pendentes e removem inscrições
pendentes na mesma transação/mutex do reset, antes da revogação de sessões. Fator
TOTP ativo e códigos de recuperação não utilizados são preservados. Prova recusada
em desafio invalidado não consome um código válido; outro realm mantém acesso e
inscrição. Nenhum schema, dado operacional ou formato público foi migrado.

No PostgreSQL, reset primeiro localiza o proprietário sem bloquear o token,
bloqueia `users` com `FOR NO KEY UPDATE` e só então relê/bloqueia/valida o token
(incluindo proprietário, expiração e uso anterior). O mesmo bloqueio de usuário
precede conclusão MFA, rotação de dispositivo e desativação MFA; ativação/inscrição
já usavam o helper. O UPDATE de troca autenticada de senha participa da mesma
exclusão. `NO KEY UPDATE` permite os checks FK `KEY SHARE`; usar `FOR UPDATE`
indiscriminadamente acrescentaria dependências de bloqueio nas inserções.

A revisão adversarial do desenho detectou um ciclo entre reset, conclusão e
desativação MFA. Apenas inverter desafio/inscrição era insuficiente. O bloqueio
comum foi adotado; a segunda revisão estática não identificou novo ciclo concreto
nesse escopo. Isso não prova ausência de todo deadlock no SDK. O usuário optou por
revisão interna/testes, sem modelo ou CLI externos.

Em 23/09 passaram 54 testes do crate `sdk-auth-testing` e cinco PostgreSQL com TLS
descartável, sem skips. O terceiro observa o reset realmente bloqueado na linha do
usuário, confirma que ele ainda não tomou o token e consome esse token na transação
concorrente: após a espera o reset recusa o token reutilizado sem alterar hash ou
sessão. A conexão do observador é aberta antes do lock para não consumir o timeout
da aplicação negociando TLS. Houve falhas do harness (UUID v4 não habilitado e
conexão do observador durante a espera); não foram tratadas como falhas do produto.
Clippy do target PostgreSQL passou com `-D warnings`.

Dois testes adicionais retêm a linha do desafio MFA e observam no PostgreSQL as
operações efetivamente bloqueadas, forçando ambas as ordens: conclusão primeiro
(sessão/refresh e dispositivo emitidos são revogados pelo reset) e reset primeiro
(conclusão retorna `TokenReused`, sem emitir acesso). A expectativa inicial do
segundo teste era `SecondFactorInvalid`, mas o contrato existente distingue
desafio já recusado no carregamento de desafio consumido durante a conclusão;
a expectativa foi corrigida sem mudar o comportamento público. Nenhuma sessão
ou dispositivo ativo sobra nos dois casos. Ainda faltam interleavings próprios
de rotação de dispositivo e confirmação de inscrição; não inferir cobertura deles
a partir desses dois testes.

A revisão de segurança independente do código não identificou vulnerabilidade
nova de alta confiança neste recorte. Repetiu os quatro testes memória/SQLite e
compilou o target PostgreSQL; as cinco execuções PostgreSQL reais foram feitas
pelo runner do host, não pelo revisor. Manteve aberta a emissão tardia abaixo.

Binding recompilado em release em 23/09 com WebAuthn/defaults e declarações manuais
preservadas; smoke/contrato SQLite passaram. DLL Cargo, pacote SDK e arquivo
efetivamente resolvido pelo backend têm SHA-256
`4e8158e4317a747fd424e6e2c66b1197fee791c65209b6e16c2c96558dcd77fe`.
O binário anterior está preservado em `target/consumer-pre-reset-20260923/`.
Com esse binário, passaram os 746 testes/4621 asserções/44 arquivos do host
consumidor (zero falhas/skips, 60,15 s nas suítes), incluindo o caso de reset que
falhou no artefato anterior. PostgreSQL, Redis e IAM descartáveis foram removidos
pelo runner. Nenhum serviço operacional foi reiniciado ou banco real migrado.

O CI inclui o target explicitamente com `--ignored`; o runner local
`bun scripts/test-container.ts --sdk-reset` exige testes executados, não aceita
comandos arbitrários nem transforma ausência de infraestrutura em sucesso.
CI remoto continua não executado nesta etapa.

Não há rollback de schema. Distribuir Core/adapters/binding juntos; binários
misturados/antigos não oferecem a garantia nova. Voltar apenas o binário é
tecnicamente possível, mas reintroduz o problema. A criação tardia de **novas**
sessões/desafios, a partir de senha verificada antes da troca/reset e ainda sem
estado persistido, continua pendente e ALTA: esta etapa fecha provas já persistidas,
não substitui a futura guarda semântica da credencial no ponto de emissão.

## Emissão tardia e revisão semântica — 2026-09-27

O login com senha agora lê hash/usuário/revisão juntos e mantém essa revisão
até a persistência. Troca, reset e escrita legada incrementam a revisão; rehash
CAS só troca a representação do mesmo segredo. Comparar apenas o hash final
não distingue esses casos e reler uma revisão após verificar a senha autorizaria
uma prova obsoleta. Oito regressões de sessão direta falharam antes e passaram
depois, inclusive quando o rehash já havia sido gravado.

`IdentityStore::commit_password_login` confere owner, revisão e fator observado
na mesma transação/mutex que cria sessão, desafio MFA ou gira dispositivo
confiável. O fallback de token confiável inválido/reutilizado conserva a guarda
original. Adapters externos sem os novos métodos falham com
`StorageUnavailable`, sem fallback de compatibilidade inseguro. Os ports brutos
antigos continuam disponíveis ao host confiável, mas não são usados pelo login
com senha. Não expor comandos de storage ao cliente.

No PostgreSQL, adquirir o lock `users FOR NO KEY UPDATE` vem antes dos locks de
desafio/fator/dispositivo. A consulta do fator é uma instrução separada, depois
da espera: uma subconsulta iniciada antes dela poderia usar snapshot anterior
à ativação do 2FA. A troca autenticada também adquire esse lock explicitamente.
O teste novo observa `pg_stat_activity` enquanto o login espera, insere o fator
sem atualizar a linha do usuário e comprova recusa após o commit concorrente.
Memory usa um mutex; SQLite usa `BEGIN IMMEDIATE`.

Desafios MFA persistidos guardam a revisão e conferem-na no carregamento e na
conclusão. Isso também fecha desafios anteriores a uma escrita legada de senha.
A rotação/reação a replay de dispositivo confere proprietário antes de revogar:
senha da conta A mais token consumido da conta B não pode afetar B.

### Schema v10: manutenção obrigatória

- Colunas `password_revision` em `users` e `mfa_login_challenges`, inteiros
  não negativos. Overflow falha sem substituir parcialmente o hash; SQLite
  também exige `typeof(...)='integer'`, impedindo promoção silenciosa para REAL.
- A migração mantém contas, hashes, fatores ativos, códigos de recuperação e
  sessões. Consome desafios MFA antigos e expira inscrições pendentes, pois a
  versão anterior não prova qual revisão de senha os originou. É necessário
  reiniciar essas cerimônias, não cadastrar novamente o 2FA já ativo.
- Exigir readers/writers v10. Drenar **todos** os processos anteriores antes da
  migração: checagem de versão ao conectar não protege contra writers antigos
  que já estavam conectados. Não há rollout misto v9/v10 seguro.
- Importação SQLite→PostgreSQL copia ambas as revisões explicitamente; preservar
  revisões diferentes impede revalidar uma prova antiga ao importar.
- Falha na migração reverte a unidade v10; retry passa após resolver a causa.
  Após sucesso, não remover colunas nem baixar a versão para executar binário
  antigo. Em incidente, manter autenticação em manutenção e corrigir adiante;
  restauração de backup exige procedimento separado e autorizado, considerando
  escritas/revogações posteriores. O binário preservado serve à investigação,
  não constitui rollback seguro de autenticação.

Evidências locais de 27/09: 76 testes de `sdk-auth-testing`, dois de contrato
do Core, oito do SQLite e um teste unitário do importador passaram. O runner
PostgreSQL/TLS executou 16 testes (zero falhas/ignorados), incluindo migração com
falha forçada/retry/preservação/overflow e espera real no lock. A importação real
passou preservando revisões 7/6; sua configuração de teste foi corrigida para
respeitar TLS. Clippy dos targets afetados passou com `-D warnings`.

Revisão interna independente: nenhuma vulnerabilidade nova de alta confiança
no recorte; leitura estática, não auditoria integral. A lacuna de espera real
no lock apontada pelo revisor recebeu o teste descrito acima. Há uma inversão
preexistente potencial entre ativação TOTP e regeneração de recovery codes:
não estava resolvida nem coberta por aquela prova. Foi reproduzida/corrigida em
28/09 conforme o registro abaixo. Nenhum modelo/serviço externo de IA foi usado.

O binding foi reconstruído em release em 27/09 com WebAuthn/defaults e tipos
manuais preservados. Smoke e contrato nativo SQLite passaram. SHA-256 conferido
na saída Cargo, no pacote SDK e no arquivo realmente resolvido pelo backend:
`b77553230fdcded8466fd53207aedc130140733b7eaa7acc102b1cbde49d43f5`.
Predecessor preservado em `target/consumer-pre-password-guard-20260927/`, hash
`4e8158e4317a747fd424e6e2c66b1197fee791c65209b6e16c2c96558dcd77fe`.
Nenhum banco operacional foi migrado; a abertura pelo binding novo exige v10.

A suíte backend com este binário estava pendente na noite de 27/09 porque Docker
Desktop estava indisponível. Em 28/09 voltou a responder sem reinício pela
implementação: três contratos nativos PostgreSQL passaram e a suíte completa
revelou cinco falhas na guarda de exclusão do consumidor, ainda fixada em v9.
Após conferir cascatas/colunas reais e corrigir a guarda/limpeza de IAM, tentativas
SQL e vínculo das reservas, passaram 752 testes/4.678 asserções, zero falhas/skips,
em infraestrutura descartável. O binário não mudou. Nenhuma migração operacional.
Os gates de 23/09 provam somente o artefato daquela data. O CI atualizado foi
validado como YAML, não executado remotamente.

### Correção de ordem de locks TOTP/regeneração (28/09)

Uma transação de teste prende as linhas de recovery codes; confirmação de troca
TOTP é enfileirada primeiro, regeneração depois. Antes da correção, regeneração
segurava o fator enquanto esperava pelos códigos; confirmação segurava os códigos
enquanto precisava do fator. PostgreSQL registrou deadlock e abortou regeneração
com `StorageUnavailable`. A regressão falhou antes da alteração de produção.

`replace_recovery_codes` agora adquire `lock_user` antes de fator/códigos, como
ativação, desativação e demais transições MFA. A consulta ao fator permanece em
statement separado após o lock: se ele for removido durante a espera, retorna
`MfaNotEnrolled` sem criar códigos/evento. Não há alteração de schema, assinatura
ou regra de autorização. O bloqueio é por realm/usuário, não global.

`--sdk-reset`: seis testes passaram; o caso novo observa duas operações esperando
no PostgreSQL e confere ambos os commits, fator trocado, somente códigos finais,
inscrição removida e evento/auditoria únicos. Segundo interleaving verifica usuário
antes de fator com `NOWAIT` e remoção durante a espera. `--sdk-rehash`: 16 testes
passaram; Clippy do target com `-D warnings` aprovado. Zero falhas/ignorados.

Revisão interna independente sem novo achado de alta confiança neste recorte,
sem ferramentas externas de IA. O comando direto no adapter simula a etapa após
prova de gestão previamente verificada; não certifica toda a fronteira prova/commit,
que permanece separada.

Binding reconstruído em release com defaults/WebAuthn e arquivos manuais de
tipos/wrapper preservados. Smoke e contrato SQLite passaram. SHA-256 conferido
na saída Cargo, pacote e consumidor realmente resolvido pelo backend:
`317de0c5c3a22bca042d9d2559ac806362fb5dfe820b2e5878d5d07f1a2622af`.
Predecessor em `target/consumer-pre-mfa-recovery-lock-20260928/`, SHA-256
`b77553230fdcded8466fd53207aedc130140733b7eaa7acc102b1cbde49d43f5`;
preservado para diagnóstico, ainda contém o deadlock. Com o novo binário,
752 testes integrados/4.678 asserções/44 arquivos passaram, zero falhas/skips,
62,64 s, infraestrutura descartável removida. Sem deploy/migração operacional.

### Guarda de sessão na gestão MFA após reset de senha (05/11)

Um teste determinístico pausou a verificação da senha numa operação de
desativação MFA. Enquanto ela esperava, o reset de senha revogou a sessão.
Antes da correção, a requisição antiga ainda consumia a prova e desativava o
fator. O teste falhou com esse comportamento antes da mudança.

`replace_recovery_codes` e `disable_mfa` agora recebem o ID da sessão validada.
Memory e SQLite conferem proprietário, revogação e prazo sob o mesmo mutex ou
transação que altera o fator; PostgreSQL faz a conferência após `lock_user`, na
transação que serializa com o reset. Sessão revogada retorna
`InvalidCredentials` sem desativar MFA nem substituir códigos de recuperação.

Regressões após a correção: 32/32 em Memory/SQLite e 18/18 no PostgreSQL
descartável com TLS, incluindo desativação e regeneração concorrentes ao reset.
Clippy dos quatro crates com `-D warnings` e `cargo fmt --check` passaram.
Binding Windows release recompilado; smoke, Flow, entrada N-API e contrato de
segurança da conta passaram com uma cópia desse binário. Os binários antigos do
pacote e do host consumidor foram preservados sob `target/` e as cópias
locais substituídas pelo release Windows, com SHA-256 igual ao produto do
Cargo. O teste de segurança da conta passou 3/3; a suíte integrada do host consumidor
passou 969/969 em PostgreSQL/TLS descartável, sem skips. A imagem Linux em
execução ainda não foi substituída. Uma imagem Linux local nova compilou o SDK
e passou ensaio isolado pela borda Caddy/API/worker; não foi aplicada à prévia.
A tentativa anterior com PostgreSQL nativo
foi recusada pela guarda de testes, que exige contêiner descartável e TLS;
não foi usada como aprovação.

A revisão seguinte reproduziu também o consumo de código de recuperação pela
requisição cuja sessão havia sido revogada. Regeneração de códigos e desativação
MFA agora preparam a prova no Core, mas a consomem somente dentro do mutex ou
transação que revalida sessão, fator e contador/uso do código e executa a
mudança. Uma operação recusada pelo reset preserva o código para o login novo.
Passaram 32/32 regressões Memory/SQLite, 18/18 PostgreSQL/TLS de concorrência,
6/6 PostgreSQL/TLS de reset/troca de fator, os dois contratos de gestão MFA e
Clippy dos quatro crates com `-D warnings`. As imagens/binários distribuídos
ainda precisam ser recompilados e integrados após esta mudança; outros
interleavings de gestão seguem em revisão antes de liberar o SDK.

## Alternativas rejeitadas

- Trocar o hash diretamente no host: contornaria política, step-up e revogação.
- Expor bearer para listar sessões: viola a fronteira definida no ADR 0009.
- Usar reset por e-mail como se fosse troca autenticada: são fluxos distintos.
- Toggle otimista sem confirmação do autenticador: mostraria proteção inexistente.

## Consequências e gates restantes

O host precisa distribuir Core, binding nativo e BFF compatíveis. Recompilar o
binding após mudanças Rust e testar o artefato efetivamente resolvido pelo host;
alterar só `.d.ts` não instala funcionalidade. Não substituir declarações manuais
de tipos por codegen completo, pois há uniões e contratos adicionais no arquivo.

Esta decisão não encerra a revisão de segurança do SDK, ainda alpha. Antes da
liberação, ampliar interleavings de gestão de fatores e da fronteira prova/commit;
a inversão descrita acima já foi corrigida. A integração do consumidor v10 passou em 28/09,
sem substituir os demais gates. A criação tardia
por senha agora tem guarda e testes nos três adapters; isso não certifica os
outros mecanismos de autenticação. A paginação limita a resposta, mas o binding
ainda recebe todas as sessões do store antes de filtrar; mover paginação ao
storage para garantir custo limitado em contas com histórico grande. Confirmar
também os caminhos OAuth, step-up administrativo e gates Rust/pentest completos.

## Fontes

- [OWASP — gestão de sessão](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP — MFA e alterações de fatores](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [PostgreSQL — isolamento e reavaliação de UPDATE concorrente](https://www.postgresql.org/docs/17/transaction-iso.html)
- [PostgreSQL — modos de bloqueio e deadlocks](https://www.postgresql.org/docs/current/explicit-locking.html)
- [OWASP — recuperação de senha e invalidação de sessões](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
