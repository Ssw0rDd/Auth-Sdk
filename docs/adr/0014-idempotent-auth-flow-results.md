# ADR 0014 — resultado idempotente para Auth Flow

- Status: em implementação; login por senha, challenge MFA e conclusão MFA
  persistem receipts em Memory, SQLite e PostgreSQL. O BFF/browser já expõe
  submit idempotente de senha e MFA com testes locais, mas os gates de release
  e operação distribuída ainda não foram concluídos. A redação transacional
  dos receipts vencidos existe, mas não é agendada pelo host.
- Release-alvo: 0.8.0
- Data: 2026-10-13

## Contexto

O CAS do `AuthFlow` e a transação que cria sessão impedem duas conclusões, mas
não recuperam uma resposta perdida após o commit. Um retry recebe `CONFLICT` ou
`TOKEN_REUSED` sem o bearer original. No BFF isso pode significar que a sessão
foi criada, mas o cookie nunca chegou ao browser. Repetir a operação sem um
contrato de resultado estável pode criar estados difíceis de reconciliar.

O ativo é a resposta de autenticação (access/refresh tokens e, eventualmente,
trusted-device token ou challenge MFA). As fronteiras de confiança são o
pedido HTTP/browser, o BFF que possui o cookie de Flow, o Core, o store e o
backup do banco. O atacante pode reutilizar ou trocar idempotency keys,
modificar o payload, usar outro browser, correr contra cancelamento, atrasar a
resposta, roubar uma cópia do banco ou tentar adivinhar um TOTP a partir de um
digest persistido.

## Decisão proposta

1. Cada operação de Flow tem uma key opaca de alta entropia, vinculada no BFF
   ao cookie `HttpOnly` que iniciou o Flow. `flow_id` é público e **não** prova
   posse. O Core recebe a key apenas de um host confiável, nunca do snapshot.
2. Uma impressão autenticada do pedido inclui operação, realm, Flow, revisão,
   campos normalizados e prova apresentada. Usa chave versionada do vault,
   derivada com contexto próprio; hash simples de password, recovery code ou
   TOTP é proibido. O Core compara a impressão com tempo constante para o
   digest. A key de idempotência também é persistida apenas como digest de
   token de alta entropia.
3. A resposta necessária para repetir a operação é selada com AEAD antes do
   commit. AAD inclui versão do contrato, realm, Flow, operação e key digest.
   O registro guarda versão, key id, nonce, ciphertext, digest do pedido,
   instante de commit, expiração curta, referência de sessão/challenge e estado
   terminal. Nunca persiste plaintext de bearer ou prova.
4. O resultado selado, Flow CAS, sessão/challenge, consumo da prova e auditoria
   entram **na mesma transação** ou seção crítica do adapter. Uma falha em
   qualquer escrita reverte tudo; não há reserva `in_progress` independente
   que possa ficar órfã.
5. Um retry com a mesma key e mesma impressão recupera o resultado **somente**
   se o browser/Flow original ainda estiver vinculado, a janela de replay não
   expirou e a sessão/challenge continua válido. Mesma key com outro payload
   retorna conflito genérico; outra key para Flow já concluído nunca cria uma
   segunda sessão. Resposta expirada perde o ciphertext, mas conserva tombstone
   enquanto o Flow ou a janela anti-replay exigirem.
6. `login_in_flow` e `complete_login_in_flow` antigos preservam a semântica
   alpha. Métodos idempotentes novos são aditivos; BFF/browser expõem o novo
   contrato apenas quando ambos os métodos existem e o store fornece uma seção
   crítica por seletor. Instalação para produção exige gates adicionais abaixo.
   `advance` genérico nunca é endpoint público de proof.
7. Os adapters devem retornar erros equivalentes e falhar fechados se ainda
   não implementarem receipt. Um provider de crypto sem fingerprint keyed não
   é elegível para retry idempotente.

## Invariantes e provas necessárias

- N submits da mesma key/payload produzem um único resultado lógico, sessão,
  consumo de proof, audit/outbox e ciphertext. Retry pós-commit recebe os mesmos
  tokens enquanto o resultado estiver válido.
- Key igual + payload diferente, key desconhecida, realm/Flow/browser diferente,
  terminal cancelado e resultado expirado não revelam o bearer.
- Revogação de sessão ou challenge invalida replay, mesmo se o ciphertext não
  expirou. Um refresh token selado que já foi consumido também não pode ser
  reemitido: isso induziria detecção de reuse e revogação da família quando o
  BFF tentasse usá-lo. Um backup restaurado não deve reemitir sessão revogada.
- Rotation mantém a chave antiga apenas durante a janela necessária para abrir
  ciphertext e recomputar fingerprint. Retirada antecipada falha fechada, não
  reexecuta login.
- Memory, SQLite e PostgreSQL executam o mesmo contrato, incluindo timeout
  injetado após commit, duas instâncias, concorrência com Cancel e erro de
  inserção. Não basta consultar uma tabela em teste: observar o resultado pelo
  port público e `validate_access`.
- O BFF deve confirmar cookie de posse, Origin/CSRF e binding à sessão antes de
  devolver uma resposta; o browser não recebe bearer nem ciphertext.

## Fronteira BFF em implementação

O primeiro endpoint `POST /flow` devolvia `flow.id` no snapshot e gravava **esse
mesmo ID** em `__Host-ska-auth-flow`. Mesmo com Origin e CSRF, outro browser
que obtivesse o ID podia montar seu próprio cookie e cancelar o Flow. Agora o
cookie contém um seletor aleatório secreto; `PendingFlowStore` guarda a
associação curta `(realm, flow_id, expiração)`. `GET /flow` e
`POST /flow/cancel` só resolvem o seletor e rejeitam o antigo cookie de ID
público. O registro é validado contra o snapshot do Core antes de uso.

O binding agora persiste keys de retry e um ID de sessão BFF antes de chamar o
Core. Senha e MFA usam rotas especializadas, só com cookie de posse, Origin e
CSRF; `flow_id`, revisão, retry key e challenge permanecem no servidor. A
seção crítica por seletor serializa submit/cancel; o ID de sessão estável
permite reinstalar o **mesmo** cookie após resposta perdida. Logout remove o
binding e a sessão instalada pelo Flow. O cliente browser não guarda prova para
retry automático: o chamador precisa reenviar a mesma senha/OTP se uma resposta
de rede se perdeu. O snapshot continua não sendo autorização.
`GET /flow` também lê e retira o binding nessa seção crítica: uma leitura
iniciada antes do submit não pode apagar o vínculo de retry depois do commit.

Testes HTTP locais cobrem outro browser sem binding, input divergente,
resposta perdida, falha de escrita da sessão após commit, MFA, cancelamento
concorrente e duas construções independentes de stores criptografados sobre um
backend em memória. Isso **não** prova dois processos reais nem comportamento
sob perda de lease Redis ou failover. A retenção de binding até seu TTL impede
novo Flow de sign-in no mesmo browser enquanto um login concluído ainda pode
ser recuperado. Quando o browser apresenta a sessão BFF instalada e o store
confirma que ela pertence àquele Flow, o binding antigo pode ser removido e
um novo Flow iniciado; uma sessão ausente ou de outro Flow não libera o retry.
`cancel` ou `logout` também remove esse binding.

O lease Redis usa um identificador aleatório de 256 bits em uma chave com TTL;
renovação e escritas protegidas comparam esse identificador dentro de scripts
atômicos. O contador de fencing por seletor foi removido porque não era
consumido por nenhum sistema externo e deixava uma chave permanente para cada
Flow encerrado. Isso evita crescimento de metadados, mas não substitui o teste
interprocesso e de failover que ainda falta.

## Migração e reversão

Antes do schema, mapear leitores/escritores e ensaiar em cópia sanitizada. A
expansão v12 adicionou uma tabela de receipts separada com FK a `auth_flows`,
unicidade por `(realm, flow, operação)` e constraints para formato/TTL. A v13
adiciona uma tabela de tombstones, sem reescrever receipts existentes. Versões
que não conhecem receipts não devem
compartilhar writes de Flow com versões novas, porque poderiam concluir sem
registro de replay. Migrar escritores em janela controlada, verificar schema,
ativar o novo caminho por feature flag e só então ligar a rota BFF.

Rollback: desabilitar a rota nova, drenar tentativas em andamento, manter o
schema aditivo e usar o caminho alpha antigo. Não apagar receipts nem reduzir
versão do schema automaticamente; recuperação operacional de uma versão antiga
exige backup/reconciliação conforme ADR 0011. A contração é uma migration
separada. A manutenção explícita `redact_expired_flow_receipts`, executada por
um host confiável com relógio confiável e lotes de 1–1000, move apenas receipts
vencidos para tombstones de `(realm, flow, operação, redacted_at)` na mesma
transação. A consulta a um tombstone falha como `TokenReused`, sem reexecutar
o login. Ainda faltam agendamento, retenção de tombstones vinculada ao ciclo de
vida do Flow e teste operacional de backup/restauração. `DELETE` é redação
lógica: páginas livres do SQLite, WAL, MVCC do PostgreSQL e backups podem
conservar o ciphertext até seus próprios ciclos de expurgo. Não prometer
apagamento físico imediato; configurar retenção de backups e chaves.

## Alternativas rejeitadas

- Apenas CAS: impede duplicação, mas não recupera resposta perdida.
- Cache de processo ou BFF separado do commit: perde atomicidade e não cobre
  retry em outra instância.
- Regerar/rotacionar tokens em cada retry: pode invalidar uma resposta que já
  chegou ao cliente e faz o resultado depender da ordem da rede.
- Guardar token em claro ou no browser: amplia o dano de vazamento e contraria
  o BFF token-blind.
- Hash não keyed da prova: seis dígitos de TOTP permitem enumeração offline.
- Derivar bearer determinístico de password/key: acopla geração de sessão a
  input de baixa entropia e complica rotação/comprometimento.

## Consequências

O vault ganhou `fingerprint` keyed, versionado e vinculado a contexto. O Core
tem métodos alpha para login por senha, challenge MFA e conclusão MFA sem
criação de dispositivo confiável; o DTO selado, ports e schema v12/v13 foram
implementados nos três stores. O contrato compartilhado cobre replay do mesmo
resultado, conflito de key/input, cancelamento de Flow e revogação da sessão.
Antes de devolver um receipt de sessão, o Core confirma pelo port do store que
o refresh digest selado ainda é o token ativo da mesma sessão e família; stores
sem essa consulta falham fechados. O contrato reproduziu e corrigiu replay
após rotação de refresh em Memory, SQLite e PostgreSQL real.
O replay passou em duas instâncias do serviço com conexões SQLite ou pools
PostgreSQL independentes; submits simultâneos com a mesma key convergem para
uma sessão, inclusive ao consumir recovery code. O contrato também verifica
redação de receipt expirado e negação de replay posterior em Memory, SQLite e
PostgreSQL; a migração SQLite v12→v13 preserva o ciphertext ainda válido.
O binding Node agora expõe os dois métodos idempotentes com objetos de pedido
nomeados. Um teste nativo SQLite confirmou replay de senha e MFA após recriar
o serviço, conflito quando a prova muda e recusa do receipt antigo após
ativação de MFA. O BFF testa um timeout/falha de store simulado após commit e
recupera o cookie, mas ainda faltam o ramo com dispositivo confiável,
agendamento da limpeza, teste entre processos do SO com Redis real,
falhas injetadas em todos os limites de commit e gates operacionais de
migração/rotação. A API pública é alpha; não afirmar disponibilidade de replay
sob qualquer falha ou prontidão de produção.
