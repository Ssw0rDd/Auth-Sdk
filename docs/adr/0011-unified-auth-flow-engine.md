# ADR 0011 — Flow Engine unificado, secret-free e persistido por CAS

- Status: aceito
- Release: 0.8.0
- Data: 2026-08-26

## Contexto

Senha+MFA, email OTP, passkey, federation, linking e tarefas pós-login já usam
challenges single-use, mas cada mecanismo expõe um resultado diferente. O BFF
precisa interpretar essas variantes e manter um segundo `PendingFlowStore`. Ao
adicionar seleção de organização, aceite de termos, complete-profile e step-up,
essa duplicação faria UI, browser, Node e Core discordarem sobre ordem,
expiração, cancelamento e replay.

Uma máquina genérica que guardasse passwords, OTPs, assertions WebAuthn ou
provider tokens seria, porém, um cofre de alto risco e duplicaria as invariantes
dos stores especializados.

## Decisão

1. `sdk-auth-core::AuthFlow` representa somente o plano ordenado e secret-free:
   intent, steps permitidos, índice concluído, revisão, lifecycle e timestamps.
2. Provas continuam em casos de uso e stores especializados. O Flow só avança
   depois que password, MFA, OTP, WebAuthn ou OAuth validarem a própria prova.
3. Toda mutação exige `realm_id`, `flow_id`, `expected_revision`, step esperado
   e tempo confiável do servidor. Revisão antiga retorna `CONFLICT`; uma mutação
   com a revisão terminal atual retorna `TOKEN_REUSED`.
4. Planos possuem no máximo 16 steps, não repetem step kind e expiram em até 30
   minutos. Methods/providers e policy versions são validados e limitados.
5. `AuthFlowSnapshot` é o único formato entregue aos adapters. Toda leitura
   chama `AuthFlow::restore`; lifecycle, revisão, ordem e timestamps inválidos
   resultam em `SCHEMA_INCOMPATIBLE`.
6. Memory serializa mutações por mutex, SQLite usa transação `IMMEDIATE` e
   PostgreSQL usa `SELECT ... FOR UPDATE` mais update condicionado à revisão.
7. A migration v9 cria `auth_flows`; a linha não contém bearer, password,
   verifier, nonce, code, credential ou assertion.
8. `AuthFlowService` entra no composition root. A migração dos mecanismos será
   vertical e compatível durante o alpha; o `PendingFlowStore` BFF só será
   removido quando todos os mecanismos consumirem o mesmo contrato.

## Invariantes

1. Um step não pode ser pulado, repetido ou concluído fora de ordem.
2. Exatamente um competidor pode aplicar uma revisão.
3. Um flow terminal nunca volta a pending.
4. Realm incorreto se comporta como flow inexistente.
5. Reload ou troca de processo não altera revisão, ordem ou expiração.
6. Persistência corrompida falha fechada; não é normalizada silenciosamente.
7. O Flow Engine nunca se torna um depósito de secrets.

## Alternativas rejeitadas

- Manter uma state machine por mecanismo: multiplica branching e estados
  impossíveis no BFF/UI.
- Colocar todo challenge dentro de um JSON genérico: aumenta blast radius,
  enfraquece constraints e dificulta zeroization/rotation.
- Flow autocontido assinado no browser: assinatura não fornece consumo único e
  expõe metadata mutável ao cliente.
- Last-write-wins sem revisão: duas conclusões concorrentes poderiam criar
  sessão, membership ou webhook duplicados.
- Tornar email/usuário a chave do flow: permite colisão entre abas e mistura
  intents simultâneos.

## Consequências

Adapters ganham uma tabela e um port pequeno, enquanto mecanismos preservam
suas transações especializadas. O primeiro corte prova state machine,
persistência, retomada e CAS; cortes seguintes unem a mutação do Flow à criação
de sessão/identidade/membership na mesma transação, para que nenhum sucesso de
auth fique parcialmente confirmado.

A API permanece alpha até essa composição atômica vertical existir em Memory,
SQLite e PostgreSQL e o BFF deixar de manter uma semântica paralela.

## Corte transacional de senha (2026-10-12)

`AuthService::login_in_flow` usa `IdentityStore::commit_flow_password_login`
para o plano `SignIn -> VerifyPrimary(password)` de etapa única. O adapter
revalida a revisão da credencial e a ausência de TOTP, aplica o CAS do Flow e
insere sessão, token digests e audit na mesma transação ou seção crítica. Um
retry com revisão antiga retorna conflito; falha ao inserir sessão deixa o
Flow pendente. O port tem default fail-closed para adapters antigos.

O corte inicial não integrava MFA, trusted device, OTP, passkey ou federation.
O BFF ainda não usa esse caminho. O contrato de senha passou em Memory, SQLite
e PostgreSQL real em 2026-10-13.

## Expansão de schema para challenge MFA (2026-10-13)

A migration v11 adiciona `flow_id` e `flow_revision` opcionais ao challenge MFA
em SQLite e PostgreSQL. O par é obrigatório quando qualquer um dos campos
existe; um índice único impede dois challenges vinculados ao mesmo Flow. O
PostgreSQL impõe FK `(realm_id, flow_id)`; no SQLite, triggers v11 impõem o
mesmo owner em INSERT/UPDATE e impedem apagar Flow referenciado. O comando
transacional também revalida realm e Flow em ambos os adapters.
Challenges legados ficam com ambos os campos nulos e continuam no fluxo
anterior. A versão v11 exige
reader e writer v11: **não há janela segura de processos v10/v11 misturados**.

`IdentityStore::commit_flow_password_challenge` avança o step primário e grava
um challenge vinculado na mesma transação/seção crítica, com validação de
usuário, fator e revisão. O port tem default fail-closed para outros adapters.
`MfaStore::complete_mfa_login`, o caminho legado, recusa um challenge vinculado
antes de consumir a prova. Esse bloqueio é deliberado: criar uma sessão sem
concluir o Flow tornaria dois estados de autorização incompatíveis. Challenges
vinculados não são apagados por um novo login legado do mesmo usuário; estes
substituem somente outros challenges legados pendentes.

`AuthService::login_in_flow` agora emite challenge vinculado e
`complete_login_in_flow` usa `MfaStore::complete_flow_mfa_login` para consumir
TOTP/recovery, avançar o step final e criar sessão, auditoria e trusted device
em uma transação/seção crítica. O port tem default fail-closed. O contrato
compartilhado cobriu concorrência, binding incorreto, coexistência legada,
replay e rollback após falha de inserção em Memory, SQLite e PostgreSQL real.
O contrato também exercitou recovery code, trusted device e Flow cancelado
nos três stores.
O caminho é alpha em Rust e Node. A ponte BFF detecta os métodos atômicos,
mas ainda não há rota HTTP/browser; tampouco há idempotência de resposta
pós-timeout. Não é ainda o fluxo público recomendado.

### Rollout e reversão

1. Antes de migrar, fazer backup testado e interromper escritores v10. A
   migration é aditiva e preserva challenges pendentes; SQLite testa
   explicitamente a preservação e a rejeição de pares incompletos.
2. Migrar, verificar versão/constraints e iniciar somente processos v11. O
   teste de contrato PostgreSQL em banco descartável cobriu a migração desde
   schema vazio e a operação vinculada; uma migração com dados de produção
   exige ensaio adicional sobre cópia sanitizada antes do rollout.
3. Se for necessário retornar ao binário v10, restaurar o backup anterior à
   migration e reconciliar sessões/challenges criados após o backup por
   procedimento operacional. Não apagar colunas ou reduzir o marcador de
   compatibilidade em produção: isso pode perder vínculos e invalidar o
   histórico. A contração fica para uma migration própria e autorizada.

Próximo corte: resposta idempotente pós-timeout e projeção equivalente em
Node/BFF/browser, conforme [ADR 0014](0014-idempotent-auth-flow-results.md).
A corrida real entre cancelamento e conclusão foi acrescentada ao contrato
compartilhado em 2026-10-13 e passou em Memory, SQLite e PostgreSQL real.
CAS sozinho impede duplicação, mas não devolve um sucesso estável ao cliente;
o contrato HTTP não deve anunciar essa garantia antes de implementá-la.
