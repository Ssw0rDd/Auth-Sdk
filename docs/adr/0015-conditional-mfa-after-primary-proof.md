# ADR 0015 — MFA condicional depois da prova primária

- Status: proposto para o corte local
- Release: 0.8.0
- Data: 2026-10-16
- Relacionado: [ADR 0011](0011-unified-auth-flow-engine.md)

## Contexto

O ADR 0011 trata o plano do `AuthFlow` como ordenado e imutável. O corte de
senha passou a exigir dois formatos incompatíveis para o mesmo `SignIn`:

- conta sem MFA: um passo `VerifyPrimary(password)`, concluído com sessão;
- conta com MFA: dois passos já gravados, `VerifyPrimary` e depois
  `VerifySecondFactor`, com challenge e sem sessão.

`login_in_flow` só descobre o fator depois de verificar a senha. Escolher o
plano antes disso, ou anunciar `VerifySecondFactor` no snapshot público,
revela enrollment. Um plano estático único não pode carregar os dois formatos
sem falhar um dos ramos.

## Decisão

1. O plano inicial compartilhado é `SignIn → VerifyPrimary(password)`.
2. Sem fator TOTP, o commit continua criando sessão e concluindo o Flow. Não
   há sessão quando o Flow não conclui.
3. Com fator TOTP, e somente depois da senha, o Core acrescenta
   `VerifySecondFactor` secret-free (`totp` e `recovery_code`) e avança o
   passo primário na mesma transação do challenge e do receipt. O snapshot
   anterior à senha não contém o segundo fator.
4. Um plano que já traz `VerifySecondFactor` compatível continua válido e não
   é reescrito. Métodos diferentes do fator comprovado são rejeitados.
5. Memory, SQLite e PostgreSQL gravam o JSON de `steps` no mesmo `UPDATE`
   condicionado à revisão. Não há migration nem mudança destrutiva de schema.
6. Esta é uma exceção append-only ao plano imutável do ADR 0011, limitada a
   esse acréscimo pós-prova. Outros steps continuam imutáveis.

## Compatibilidade

Chamadas que já enviam o plano de dois passos seguem no caminho anterior:
`appended_second_factor` fica ausente e o adapter só avança. Adapters que não
implementam o comando novo continuam no default fail-closed do port.

O snapshot público de um Flow de um passo permanece só com `VerifyPrimary`
até o commit da senha. A resposta de challenge passa a listar os métodos
anexados; isso ocorre depois da prova, não antes.

## Reversão

1. Voltar o binário para a revisão anterior a este corte. Nenhuma coluna foi
   adicionada ou removida.
2. Flows de um passo ainda pendentes continuam válidos para contas sem MFA.
3. Flows que já receberam o segundo passo anexado ficam com `steps` de
   comprimento 2 e `completed_steps = 1`. Um binário antigo que espere esse
   formato preplanejado consegue continuar o MFA. Não apagar o JSON novo em
   produção: isso deixaria `completed_steps` apontando para um passo ausente
   e `restore` falharia fechado.
4. Se for necessário impedir novos anexos sem restaurar binário, rejeitar
   `appended_second_factor` no serviço. Os planos de dois passos explícitos
   permanecem.

## Prova e limite

`cargo test --locked -p sdk-auth-testing --test flow_password_contract --offline`
cobriu Memory e SQLite: dois usuários no mesmo plano, replay idempotente,
rejeição que não altera o Flow e corrida entre submit e cancelamento.

`cargo test --locked -p sdk-auth-postgres --test full_contract --offline -- postgres_satisfies_full_contract`
compilou e terminou com exit 0 em 0,00 s porque `SDK_AUTH_TEST_POSTGRES_URL`
não estava definida. O teste retorna cedo nesse caso. Isso não é cobertura
PostgreSQL real.
