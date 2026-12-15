# ADR 0018 — Sem sessão parcial: passo obrigatório vive no Flow, não na sessão

- Status: aceito para a linha 0.8
- Data: 2026-10-17

## Contexto

`docs/internal/PLAN-0.8.md` (Fase 1, etapa 4) e `docs/internal/PLAN-0.8-NEXT.md` (corte 2, etapa 4)
pedem um estado de sessão `pending_tasks`, "incapaz de acessar recursos
comuns", para o caso em que o usuário já provou algo mas ainda deve um passo
(segundo fator, e-mail, perfil, organização, termos). O gate do corte 2 exige
"nenhuma sessão ativa com Flow cancelado ou task pendente".

O código que existe hoje não tem esse estado, e o handoff o registrava como
pendência de produto. Antes de implementá-lo, cabe perguntar se ele é
necessário.

## Decisão

Não haverá estado `pending_tasks` na sessão. O invariante adotado é mais
forte: **nenhuma sessão é emitida enquanto o Flow tiver passo obrigatório
pendente**. Toda obrigação é um `AuthFlowStep` (`VerifyPrimary`,
`VerifyEmail`, `VerifySecondFactor`, `LinkIdentity`, `CompleteProfile`,
`SelectOrganization`, `AcceptTerms`) e a sessão nasce na mesma transação que
conclui o último passo.

Consequências diretas no código atual:

1. senha correta com segundo fator configurado devolve
   `SecondFactorRequired` e não cria sessão; a conclusão do fator cria a
   sessão e consome a prova na mesma transação do store;
2. `require_verified_email` (padrão `true`) recusa login com
   `AccountUnverified` em vez de emitir sessão limitada; o host que o
   desliga aceita sessões de e-mail não verificado por decisão própria;
3. identidade federada sem conta ou sem evidência autoritativa devolve
   `RegistrationRequired` e não cria sessão nem vínculo;
4. um recurso "comum" (sessões, identidades, passkeys, MFA) só precisa de
   `validate_access`; não há segunda verificação de "tarefa pendente" para
   esquecer em alguma rota.

Quando um passo obrigatório novo for necessário (perfil, organização,
termos), ele entra como `AuthFlowStep` antes da emissão da sessão, e o BFF
mostra a tela correspondente a partir do snapshot público do Flow. Ele não
entra como flag em sessão existente.

## Alternativa rejeitada

Sessão com `pending_tasks` e negação por rota. Ela exige que cada endpoint
de recurso verifique o estado, cria uma classe de bug (rota que esquece a
verificação) que o invariante atual torna impossível, e obriga o browser a
guardar uma sessão "quase válida" por mais tempo. O custo que ela evitaria —
repetir a prova primária se o browser perder o Flow — já é resolvido pela
retomada do Flow por cookie host-only e pelo replay idempotente (ADR 0014).

## Evidência

- `crates/sdk-auth-testing/tests/flow_password_contract.rs`: depois de uma
  senha correta que exige TOTP, e depois do replay dessa mesma prova por uma
  segunda instância do serviço, a contagem de sessões do usuário não muda;
  `cargo test --locked --offline -j 1 -p sdk-auth-testing --test
  flow_password_contract` exit 0 (memória e SQLite, 2026-10-17). O mesmo
  contrato roda em `postgres_satisfies_full_contract`.
- `packages/bff/src/index.test.ts`: o desafio pendente não entrega
  `challengeToken` nem cookie de sessão ao browser; `npm run pentest` exit 0
  (14) prova que outro browser não completa o fator.
- `sdk_auth_core::AuthConfig::require_verified_email` padrão `true`
  (`config.rs`).

## Consequências

O gate "nenhuma sessão ativa com task pendente" fica satisfeito por
construção, não por verificação em cada rota. O item `pending_tasks` dos
planos deixa de ser trabalho pendente; se um host precisar de sessão
restrita por motivo de negócio (por exemplo, acesso só ao próprio perfil até
aceitar termos), isso é um `AuthFlowStep::AcceptTerms` antes da sessão, ou
uma autorização do próprio host sobre uma sessão completa — nunca um estado
intermediário emitido pelo SDK.
