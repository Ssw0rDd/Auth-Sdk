# ADR 0019 — Ordem canônica de locks no PostgreSQL

- Status: aceito para a linha 0.8
- Data: 2026-12-07

## Contexto

Duas transações que travam as mesmas linhas em ordens opostas podem entrar em
deadlock. O PostgreSQL detecta o ciclo depois de `deadlock_timeout` e aborta uma
delas; para quem chamou, isso vira um erro de armazenamento.

Até a v13, o refresh travava `refresh_tokens` e depois `sessions`. Os outros
caminhos travam a sessão antes dos tokens. Entre eles: reset de senha, troca de
senha, "sair de todos" e a exclusão em cascata de uma sessão. Um refresh
concorrente com qualquer um deles podia fechar um ciclo.

## Decisão

Toda transação que trava mais de um recurso segue esta ordem:

1. advisory lock da operação (`pg_advisory_xact_lock`), quando existir;
2. `users`, com `FOR NO KEY UPDATE`;
3. `sessions`;
4. tokens e desafios da sessão ou do usuário (`refresh_tokens`, `access_tokens`,
   `challenges`, desafios de MFA, OTP e passkey);
5. tabelas de registro (`outbox`, `audit_log`), que só recebem inserts.

Uma transação pode pular níveis, mas nunca voltar a um nível anterior depois de
travar um posterior.

O refresh passa a fazer um único `SELECT ... FROM sessions s JOIN refresh_tokens r
... FOR UPDATE OF s, r`. O PostgreSQL trava as linhas na ordem da lista `OF`,
então a sessão vem antes do token. Todas as rotações de uma família esperam
pela mesma linha de sessão. Assim, depois do lock, a leitura do sucessor (janela
de reuso) vê toda rotação já confirmada.

`authenticate_access` não trava nada. Ele lê sessão e usuário em um statement e
grava `last_seen_at` só quando o valor tem mais que `session_touch_interval`. Uma
revogação confirmada antes da leitura vence. Uma leitura que começou antes da
revogação pode aceitar aquela requisição em voo, mas a próxima já é recusada.

A limpeza (`purge_expired`) apaga sessões com `FOR UPDATE SKIP LOCKED`, e a
cascata leva os tokens depois. Ela segue a mesma ordem e pula linhas que uma
requisição já travou, em vez de esperar por elas.

## Consequências

- O refresh caiu de 8 para 4 statements (`BEGIN`, o `SELECT` com lock, um CTE
  que grava tudo e `COMMIT`).
- O contrato `exercise_parallel_refresh_single_winner` dispara 8 refreshes do
  mesmo token: exatamente um vence, os outros recebem `TokenReused`, sem erro de
  armazenamento. `exercise_session_revocation_race` cruza refresh, reset e "sair
  de todos".
- Código novo que trave linhas segue esta lista. Uma exceção precisa estar
  documentada no próprio código, com o motivo.
