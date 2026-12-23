# ADR 0023 — Senha vazada não prova nada; só o reset troca

- Status: aceito para a linha 0.11
- Data: 2026-12-15

## Contexto

A 0.10 passou a consultar a senha da conta depois de um login certo
(`SDK_AUTH_COMPROMISED_PASSWORD`, padrão `require_change`). Quando a consulta
acha a senha vazada, o login seguinte recebe `403 password_change_required`
com um link de redefinição, e as sessões abertas da conta são revogadas.
Ficaram quatro brechas.

1. **A senha vazada ainda servia de prova.** Numa sessão viva, a troca de
   senha aceitava a própria senha vazada como senha atual. O mesmo valia para
   trocar o e-mail, desligar o MFA, registrar uma passkey, vincular um provedor
   e o step-up do IAM. A sessão podia ser a que o login abriu antes da
   consulta, ou uma que a revogação não alcançou. Com a senha e essa sessão,
   alguém tomava a conta sem passar pelo e-mail da vítima.
2. **O segundo fator abria sessão depois da descoberta.** Numa conta com TOTP,
   o desafio emitido antes da descoberta continuava válido. A sessão que ele
   abria depois não era alcançada pela revogação, e o caso era o comum, porque
   a consulta responde enquanto a pessoa digita o código.
3. **A revogação não era atômica.** Ela lia a revisão da senha e revogava as
   sessões em passos separados, fora de uma transação.
4. **O `sdk-auth-axum` mapeava para `503`** o `PASSWORD_CHANGE_REQUIRED` fora
   do login. Nenhum caminho da 0.10 chegava lá, mas a recusa nas rotas de
   conta chegaria.

## Decisão

Em `require_change`, uma senha marcada como vazada não prova nada, e só o reset
a troca. Concretamente:

1. **As rotas autenticadas respondem `403 password_change_required` sem link.**
   O cliente inicia o reset por `/password/reset/request`.
2. **O endereço da conta não entra no registro do navegador.** O registro
   selado do `/mfa/complete` não guarda o e-mail. No caminho raro em que o
   segundo fator é recusado pela marca, o core lê a conta pelo desafio e
   devolve o desafio de reset para o host entregar, como no login
   (`RecoveryService::request_password_reset_for_challenge`). A função devolve
   `None` se a senha do desafio não está marcada como vazada, para não virar
   um gatilho de reset.
3. **A reautenticação enfileira a consulta.** Uma senha certa e ainda sem marca,
   dada de novo numa operação da conta, enfileira a consulta de vazamento pela
   mesma fila do login, com os mesmos tetos. Isso vale em `require_change` e
   em `flag`.
4. **A descoberta acaba os desafios de segundo fator pendentes.** O store
   revoga as sessões e consome os desafios numa transação só, que trava a conta
   e confere a revisão da senha antes de escrever
   (`SessionStore::revoke_compromised_password_access`, ordem de locks da
   ADR 0019).
5. **Uma sessão aberta com senha vazada nunca troca a senha.** Só o reset
   troca, porque o link vai para o endereço da conta.

Regras comuns a todos os pontos:

- **Ordem.** Primeiro a prova primária certa, depois a marca, depois o segundo
  fator. Uma senha errada continua `401` sem ler a marca, então o `403` não é
  oráculo para quem não sabe a senha. O código TOTP ou de recuperação não é
  gasto.
- **Recusa sem efeito colateral.** A recusa não revoga sessão, não manda e-mail
  (exceto o link do item 2), não grava auditoria e não conta como falha.
- **Escopo.** Só `require_change` recusa. Em `flag`, a senha vazada continua
  provando, e a aplicação pede a troca pela sessão.
- **Marca ilegível.** Em `require_change`, uma marca que não pode ser lida dá
  `DEPENDENCY_UNAVAILABLE`, retentável (`503 temporarily_unavailable`), porque
  a marca pode existir.
- **Sessão recente com segundo fator.** Uma sessão recente de senha mais
  segundo fator, aceita no lugar da senha, é recusada quando a senha dela está
  marcada.

## Alternativas descartadas

- **Revogar as sessões no `403`.** Quem sabe a senha vazada derrubaria as
  sessões da vítima a cada tentativa, um bloqueio barato e repetível. A
  revogação continua só na descoberta, que acontece uma vez por senha.
- **Mandar o link de redefinição a partir das rotas autenticadas.** Cada
  tentativa de quem tem a senha e a sessão gastaria o orçamento de reset da
  vítima (5 por hora por endereço) e mandaria e-mails que ela não pediu. O
  `403` já diz ao cliente que só o reset resolve, e o `/password/reset/request`
  tem os próprios limites.
- **Guardar o e-mail no registro do `/mfa/complete` para mandar o link.** O
  registro é cifrado, mas levaria um dado pessoal para fora do store só por
  causa de um caminho raro. O desafio já leva à conta, e o core lê o endereço
  lá, só quando a marca é `compromised`.

## Consequências

- **Em `require_change`, a senha vazada perde todo o poder:** login, segundo
  fator e reautenticação. A janela que sobra é o commit de um login sem segundo
  fator que chega depois da revogação, e a marca perdida. Nos dois casos, o
  login seguinte é recusado.
- **Prompt aberto na hora da descoberta.** A revogação consome o desafio, então
  o segundo fator falha com `401` e não manda link. O link sai no login
  seguinte, junto com o `403`. O `403` com link no `/mfa/complete` só aparece
  quando a marca chega antes da revogação acabar o desafio.
- **Ports.** `MfaChallengeLookup::Active` ganhou `password_revision`, e
  `SessionStore` ganhou `revoke_compromised_password_access`, sem
  implementação padrão. Stores próprios precisam dos dois (veja
  `MIGRATION-0.11.md`).
- **Disponibilidade.** Em `require_change`, marcas ilegíveis passam a bloquear
  com `503` a gestão da conta, o MFA, o segundo fator e o IAM, além do login.
  O Redis das marcas pesa mais na disponibilidade.
- **Custo.** Uma leitura de marca por reautenticação, também em `flag`. Em
  `require_change`, uma por segundo fator concluído, e uma leitura de conta mais
  uma de marca quando a prova é a sessão recente com segundo fator. A
  revogação da descoberta passa de duas leituras e uma escrita soltas para uma
  transação.
- **Sem entrega, sem link.** Um `browser::router` sem `delivery` em
  `require_change` não manda link em nenhum caminho. Nesse caso, use `flag`.

## Evidência

- `crates/sdk-auth-testing/tests/reauth_breach.rs`: cada família de prova
  recusada com a mesma senha marcada. Também cobre senha errada sem leitura de
  marca, recusa sem efeito colateral, `flag`, marcas ilegíveis, fila e tetos,
  segundo fator depois da descoberta, desafio consumido e revisão velha.
- `crates/sdk-auth-testing/tests/auth_contract.rs` (memória e SQLite):
  revogação e consumo numa transação, e revisão velha que não revoga nada. Os
  mesmos contratos estão em `crates/sdk-auth-postgres/tests/full_contract.rs`,
  que roda no job `distributed` do CI, contra o PostgreSQL 16, 17 e 18.
- `crates/sdk-auth-axum/tests/browser_breach.rs` e o teste
  `password_change_required_is_a_403_not_a_503`: `403` nas rotas de conta e de
  MFA, `503` com marcas ilegíveis, link no `/mfa/complete`, desafio mantido
  no `503`, e o `401` sem link do prompt aberto na hora da descoberta, com o
  `403` e o link no login seguinte.
