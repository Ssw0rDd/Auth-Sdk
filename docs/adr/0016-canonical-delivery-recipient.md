# ADR 0016 — Destinatário canônico da entrega

- Status: proposto para o corte local
- Release: 0.8.0
- Data: 2026-10-17
- Relacionado: [CONTEXT.md](../../CONTEXT.md), [ADR 0013](0013-provider-email-registration-evidence.md)

## Contexto

A chave de lookup do email é `to_lowercase()` do endereço inteiro. O endereço
persistido pode conservar maiúsculas. Verificação, OTP e reset de conta
existente estavam entregando o texto da requisição. Isso manda o segredo para
uma caixa que o chamador escolhe, não para a conta que autorizou o challenge.

Não existe operação que reescreva `users.email`. Uma troca futura de endereço
não pode herdar um token já emitido.

## Decisão

1. Conta existente: `recipient_email` é `user.email` persistido, no mesmo
   resultado que carrega o token ou o código. O BFF só entrega por
   `requestEmailVerificationDelivery`, `requestEmailOtpDelivery` e
   `requestPasswordResetDelivery`.
2. Campo ausente, método ausente ou endereço malformado não chama o callback.
   Os métodos antigos continuam no binding para hosts que já os usam, mas o
   BFF não os usa para entrega e não faz fallback para `request.email`.
3. Conta inexistente não recebe segredo. OTP de cadastro, quando o modo cria
   usuário, entrega o endereço já parseado e com trim, porque ainda não há
   linha persistida.
4. Reemitir verificação, reset ou OTP aposenta o segredo anterior do mesmo
   usuário e do mesmo tipo. O novo destinatário continua sendo o endereço
   persistido. No PostgreSQL o replace toma `pg_advisory_xact_lock` nessa
   chave antes de apagar, para duas transações não deixarem dois tokens vivos.
   Não há como apontar o challenge para outra caixa.
5. Conta com TOTP não recebe código de email. Completar o código, certo ou
   errado, responde credencial inválida e não cria sessão. O código certo é
   removido.
6. A chave de lookup não muda neste corte. Unicidade e caixa do local-part
   continuam como estão, sem migration.

## Compatibilidade

Host novo com binário antigo não envia: o método `*Delivery` não existe e o
BFF falha antes do callback. Host antigo com binário novo ainda pode chamar os
métodos legados; isso permanece por fora do BFF e é responsabilidade do host.
Não há coluna nova. Um binário anterior lê o mesmo schema.

## Reversão

1. Voltar o binário e o pacote BFF juntos. Não há schema para reverter.
2. Challenges já emitidos continuam válidos até TTL, consumo ou substituição.
   O destinatário já saiu no momento da emissão; reverter o código não
   recupera um email enviado.
3. Não apagar challenges para “limpar” o contrato. Isso invalidaria tokens
   legítimos ainda dentro do TTL.

## Prova e limite

Contratos Memory e SQLite cobrem endereço persistido, conta inexistente,
reemissão e OTP bloqueado por TOTP. O contrato PostgreSQL do adapter inclui
esses exercícios no cluster local descartável. O smoke BFF nativo cobre
verificação e reset. Publicação continua bloqueada: o binário de release e o
tarball ainda não foram refeitos contra o lock atual.
