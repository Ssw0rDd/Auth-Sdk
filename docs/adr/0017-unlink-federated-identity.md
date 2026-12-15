# ADR 0017 — Desligar identidade federada sem remover o último acesso

- Status: aceito para a linha 0.8
- Data: 2026-10-17

## Contexto

`FederatedIdentity.revoked_at` existia no modelo e nas tabelas, mas nenhum
método o preenchia. Uma conta só com login social não pode perder esse único
método. A chave única `(realm, issuer, subject)` também inclui a linha
revogada, então apagar o vínculo não é necessário para impedir um segundo
usuário.

## Decisão

`FederationService::unlink_identity` exige a mesma prova fresca do link
(sessão de passkey, sessão de senha com MFA, ou senha e segundo fator quando
houver TOTP). O store, na mesma transação:

1. só revoga a identidade ativa da conta autenticada;
2. recusa se não houver senha, passkey ativa ou outra identidade ativa;
3. grava `revoked_at` e a auditoria `federated_identity_unlinked`.

OTP de e-mail não conta como método restante. Depois da revogação, o subject
não autentica. Um link novo com prova, para a mesma conta, limpa `revoked_at`
e reutiliza a linha. Outra conta continua em conflito enquanto a linha existir.
Não há migration nem auto-link por e-mail.

## Consequências

Quem só tem a identidade social não consegue desligá-la por este método, nem
com chamada direta ao store. A fachada Node expõe `unlinkFederatedIdentity`.
O smoke `account-security.cjs` exit 0 em 2026-10-17 contra o debug
`target/debug/sdk-auth-node.node` de 14:12:09Z (30.695.424 bytes). Esse
arquivo não substitui o `.node` do pacote e não é release. O BFF expõe
`POST /auth/identities/unlink` com sessão de browser, CSRF e a mesma prova.
Sem o método no backend a rota responde 404. O último método de acesso
responde 409 `last_access_method`.

Adendo 2026-10-17: a tela existe. `sdk-auth-identities` em
`@sdk-auth/ui/identities` lista as identidades ativas, pede a prova fresca e
mostra o 409 como "último método de acesso" sem desligar nada.
