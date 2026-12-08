# ADR 0013 — Evidência de e-mail para cadastro federado

- Status: medida provisória aceita; modelo completo pendente
- Release: linha de desenvolvimento 0.8.0-alpha
- Data: 2026-10-12

## Contexto

O Core identifica uma identidade externa por `(realm, issuer, subject)`, mas
`VerifiedFederatedClaims.email_verified: bool` também habilita cadastro local
com o e-mail marcado como verificado. O booleano não distingue um e-mail que o
provider verificou no passado de um endereço sobre o qual ainda é autoridade.
Isso é especialmente relevante para contas Google com domínio externo e para
o claim mutável `email` da Microsoft.

## Decisão

O adapter OIDC usa `email_verified` como capacidade de cadastro imediato:

1. Google: somente um token validado do issuer canônico com e-mail Gmail e
   `email_verified=true` pode iniciar cadastro automático. E-mail externo exige
   verificação local. Workspace também exige verificação local até que o claim
   `hd` seja explicitamente projetado e validado.
2. Microsoft: o `email` do token nunca autoriza cadastro automático; `iss + sub`
   continua autenticando identidades já vinculadas.
3. Para os demais perfis, o comportamento anterior permanece enquanto o
   modelo `EmailEvidence` e a policy por provider são implementados. O Core
   continua exigindo prova fresca antes de vincular a uma conta existente.

Referências: [Google Identity Services](https://developers.google.com/identity/gsi/web/reference/html-reference),
[Google OIDC](https://developers.google.com/identity/openid-connect/reference),
[Microsoft ID token claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference)
e [OIDC Core](https://www.openid.net/specs/openid-connect-core-1_0.html).

## Consequências

Um novo usuário com e-mail Google externo ou Microsoft recebe
`registration_required`; login de um subject já vinculado segue funcionando.
Isso evita que um atributo mutável crie uma conta local verificada. Ainda é
necessário completar o fluxo de verificação local e vincular o subject sem
duplicar usuário, de forma idempotente. A migração futura substitui o booleano
por evidência tipada com provenance, instante observado e policy explícita.

## Adendo de 2026-10-17

Este corte não cria `EmailEvidence` e não altera o schema. `email_verified`
continua sendo a capacidade de cadastro descrita acima, não origem, instante
nem confiança.

Uma migration futura só é compatível se:

1. gravar origem, momento e confiança em colunas ou tabela novas;
2. não preencher essa evidência a partir de `email_verified = true` já
   existente;
3. não promover conta Microsoft, Google fora de `gmail.com`, nem email social
   ausente ou não verificado.

Até lá o booleano não é reescrito e não há backfill.

## Adendo de 2026-10-17, tarde: grau tipado na fronteira

`VerifiedFederatedClaims.email_verified: bool` foi substituído por
`email_evidence: EmailEvidenceGrade`, com três graus:

- `Hint`: o provider não afirmou posse. Nunca identifica nem cadastra.
- `ProviderVerified`: o provider afirmou posse de um endereço que não controla
  ou que o usuário pode trocar. Google fora de `gmail.com` e Microsoft ficam
  aqui. Não cadastra nem seleciona candidato a link.
- `Authoritative`: o provider controla o endereço e afirmou posse. Gmail do
  issuer canônico, e-mail primário verificado do GitHub e os demais perfis
  OIDC com `email_verified=true` ficam aqui. Só esse grau cadastra ou localiza
  conta existente para link com prova.

O adapter decide o grau; o Core só consulta `permits_registration()`. O
comportamento observável é o mesmo da regra booleana anterior. `EmailEvidence`
com `observed_at` existe como tipo, mas não é persistido: o schema, o
`User.email_verified` local e a ausência de backfill continuam como acima.
`@sdk-auth/oauth-node` devolve `emailVerified` com o mesmo significado de antes
e acrescenta `emailEvidence` em texto. A fachada `@sdk-auth/node` ainda recebe
`emailVerified: boolean` e o mapeia para `Authoritative` ou `Hint`.
