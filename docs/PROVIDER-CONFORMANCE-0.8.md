# Conformance Google, Microsoft e GitHub — 0.8

Prova local da faixa `crates/sdk-auth-oauth`. Isto não é smoke remoto e não compara o SDK a outro produto. Identidade estável continua sendo `issuer + subject + realm`. Email coincidente não cria vínculo.

Stack observada nesta passagem: `openidconnect` 4.0.1 (`Cargo.lock`), toolchain `1.97.1-x86_64-pc-windows-msvc`. Comando: `cargo test --locked -p sdk-auth-oauth --offline`. Resultado: exit 0, 16 testes de unidade e 5 de `tests/provider_registry.rs`. Em 2026-10-17, `cargo build --locked -p sdk-auth-oauth-node --offline` exit 0 no perfil debug. `node crates/sdk-auth-oauth-node/test/smoke.cjs` exit 0 contra `target/debug/sdk-auth-oauth-node.node` (12.461.056 bytes, 01:38:27Z), incluindo `microsoftOrganizations` e `microsoftCommon`. Esse binário é debug e não entra no tarball.

## Fontes

Fatos de protocolo abaixo vêm destes documentos. Conferência desta passagem: 2026-10-17. O que o teste não executou está na coluna de risco, não como capacidade prometida.

Nessa data, a página de versões da REST API do GitHub ainda lista `2026-03-10` como versão suportada, sem data de fim, e `2022-11-28` até 10 de março de 2028. Pedido sem o header cai em `2022-11-28`. O adapter envia `2026-03-10`. A referência de claims do ID token da Microsoft ainda publica o GUID de conta pessoal `9188040d-6c67-4c5b-b112-36a304b66dad`, `aud` como Application ID, e trata `email` e `preferred_username` como mutáveis. `sub` e `oid` identificam a conta. Smoke com conta real não foi feito.

- Google OpenID Connect: <https://developers.google.com/identity/openid-connect/openid-connect> e <https://developers.google.com/identity/openid-connect/reference>. `scope` precisa incluir `openid`; `sub` é o identificador estável; email pode mudar.
- Microsoft ID token: <https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference>. `aud` é o Application ID; `iss` identifica o tenant; o GUID de conta pessoal é `9188040d-6c67-4c5b-b112-36a304b66dad`; `email` e `preferred_username` são mutáveis; `sub` ou `oid` identificam a conta.
- Microsoft OIDC: <https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc>. Perfis `common`, `organizations`, `consumers` e tenant fixo. `openid` é obrigatório. `response_mode=form_post` é recomendado, não a única forma de receber um authorization code.
- Microsoft access tokens: <https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens>. Issuer de chave com GUID exige correspondência exata; issuer com `{tenantid}` é modelo, não um issuer literal.
- GitHub OAuth Apps: <https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps>. PKCE S256; `plain` não é aceito. Não é OIDC.
- GitHub identidade: <https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/best-practices-for-creating-an-oauth-app>. Persistir `id` numérico de `GET /user`, não login nem email.
- GitHub emails: <https://docs.github.com/en/rest/users/emails>. `GET /user/emails` exige `user:email`.
- GitHub REST API versions: <https://docs.github.com/en/rest/about-the-rest-api/api-versions>. A versão suportada atual é `2026-03-10`.
- Verificação de ID token no crate `openidconnect` 4.0.1: `IdTokenVerifier` confere assinatura, issuer, audience e nonce. Os testes locais assinam com HS256 e o client secret, que é o caminho HMAC desse crate. Tokens reais de Google e Microsoft usam RS256 e as chaves descobertas; essa troca de algoritmo não foi reproduzida.

## Matriz

| Caso | Prova | Resultado | Risco residual |
| --- | --- | --- | --- |
| Google: `state`, `nonce`, PKCE S256, `openid`; verifier e client secret fora da URL | `authorization_urls_bind_state_nonce_and_pkce_without_forcing_form_post` | passou, local | A URL usa metadata estática de teste. Não houve discovery real em `accounts.google.com`. |
| OIDC: state/nonce curtos e PKCE inválido rejeitados antes de HTTP | `oidc_authorization_rejects_short_flow_secrets_and_invalid_pkce` | passou, local | Trocar state por nonce, se ambos tiverem tamanho válido, não falha na montagem da URL. O nonce do ID token é um teste separado. |
| Issuer, audience ou nonce inesperados no ID token | `id_token_rejects_unexpected_issuer_audience_and_nonce` chama `verified_claims_from_id_token`, o mesmo método de `exchange_code` | passou, local, HS256 | Não passou pela resposta HTTP do token endpoint. `userinfo` não é consultado; um `userinfo.sub` divergente não substitui o `sub` do ID token. |
| Google: `sub` estável quando o email muda; email não vira subject | `oidc_subject_stays_stable_when_the_email_changes`, `provider_profiles_use_durable_subjects_instead_of_human_identifiers` | passou, local | O mapeamento recebe claims já extraídos. Não prova a validação da assinatura. |
| Google: `email_verified` fora de `gmail.com`, ou issuer diferente, não é evidência de registro | `provider_email_claim_is_not_always_registration_evidence` | passou, local | `hd` de Workspace não é projetado. Conta de domínio externo continua sem evidência local automática. |
| Microsoft consumers: issuer canônico do tenant pessoal | `microsoft_consumers_uses_the_canonical_personal_accounts_issuer` | passou, local | Discovery ao vivo não rodou. O issuer configurado é o GUID publicado pela Microsoft, não o alias `consumers`. |
| Microsoft tenant fixo e consumers: `tid` tem de ser o GUID do issuer | `microsoft_profiles_accept_only_the_matching_tenant` | passou, local | `aud` continua sendo o client id, checado pelo verifier. Discovery ao vivo não rodou. |
| Microsoft `organizations` e `common` | `microsoft_profiles_accept_only_the_matching_tenant` assina RS256; a chave JWKS de outro tenant falha. `microsoft_template_discovery_rejects_a_substituted_issuer_and_foreign_keys` | passou, local | O `issuer` da chave precisa ser o template `{tenantid}` ou `https://login.microsoftonline.com/{tid}/v2.0`. Chave sem `issuer` é recusada na leitura do JWKS. O GET real desse documento não rodou. Audiência não foi afrouxada. |
| Microsoft: email/UPN não é evidência de registro | `trusted_registration_email` retorna falso para `microsoft` | passou, local | O claim ainda pode ser devolvido como hint. Não faz auto-link. |
| `form_post` só quando o perfil não aceita `query` | URL da Apple contém `response_mode=form_post`; Google e Microsoft consumers não | passou, local | A Microsoft recomenda `form_post` para apps web. Este adapter emite `query` para Microsoft, alinhado ao default do BFF. Quem precisar de `form_post` na Microsoft não deve assumir que a URL nativa o envia. |
| GitHub: OAuth App, não OIDC; scopes `read:user user:email`; state e PKCE S256; sem nonce e sem verifier na URL | `github_authorization_uses_state_and_pkce_s256_without_leaking_verifier` | passou, local | Não distingue em runtime OAuth App de GitHub App ou device flow além de só implementar authorization code. Device flow não existe neste adapter. |
| GitHub: state curto e PKCE com espaço rejeitados | `github_authorization_rejects_short_state_and_plain_pkce`, `malformed_pkce_verifiers_fail_without_panicking` | passou, local | Nonce curto não é rejeitado: OAuth App não envia nonce. |
| GitHub: subject é o `id` numérico; login e email público de `/user` não identificam | `github_user_payload_email_is_not_identity_or_verified_email`, `provider_profiles_use_durable_subjects_instead_of_human_identifiers` | passou, local | O `GET /user` real não foi chamado. O teste cobre o JSON e o mapeamento. |
| GitHub: email só se primário e verificado em `/user/emails` | `github_ignores_unverified_and_non_primary_emails` | passou, local | A chamada HTTP a `/user/emails` não foi simulada. Se a resposta não for sucesso, o adapter segue sem email. Scope concedido a menos não é falha fechada além da ausência de email. |
| Code replay, consentimento negado, dois callbacks concorrentes | sem teste neste crate | não provado aqui | O provider recusa code reutilizado; o BFF é quem consome `state` uma vez e liga o callback ao Flow. Este crate não guarda codes usados. |
| Catálogo versus adapter instalado | `catalog_lists_known_profiles_without_treating_them_as_installed_adapters` | passou, local | Oito perfis descrevem diferenças de protocolo. Os adapters executáveis são Google, Microsoft, GitHub, Apple e LinkedIn. Facebook, Discord e GitLab não autenticam. |
| Smoke com conta real | não executado | opt-in, fora do repositório | Sem credencial, sem chamada a Google, Microsoft ou GitHub. |

## O que esta instalação executa

- Google: authorization code + PKCE S256 + nonce, scopes anunciados `openid email profile`, callback `query`.
- Microsoft consumers e um tenant UUID: issuer pinado e `tid` igual a esse tenant, callback `query`. Email da Microsoft não é evidência de registro.
- Microsoft `organizations`: qualquer tenant de trabalho cujo `iss` seja `https://login.microsoftonline.com/{tid}/v2.0`, exceto o tenant pessoal.
- Microsoft `common`: o mesmo formato, inclusive o tenant pessoal. É opt-in.
- GitHub OAuth App: authorization code + PKCE S256, scopes `read:user` e `user:email`, subject numérico, email só quando a lista autenticada traz um endereço primário verificado. `X-GitHub-Api-Version` é `2026-03-10`, a versão suportada documentada pela REST API.
- Apple continua com `form_post` porque o perfil não declara `query`. Isso não é prova nova de Sign in with Apple.
