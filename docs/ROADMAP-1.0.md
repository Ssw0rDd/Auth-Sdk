# Roadmap SDK-Auth 1.0 — polido, leve e competitivo com Clerk

- Atualizado em: 2026-08-26
- Ponto de partida: linha `0.7.0-alpha.1`
- Objetivo: um sistema de identidade open source, self-hostable e modular, com
  experiência pronta para uso e um núcleo de segurança pequeno e auditável.
- Regra de release: nenhuma fase é considerada pronta somente porque compila;
  cada uma possui critérios verificáveis de segurança, interoperabilidade,
  desempenho e experiência de integração.

## Resultado desejado

O SDK deve oferecer três níveis independentes de adoção:

1. **Headless** — somente o motor de autenticação e contratos, para equipes que
   querem controlar toda a experiência.
2. **Componentes prontos** — login, cadastro, MFA, recuperação, perfil,
   organizações e segurança da conta, com tokens de design e wrappers por
   framework.
3. **Account Portal opcional** — aplicação first-party implantável pelo próprio
   cliente, com as mesmas APIs e sem criar uma segunda implementação de auth.

O núcleo continua em Rust. TypeScript fica responsável pelo BFF, browser e UI;
bindings e clientes gerados levam o mesmo contrato a Node, Python, Go, Java,
Kotlin e Swift. Não haverá reimplementações independentes da regra de negócio em
cada linguagem, pois isso causaria divergência de segurança.

## O que significa “igual ou melhor que Clerk”

### Capacidades que precisamos alcançar

- fluxos de login/cadastro prontos e headless;
- Account Center completo e um portal implantável;
- senha, email OTP, passkeys, MFA e recovery codes;
- provedores sociais bem configurados;
- organizações, convites, roles, permissions e contexto ativo;
- SSO corporativo OIDC/SAML, SCIM e domínios verificados;
- session tasks, webhooks, auditoria e impersonation controlada;
- documentação por framework, CLI de setup e diagnóstico;
- observabilidade, painel administrativo e migração de outros provedores.

### Vantagens que devemos preservar

- sessão web token-blind: access e refresh tokens nunca chegam ao JavaScript;
- tokens opacos e revogáveis, em vez de depender de JWT longo no browser;
- linking explícito com prova de posse, sem confiar apenas em email coincidente;
- `issuer + subject + realm` como identidade federada estável;
- núcleo self-hostable sem dependência obrigatória de um SaaS;
- separação entre autenticação, autorização, UI e adapters;
- classificação de assurance que não chama email OTP de phishing-resistant.

Clerk oferece Account Portal, Organizations, session tasks, enterprise SSO e
componentes prontos. Essas são referências de produto úteis, mas seu auto-link
por email verificado não será copiado como default: o SDK manterá linking
explícito e poderá oferecer uma policy opt-in apenas quando as duas identidades
tiverem prova forte. Consulte as referências oficiais de [Account
Portal](https://clerk.com/docs/guides/account-portal/overview),
[Organizations](https://clerk.com/docs/guides/organizations/overview), [session
tasks](https://clerk.com/docs/guides/configure/session-tasks), [enterprise
SSO](https://clerk.com/docs/guides/configure/auth-strategies/enterprise-connections/overview)
e [account linking](https://clerk.com/docs/guides/configure/auth-strategies/social-connections/account-linking).

## Arquitetura-alvo

### Núcleo e fronteiras

- `sdk-auth-types`: value objects e contratos de domínio sem I/O.
- `sdk-auth-core`: state machines, policies e casos de uso atômicos.
- `sdk-auth-crypto`: primitives e envelopes; nenhum protocolo de produto.
- `sdk-auth-{memory,sqlite,postgres,redis}`: persistence e coordenação.
- `sdk-auth-oauth`: OIDC/OAuth genérico e registry de capabilities.
- `sdk-auth-saml`: validação SAML isolada e opcional.
- `sdk-auth-scim`: recursos e filtros SCIM sem acoplar ao HTTP host.
- `sdk-auth-node`: composition root nativo, sem lógica duplicada.
- `@sdk-auth/bff`: boundary same-origin e token-blind.
- `@sdk-auth/browser`: cliente pequeno e estritamente allowlisted.
- `@sdk-auth/ui`: Web Components acessíveis e adapters por framework.
- `@sdk-auth/account-portal`: aplicação opcional construída sobre browser/UI.
- `sdk-auth-sidecar`: HTTP/gRPC local para linguagens sem binding estável.
- `sdk-auth-cli`: setup, doctor, migrations, key rotation e conformance.

### Modelo de domínio que deve permanecer único

- `User` representa a pessoa dentro de um realm.
- `Authenticator` representa senha, passkey, TOTP ou recovery material.
- `FederatedIdentity` usa `(realm_id, issuer, subject)`; email é atributo.
- `Session` guarda evidence, assurance, freshness, device e contexto ativo.
- `Organization` é um tenant de negócio; não substitui o `Realm`.
- `Membership` conecta usuário a organização e role.
- `Connection` descreve um IdP social ou enterprise e sua policy.
- `Flow` guarda a máquina de estados de login/cadastro/recuperação/link.
- `Task` representa requisitos pós-auth antes de uma sessão ficar ativa.

As invariantes críticas devem viver no Core e ser exercitadas pelo mesmo pacote
de contract tests em Memory, SQLite e PostgreSQL.

## Ordem de execução

### Marco 0 — fechar o alpha atual

Objetivo: transformar o que já existe em uma baseline confiável para ampliar.

Etapas:

1. alinhar versões Rust/npm/OpenAPI e política de SemVer;
2. finalizar email OTP, `SessionAssurance` e seus contratos públicos;
3. executar contratos reais de PostgreSQL 16–18 e Redis 7–8;
4. concluir build Linux nativo de Node, OAuth e WebAuthn;
5. gerar prebuilds N-API assinados, checksums, SBOM e provenance;
6. executar conformance remota para Google, Microsoft, GitHub e Apple;
7. resolver ou substituir as dependências cobertas por `RISK-001` (`rsa`) e
   `RISK-003` (`chrono` sem manutenção, trocado por `jiff` ou `time` com ADR);
8. publicar somente como beta até auditoria externa.

Gate de saída:

- zero achado crítico/alto aberto;
- todos os pacotes distribuídos passam instalação limpa em Node 22/24;
- migrations forward-only verificadas com backup/restore;
- OpenAPI e declarations correspondem byte a byte ao runtime;
- nenhuma source map, credencial ou material de teste no tarball.

### Marco 1 — Unified Auth Flow Engine

Objetivo: evitar que cada UI/framework recrie lógica sensível.

Etapas:

1. modelar `FlowId`, `FlowState`, `FlowStep`, `FlowIntent` e `FlowResult`;
2. cobrir sign-in, sign-up, verify, recover, link, reauthenticate e step-up;
3. persistir transições single-use com CAS e expiração;
4. aceitar `Idempotency-Key` em comandos seguros para retry;
5. criar `pending tasks` como selecionar organização, aceitar termos, verificar
   email, cadastrar segundo fator ou trocar senha comprometida;
6. produzir error codes estáveis e mensagens apenas na camada de apresentação;
7. oferecer API headless idêntica para browser, Node e sidecar;
8. criar testes de propriedade para transições impossíveis, replay e corrida.

Gate de saída:

- toda transição inválida falha fechada;
- refresh/retry não duplica usuário, identidade, membership ou webhook;
- um fluxo pode ser retomado após reload sem serializar secrets no browser;
- UI deixa de conter branching de domínio.

### Marco 2 — Provider Platform completo

Objetivo: providers plugáveis, previsíveis e simples de configurar.

Etapas:

1. converter o registry atual em descriptors versionados com scopes mínimos,
   response mode, issuer policy, logout e revocation capabilities;
2. completar adapters first-party para Google, Microsoft, GitHub, Apple,
   LinkedIn, Facebook, Discord e GitLab;
3. implementar Google Identity Services como enhancement opcional:
   botão oficial, One Tap/FedCM opt-in, validação double-submit de
   `g_csrf_token` e fallback Authorization Code + PKCE;
4. separar Microsoft em `consumers`, `organizations`, `tenant` e `common`, com
   validação estrita de `tid`, issuer e audience; nunca usar email/UPN como ID;
5. gerar e rotacionar client secret JWT da Apple no servidor e documentar
   Private Email Relay;
6. manter GitHub login OAuth separado de GitHub App e device flow;
7. suportar RP-Initiated Logout, revogação e back-channel logout quando o
   provider anunciar capability;
8. criar um Provider Conformance Kit com recordings sanitizados, relógio e JWKS
   controláveis, mais smoke tests remotos opt-in.

Google recomenda GIS/FedCM para a experiência moderna e ainda exige tratamento
seguro do cookie double-submit. Microsoft exige validar tenant/audience e usar
identificadores imutáveis, não email ou UPN. As referências primárias são
[Google GIS](https://developers.google.com/identity/gsi/web/guides/offerings),
[migração/FedCM e `g_csrf_token`](https://developers.google.com/identity/gsi/web/guides/migration),
[Microsoft OIDC](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc)
e [claims Microsoft](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).

Gate de saída:

- nenhuma conta duplicada em login repetido ou callback concorrente;
- mix-up, code injection, replay, open redirect e issuer confusion testados;
- cada provider declara exatamente o que suporta;
- secrets e provider tokens nunca aparecem no browser, logs ou eventos.

### Marco 3 — Passwordless, MFA e assurance adaptativa

Objetivo: segurança forte sem criar atrito desnecessário.

Etapas:

1. passkeys discoverable com conditional mediation e autofill progressivo;
2. cadastro, rename, list, revoke e recovery de passkeys no Account Center;
3. policy de assurance por ação e recurso, não apenas por login;
4. step-up com freshness configurável e challenge padronizado;
5. TOTP, recovery codes rotativos e trusted devices com gestão completa;
6. email magic link opcional com binding ao browser/dispositivo que iniciou;
7. OTP com fila assíncrona, limites por account/network/device e decoys;
8. detecção de credential stuffing, impossible travel e mudança brusca de
   device como sinais, nunca como decisão opaca irreversível;
9. integração opcional com breached-password service, mantendo k-anonymity;
10. políticas de recovery que não reduzam a assurance da conta silenciosamente.

Gate de saída:

- passkey é classificada como phishing-resistant apenas com UV confirmado;
- MFA não pode ser contornada por federation, recovery ou email OTP;
- cada ação administrativa declara assurance e freshness mínimas;
- testes cobrem downgrade, factor replacement e recovery takeover.

### Marco 4 — UI, Account Center e Portal

Objetivo: integração de minutos, sem sacrificar customização ou acessibilidade.

Etapas:

1. completar componentes `SignIn`, `SignUp`, `UserButton`, `UserProfile`,
   `SecuritySettings`, `OrganizationSwitcher` e `OrganizationProfile`;
2. construir todos sobre o Flow Engine headless;
3. expor tokens CSS, slots, localization, RTL e temas claro/escuro/alto contraste;
4. manter o tema forge vermelho/preto como preset de referência;
5. oferecer wrappers finos para React/Next, Vue/Nuxt, Svelte/SvelteKit e Solid;
6. implantar Account Portal opcional sob domínio do cliente;
7. incluir páginas de device/session history, linked accounts, passkeys, MFA,
   recovery e export/delete account;
8. adicionar Storybook/visual regression, axe e testes reais de teclado/screen
   reader;
9. adotar progressive enhancement: o login básico funciona sem animação e com
   conexão lenta; providers extras carregam somente após interação.

Budgets iniciais:

- `@sdk-auth/browser`: no máximo 8 kB gzip no entry principal;
- `@sdk-auth/ui`: no máximo 12 kB gzip por fluxo carregado;
- nenhum font file obrigatório no bundle;
- nenhuma chamada a provider antes de consentimento/interação, exceto GIS
  explicitamente habilitado pelo host;
- zero layout shift provocado pelos componentes após hidratação.

Gate de saída:

- WCAG 2.2 AA verificada;
- `prefers-reduced-motion`, forced colors, mobile e teclado cobertos;
- cada componente pode ser substituído pelo modo headless;
- bundles respeitam budget em CI e são tree-shakeable.

### Marco 5 — Organizations e B2B

Objetivo: multi-tenancy segura e ergonomicidade semelhante aos melhores SaaS.

Etapas:

1. organizations, memberships, invitations e verified domains;
2. roles/permissions versionadas e compatíveis com o IAM já existente;
3. contexto ativo de organização ligado à sessão e revalidado no servidor;
4. troca de organização com rotação de sessão, sem confiar no estado do client;
5. personal account opcional e policy por aplicação;
6. limites, slugs, metadata allowlisted e ownership transfer;
7. convite single-use, expiração, revogação e aceitação idempotente;
8. auditoria tenant-scoped e proteção contra confused deputy;
9. UI de criação, switch, membros, roles e convites.

Gate de saída:

- testes provam isolamento entre realms, organizations e memberships;
- autorização nunca depende apenas de claims fornecidas pelo browser;
- mudança/revogação de membership invalida acesso dentro do SLA definido;
- todas as queries tenant-scoped recebem organização explicitamente.

### Marco 6 — Enterprise Identity

Objetivo: atender empresas sem transformar o Core em um produto monolítico.

Etapas:

1. connections OIDC custom por organização, com discovery allowlisted;
2. SAML SP com assinatura obrigatória, audience/destination/recipient estritos,
   proteção contra wrapping e replay cache;
3. domain discovery após prova DNS e prevenção de domain takeover;
4. JIT provisioning configurável e desligável;
5. SCIM 2.0 Users/Groups com ETag, filtros limitados, paginação, idempotência e
   deprovisionamento imediato;
6. front/back-channel logout e revogação por `sid`/`sub`;
7. rotação de metadata, certificados, private keys e encryption-at-rest por KMS;
8. painel self-service para setup, teste e ativação por etapas;
9. break-glass local auditado para indisponibilidade do IdP.

Gate de saída:

- suites de conformance OIDC/SAML/SCIM aprovadas;
- connection em teste não afeta produção;
- deprovisionamento revoga sessões e chaves do membro;
- nenhuma configuração de IdP pode virar SSRF ou aceitar algoritmo inseguro.

### Marco 7 — Eventos, webhooks e control plane

Objetivo: tornar o SDK operável, observável e integrável.

Etapas:

1. event schema versionado sobre a outbox existente;
2. webhooks assinados, timestamped, idempotentes, com retry, DLQ e replay;
3. filtros de evento e minimização de PII;
4. audit trail append-only, exportável e com política de retenção;
5. OpenTelemetry para spans, métricas e logs estruturados sem secrets;
6. health/readiness e métricas de auth por outcome genérico;
7. control plane opcional para config, usuários, organizações, connections e
   incident response;
8. impersonation somente com consent/policy, banner visível, tempo curto e
   auditoria imutável;
9. keyring e rotation jobs para session, OTP, encryption e signing keys.

Gate de saída:

- falha no consumidor não perde evento nem bloqueia login;
- payload e assinatura possuem test vectors públicos;
- observabilidade não permite enumerar contas;
- ações administrativas exigem proof fresca e permission específica.

### Marco 8 — SDKs, CLI e integração em minutos

Objetivo: reduzir o custo real de adoção em qualquer stack.

Etapas:

1. CLI `init`, `doctor`, `migrate`, `provider test`, `keys rotate` e `conformance`;
2. templates oficiais para Next.js, Express, Fastify, NestJS, Hono, SvelteKit e
   aplicações serverless compatíveis com as limitações documentadas;
3. clientes gerados de OpenAPI para Python, Go, Java/Kotlin e .NET;
4. sidecar versionado para stacks sem binding nativo;
5. UniFFI apenas onde trouxer valor para Swift/Kotlin, sem duplicar domínio;
6. recipes de proxy same-origin, CSP, cookies, TLS e secret managers;
7. migration tools de Clerk/Auth0/Firebase/Supabase com dry-run, relatório e
   rollback operacional;
8. exemplos executáveis e contract tests publicáveis para adapters terceiros;
9. docs com caminhos “5 minutos”, produção e enterprise separados.

Gate de saída:

- quickstart limpo chega a login funcional sem copiar secrets para frontend;
- exemplos são testados no CI, não snippets abandonados;
- `doctor` encontra redirect URI, cookie, clock, migrations e keyring inválidos;
- clientes gerados passam conformance contra a mesma versão do sidecar.

### Marco 9 — performance e escala

Objetivo: ficar leve no browser e previsível no servidor.

Etapas:

1. benchmarks controlados para login, inspect, refresh, authorize e migrations;
2. budgets de query count por caso de uso e detecção automática de N+1;
3. index review para PostgreSQL com cardinalidade realista;
4. cache somente de dados revogáveis com version/epoch e TTL curto;
5. sharding key explícita por realm e organização;
6. filas e outbox com backpressure;
7. lazy loading de providers, locale e telas no frontend;
8. package exports granulares e dependências opcionais;
9. soak, burst, race e chaos tests com p50/p95/p99 preservados como artefato;
10. regressão falha por variação relativa contra baseline de runner dedicado.

Gate de saída:

- nenhum hot path cresce em queries com a quantidade de fatores/providers;
- sessão inspect e authorization têm SLO definido pelo operador;
- browser/UI continuam dentro dos budgets do Marco 4;
- memória é estável em soak e operações possuem timeout/cancelamento.

### Marco 10 — hardening e 1.0

Objetivo: produzir evidência suficiente para uma release estável honesta.

Etapas:

1. atualizar threat model por domínio e data-flow diagrams;
2. fuzzing contínuo de parsers, state machines, WebAuthn, OAuth, SAML e SCIM;
3. mutation tests do Core, crypto, IAM e policies;
4. pentest black-box e white-box por equipe externa;
5. revisão criptográfica independente;
6. OpenID conformance e matriz real de browsers/providers;
7. SLSA provenance, SBOM CycloneDX/SPDX, assinatura Sigstore e reproducibility;
8. security policy, CVE process, release train e janela de suporte;
9. backup/restore, disaster recovery, key compromise e migration rehearsals;
10. congelar API pública, escrever upgrade guide e publicar `1.0.0`.

Baseline normativa: [OAuth Security BCP RFC
9700](https://www.rfc-editor.org/rfc/rfc9700.html), [OAuth Step Up RFC
9470](https://www.rfc-editor.org/rfc/rfc9470.html), [OpenID RP-Initiated
Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html), [SCIM
Protocol RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html) e [WebAuthn Level
3](https://www.w3.org/TR/webauthn-3/).

## Caminho crítico recomendado

1. Marco 0 precisa terminar antes de ampliar a superfície pública.
2. Flow Engine (Marco 1) desbloqueia providers, UI e session tasks.
3. Provider Platform e assurance (Marcos 2–3) podem avançar em paralelo após o
   contrato de Flow estabilizar.
4. Account Center (Marco 4) deve existir antes de Organizations, porque será a
   base dos fluxos de membership e enterprise.
5. Organizations (Marco 5) é pré-requisito para SSO/SCIM self-service.
6. Eventos e control plane começam com schemas durante o Marco 1, mas a UI
   administrativa completa vem depois do modelo B2B.
7. Performance e hardening são gates contínuos; os Marcos 9–10 consolidam a
   evidência final, não deixam segurança para o fim.

## Próximo ciclo executável

O recorte detalhado, com diagnóstico da implementação atual, ordem de PRs,
budgets e gates por integração, está em [Plano executável 0.8](internal/PLAN-0.8.md).

O próximo ciclo deve ser limitado aos seguintes itens, nesta ordem:

1. concluir o Marco 0 e publicar `0.7.0-beta.1` apenas em registry de staging;
2. escrever ADR do Flow Engine e implementar o menor vertical slice:
   senha → MFA opcional → sessão ativa;
3. migrar email OTP, passkey e federation para o mesmo Flow Engine;
4. criar Account Center headless com sessions, devices, factors e identities;
5. construir os componentes `UserButton`, `UserProfile` e `SecuritySettings`;
6. adicionar Google GIS/FedCM como enhancement com fallback;
7. completar Microsoft `organizations/common` com issuer/tenant validation;
8. repetir auditoria, bundle analysis, contracts e pentest antes de iniciar
   Organizations.

Esse recorte entrega polimento perceptível e reduz dívida estrutural antes de
adicionar o domínio B2B. A prioridade não é contar providers; é tornar qualquer
provider uma capability do mesmo fluxo seguro, idempotente e observável.

## Decisões explicitamente rejeitadas

- esconder ou “criptografar” JavaScript entregue ao navegador;
- criar criptografia própria ou “criptografia de criptomoeda”;
- guardar provider/access/refresh tokens em localStorage;
- auto-link irrestrito apenas por email coincidente;
- usar email, UPN ou username como identificador federado;
- aceitar redirect URI por prefixo ou wildcard;
- escrever um Core diferente em cada linguagem;
- anunciar certificação, AAL ou “segurança perfeita” sem evidência.

Código público é inspecionável por definição. A proteção real vem de não enviar
secrets ou decisões privilegiadas ao cliente, minimizar a superfície, usar
protocolos revisados e tornar todos os controles verificáveis.
