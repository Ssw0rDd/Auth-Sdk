# Plano executável SDK-Auth 0.8 — identidade unificada, Google/Microsoft e UX leve

- Data da análise: 2026-08-26; revalidado em 2026-10-13
- Base observada: linha `0.7.0-alpha.1`, schema v11 em desenvolvimento
- Relação com o roadmap: este documento detalha o próximo ciclo do
  [Roadmap 1.0](../ROADMAP-1.0.md); não o substitui.
- A execução priorizada e atualizada está em [Próximo corte 0.8](PLAN-0.8-NEXT.md).
- Objetivo do ciclo: entregar um caminho completo de autenticação que seja
  idempotente, retomável, fácil de integrar e mensuravelmente leve antes de
  ampliar Organizations e Enterprise.

## Resultado esperado

Ao final do ciclo, uma aplicação deve conseguir instalar o SDK e escolher entre:

1. uma interface headless única para login, cadastro, recuperação, linking,
   reautenticação e step-up;
2. componentes prontos e acessíveis para os mesmos fluxos;
3. redirect OIDC com PKCE para Google e Microsoft;
4. Google Identity Services/FedCM como enhancement opcional;
5. login repetido ou concorrente sem criar usuário, identidade, sessão ou
   evento duplicado.

O Core em Rust continua sendo a única implementação das invariantes. Node,
BFF, browser e UI são adapters e projeções; não podem recriar decisões de
identidade ou segurança.

## Próxima execução priorizada (revisão de 2026-10-12)

O objetivo imediato **não** é aumentar o catálogo de providers ou declarar
paridade com Clerk. É fechar um caminho ponta a ponta que funcione após retry,
concorrência e reload, sem criar contas duplicadas nem expor bearer ao browser.
As fases detalhadas abaixo permanecem como backlog; esta sequência explicita
suas dependências e os gates da próxima release.

| Ordem | Entrega pequena e verificável | Dependência | Prova de conclusão |
| --- | --- | --- | --- |
| 1 | Contrato `FlowAction`/`FlowResult`, idempotency key e modelo de binding a principal/sessão | `AuthFlow` persistido | tipos Rust/Node/TS/OpenAPI equivalentes; replay e revisão incorreta falham fechados |
| 2 | `password -> MFA -> sessão` em uma transação lógica com Flow, audit e outbox | 1 | contrato Memory/SQLite/PostgreSQL: N submits concorrentes produzem uma sessão e um resultado estável após timeout |
| 3 | `EmailEvidence` tipada, `IdentityResolver` e continuação de cadastro por OTP local | 1–2 | Google externo/Microsoft novo conclui cadastro sem tomar e-mail alheio; password + social simultâneos não duplicam user |
| 4 | Migrar OTP, passkey, OAuth callback/link e recovery para o mesmo coordenador | 2–3 | nenhuma dessas rotas cria sessão ou identidade fora do Flow; retomar/repetir é seguro |
| 5 | Conformance Google/Microsoft e capabilities **efetivas** por provider | 3–4 | matriz de issuer, audience, tenant, `sub`, `hd`, CSRF, PKCE, mix-up e replay; smoke remoto opt-in |
| 6 | `SignIn`, `SignUp` e Account Center sobre snapshot headless, com tema forge | 4–5 | teclado, WCAG 2.2 AA, reduced motion, visual regression e quickstart sem customização |
| 7 | Budget de bytes, latência, queries, instalação limpa e supply chain | contínua; release após 1–6 | CI reprodutível, p95/p99 publicados e tarball sem secrets/source maps |

O primeiro corte publicável será um **beta pessoal/B2C**, não B2B: login,
cadastro, recuperação, linking explícito, gestão de fatores e sessões. Só
depois entram organizações, SSO corporativo e SCIM. Nenhuma estimativa de
prazo ou alegação “melhor que Clerk” substitui esses gates.

### Checkpoint de execução — 2026-10-13

- O caminho `password -> sessão` sem MFA já faz CAS do Flow, grava sessão e
  auditoria em um único commit nos três stores. O contrato exercitou corrida,
  revisão antiga e rollback após falha de inserção; o PostgreSQL foi testado
  contra um banco real descartável, não somente compilado.
- O schema v11 acrescenta `flow_id` e `flow_revision` opcionais ao challenge
  MFA, com owner validado por FK PostgreSQL/triggers SQLite. O Core agora
  emite e conclui MFA vinculado atomicamente em Memory, SQLite e PostgreSQL.
  O caminho legado recusa o challenge vinculado sem consumi-lo e não o apaga
  quando outro login começa. O contrato provou concorrência e rollback após
  falha de inserção. Isso ainda é alpha; o binding Node e a ponte opcional BFF
  existem, mas ainda não há rota HTTP/browser.
- A corrida real de cancelamento contra conclusão passou no contrato
  Memory/SQLite/PostgreSQL em 2026-10-13, inclusive com ordem invertida de
  polling; Memory/SQLite passaram dez repetições. O próximo corte é **resposta
  idempotente após timeout** e projeção pública do mesmo contrato. Recovery
  code, trusted device e conclusão após cancelamento também já foram
  exercitados nos três stores. Sem idempotência, não prometer retry estável nem
  disponibilidade geral do fluxo MFA.
- O corte seguinte liga as rotas BFF e o browser ao mesmo resultado, com cookie
  `HttpOnly` de posse do Flow, refresh/reload e erros públicos equivalentes.
  Só então o `PendingFlowStore` legado poderá ser depreciado; não removido
  enquanto OTP, passkey e federation ainda dependerem dele.

**Gate imediato:** uma tentativa MFA aceita gera exatamente uma sessão; N
submits concorrentes não geram segunda sessão; retry após resposta perdida
retorna resultado estável; challenge inválido/expirado, revisão antiga,
cancelamento e falha de escrita não deixam Flow avançado ou prova consumida
isoladamente. Os testes transacionais já passaram nos três stores; retry com
resultado estável e projeção HTTP ainda faltam. Até o gate inteiro passar, o
fluxo MFA unificado não deve ser anunciado como API pública pronta.

### Estado atual que limita a execução

- Node/BFF/browser já iniciam, leem e cancelam `AuthFlow`. O Core agora possui
  commit atômico de senha sem MFA + Flow + sessão em Memory/SQLite/PostgreSQL,
  além de emissão e conclusão MFA vinculadas no Core e métodos equivalentes
  no Node. As rotas BFF e os demais mecanismos ainda usam caminhos legados e
  criam sessão fora desse Flow. O
  Flow do BFF ainda é estado de apresentação, não autorização.
- `link_identity`, `reauthenticate` e `step_up` são recusados no BFF até o Flow
  poder ser vinculado e revalidado contra principal/sessão autenticados.
- O adapter OIDC trata Google Gmail verificado como evidência suficiente para
  cadastro automático; Google externo e Microsoft seguem conservadoramente
  para verificação local. A continuação que preserva o subject e verifica o
  endereço **ainda não está pronta**; não prometer social signup seamless.
- O build BFF medido nesta revisão ficou em cerca de 12,54 kB gzip, abaixo do
  budget atual de 15 kB; os demais números abaixo são baseline histórica e
  devem ser regenerados no mesmo runner antes de comparar regressões.

### Critério de produto, não somente de implementação

Clerk já oferece Account Portal, componentes prontos, tarefas de sessão e
organizações. Vamos usar esses comportamentos como referências de experiência,
mas medir vantagem apenas por instalação até o primeiro login, taxas de sucesso
por etapa, acessibilidade, bytes, p95/p99, queries e qualidade de conformance.
O nosso diferencial planejado é self-hosting, núcleo Rust auditável e sessão
web sem tokens acessíveis a JavaScript — não imitar detalhes internos que não
são públicos. Referências: [Account Portal](https://clerk.com/docs/guides/account-portal/overview),
[session tasks](https://clerk.com/docs/guides/configure/session-tasks),
[Organizations](https://clerk.com/docs/guides/organizations/overview),
[Google GIS](https://developers.google.com/identity/gsi/web/guides/display-button),
[claims Microsoft](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference)
e [OAuth Security BCP](https://www.rfc-editor.org/rfc/rfc9700.html).

## Baseline confirmada no repositório

### O que já está sólido

- `AuthFlow` secret-free existe no Core com revisão, CAS, expiração, replay e
  persistência em Memory, SQLite e PostgreSQL.
- a migration v9 contém `auth_flows` sem senha, OTP, assertion, provider token
  ou bearer;
- usuários são únicos por `(realm_id, normalized_email)` e identidades
  federadas usam o subject durável dentro do realm;
- linking federado exige prova explícita da conta existente em vez de confiar
  somente em email coincidente;
- password, email OTP, TOTP/recovery, passkeys, sessões opacas e federation já
  possuem casos de uso especializados;
- o BFF mantém access/refresh tokens e estados sensíveis fora do JavaScript;
- o registry declara oito providers e há adapters concretos para Google,
  Microsoft consumers/tenant, GitHub, Apple e LinkedIn;
- a UI atual oferece login e segundo fator como Web Components com wrapper
  React.

### Lacunas que bloqueiam um produto de nível Clerk

#### P0 — split-brain de fluxo

O binding Node já expõe `start`, `get`, `advance` e `cancel`; BFF e browser
expõem início, leitura e cancelamento com cookie próprio. O `PendingFlowStore`
paralelo ainda serve os mecanismos legados. Falta unir a prova especializada,
o avanço do Flow e a sessão na mesma transação. Até essa migração terminar,
o snapshot público do Flow é apenas estado de apresentação e nunca autoriza.

#### P0 — conclusão ainda não é atômica de ponta a ponta

Avançar um Flow e criar usuário/identidade/sessão/outbox precisam ser uma única
transação lógica. Se forem duas mutações independentes, uma falha entre elas
pode produzir sessão sem Flow concluído ou Flow concluído sem sessão.

#### P0 — evidência de email é pouco expressiva

`VerifiedFederatedClaims` ainda usa `email_verified: bool`. O adapter OIDC
agora restringe cadastro automático Google a Gmail com issuer canônico e trata
o `email` Microsoft como hint. Workspace sem `hd` validado segue por verificação
local. Ainda falta o modelo explícito que represente:

- email apenas informado pelo provider;
- email cuja posse o provider afirmou em algum momento;
- email para o qual o provider continua sendo autoridade;
- email verificado diretamente pelo SDK;
- email mutável usado somente como hint de interface.

Google alerta que um email externo a Gmail/Workspace pode continuar com
`email_verified=true` mesmo após a posse do endereço mudar. Microsoft declara
`email` e `preferred_username` mutáveis e inadequados como identificador. O
boolean atual não causa auto-link — o projeto já exige proof —, mas ainda pode
classificar cadastro e endereço local com assurance maior que a evidência real.

#### P0 — capabilities anunciadas não são necessariamente efetivas

O catálogo descreve o que o provider suporta, mas algumas capacidades, como
refresh, revocation, logout e security events, ainda não são executadas pelo
adapter. A interface pública deve separar capacidade do protocolo, capacidade
implementada pelo adapter e capacidade habilitada na configuração.

#### P1 — UX completa ainda não existe

Ainda faltam `SignUp`, `UserButton`, `UserProfile`, `SecuritySettings`, sessões,
devices, linked identities e um Account Portal. A UI não deve crescer com
branching próprio; ela deve renderizar o snapshot do Flow.

#### P1 — custo nativo e módulos grandes precisam de orçamento

No build presente no workspace:

- browser: 5.094 bytes gzip;
- UI shell: 1.449 bytes gzip;
- login lazy chunk: 9.008 bytes gzip;
- CSS: 691 bytes gzip;
- BFF principal: 10.398 bytes gzip;
- Node native: 13,53 MB raw / 5,20 MB gzip;
- OAuth native: 5,15 MB raw / 2,11 MB gzip.

Os números são uma baseline, não uma autorização para micro-otimização. Toda
mudança de performance deve ser medida isoladamente e revertida se ficar dentro
do ruído.

## Arquitetura do próximo corte

### Um módulo profundo para autenticação

O host deve aprender uma interface pequena:

- `flows.start(intent, context)`;
- `flows.get(flowId)`;
- `flows.submit(flowId, expectedRevision, action)`;
- `flows.cancel(flowId, expectedRevision)`.

`action` é uma union discriminada validada no boundary. Password, OTP, WebAuthn
e callbacks OAuth são usados somente em memória durante a tentativa e nunca
entram no snapshot persistido do Flow.

No BFF, um cookie `HttpOnly` liga o browser ao `flowId`. O browser recebe apenas
uma projeção pública: intent, estado, revisão, step atual, estratégias
permitidas, tasks e timestamps. Ele nunca recebe link token, ceremony state,
PKCE verifier, nonce, access token ou refresh token.

### Identity Resolver único

Criar o módulo `IdentityResolver` no Core, usado por senha, OTP e federation.
Ele deve decidir somente um destes resultados:

- `ExistingIdentity(userId)`;
- `ProofRequired(candidateUserId, proofKinds)`;
- `ProfileCompletionRequired(fields)`;
- `RegistrationAllowed`;
- `Rejected(policyReason)`.

O módulo recebe fatos normalizados e policy; não recebe HTTP, UI ou adapter de
provider. A persistência resolve corridas com constraints e transação. Depois
de conflito de unicidade, o caso de uso relê a identidade vencedora e retorna o
mesmo resultado lógico, em vez de tentar criar outro usuário.

### Modelo de evidência de email

Substituir o boolean interno por um tipo extensível, por exemplo:

- `Unavailable`;
- `UnverifiedHint`;
- `ProviderVerified`;
- `ProviderAuthoritative`;
- `LocallyVerified`.

O tipo deve guardar provenance e instante da evidência sem transformar email em
identificador federado. O identificador continua sendo `(realm, issuer,
subject)`. Adapters projetam claims para esse tipo:

- Google Gmail ou Workspace com `hd` válido pode ser authoritative para o
  endereço retornado;
- Google com domínio externo permanece provider-verified, não authoritative;
- Microsoft `email` e `preferred_username` são hints; `iss + sub` identifica a
  conta e `oid + tid` pode ser metadata imutável para correlação controlada;
- GitHub só usa o email primário confirmado como provider-verified;
- ausência de evidência suficiente leva a completar perfil + OTP local.

### Policy explícita de linking

Oferecer três policies, com a primeira como default:

1. `ExplicitProof` — sempre prova fresca da conta existente;
2. `AuthoritativeEmail` — opt-in, somente quando ambos os lados têm evidência
   forte e a policy do realm permite;
3. `Disabled` — identities desconhecidas nunca são ligadas automaticamente.

Merge destrutivo de contas não faz parte do callback de login. Ele deve ser um
fluxo administrativo separado, reversível quando possível, com preview,
step-up, auditoria e idempotência.

## Fase 1 — estabilizar o contrato de Flow

### Etapas

1. escrever schemas públicos de `FlowSnapshot`, `FlowAction`, `FlowTask` e
   `FlowError` antes dos bindings;
2. definir error codes estáveis sem mensagens sensíveis;
3. incluir `Idempotency-Key` com scope de realm, operação e digest do payload;
4. definir estado de sessão `pending_tasks`, incapaz de acessar recursos comuns;
5. adicionar retenção e limpeza de flows expirados sem apagar evidência de
   auditoria necessária;
6. documentar compatibilidade e depreciação do `PendingFlowStore` do BFF.

### Gate

- schema snapshot contém zero secrets;
- actions inválidas falham antes de chamar mecanismos;
- mesma idempotency key + mesmo payload retorna o mesmo resultado;
- mesma key + payload diferente retorna conflito;
- não existe estado público impossível ou dependente da ordem do adapter.

## Fase 2 — primeiro vertical slice atômico

### Etapas

1. expor Flow no binding Node com tipos N-API fechados e validação fail-closed;
2. ligar Node ao BFF sem remover imediatamente o contrato legado;
3. expor snapshot e submit no browser client;
4. migrar `password -> MFA opcional -> sessão` para o Flow;
5. criar um único comando transacional por adapter que avance o Flow e grave
   sessão, auditoria e outbox;
6. suportar retry depois de timeout sem criar segunda sessão;
7. adicionar contratos compartilhados em Memory, SQLite e PostgreSQL.

### Gate

- exatamente um de N submits concorrentes conclui a revisão;
- timeout depois do commit pode ser repetido com resultado estável;
- sessão só fica ativa quando o Flow estiver completo e sem tasks pendentes;
- Node, BFF, browser e OpenAPI projetam os mesmos enums e error codes.

## Fase 3 — migrar todos os mecanismos para o mesmo Flow

### Etapas

1. email OTP sign-in/sign-up;
2. passkey login e cadastro;
3. federation login, registration e linking;
4. password recovery;
5. TOTP, recovery code e trusted device;
6. reauthenticate e step-up por assurance/freshness;
7. remover branching de domínio da UI;
8. aposentar o `PendingFlowStore` somente após paridade e migration guide.

### Gate

- nenhum mecanismo cria usuário ou sessão fora do coordenador transacional;
- refresh de página retoma todos os mecanismos;
- troca de aba/browser não permite roubar Flow;
- replay, downgrade de MFA e conclusão fora de ordem possuem testes de abuso.

## Fase 4 — identidade canônica e antirreplicação

### Etapas

1. introduzir `EmailEvidence` e migrar claims sem quebra silenciosa;
2. implementar `IdentityResolver` e `AccountLinkPolicy`;
3. manter constraints para email local e subject federado em todos os adapters;
4. adicionar ledger idempotente para callbacks e comandos de criação;
5. resolver conflito de unicidade relendo o vencedor;
6. criar testes de corrida entre password, OTP, Google e Microsoft para o mesmo
   email;
7. implementar list/revoke/relink de identities com proteção contra remover o
   último método de acesso;
8. desenhar merge de conta separado, sem incluí-lo no login comum.

### Matriz obrigatória de comportamento

- subject conhecido: autentica sempre o mesmo user;
- subject novo + email igual: exige policy/proof, nunca cria duplicata;
- callback repetido: retorna o resultado original;
- dois callbacks simultâneos do mesmo subject: uma identidade e um usuário;
- password e OAuth simultâneos: uma pessoa canônica ou proof pendente;
- email não authoritative: completa perfil/OTP, sem auto-link;
- identidade revogada: não renasce silenciosamente.

### Gate

- property tests geram interleavings e não encontram dois owners para o mesmo
  subject;
- constraints são equivalentes em SQLite e PostgreSQL;
- logs e eventos não revelam se um email já existe;
- linking exige proof fresca e assurance configurada.

## Fase 5 — Google first-party

### Modo padrão: redirect OIDC

1. Authorization Code + PKCE S256, state e nonce por transação;
2. redirect URI com comparação exata;
3. validação de assinatura, `iss`, `aud`, `exp`, nonce e `at_hash` quando
   presente;
4. `sub` como subject durável;
5. scopes mínimos `openid email profile` e nenhum scope de API por default.

### Enhancement: Google Identity Services/FedCM

1. módulo separado e lazy, ativado explicitamente pelo host;
2. botão renderizado pela biblioteca oficial do Google — não imitar o botão com
   CSS próprio;
3. One Tap e auto-select independentes, opt-in e respeitando consentimento;
4. double-submit exato de `g_csrf_token` no endpoint server-side;
5. validação server-side do ID token e projeção para o mesmo
   `VerifiedFederatedClaims`/`EmailEvidence`;
6. fallback para redirect OIDC quando FedCM/GIS não estiver disponível;
7. nenhuma chamada a Google antes da interação, salvo opt-in explícito do host;
8. suporte opcional a revogação de consentimento e security events somente
   quando implementados de ponta a ponta.

### Gate

- GIS e redirect produzem a mesma identidade `(issuer, sub)`;
- token GIS nunca vira sessão sem validar CSRF e token no servidor;
- domínio externo do Google não recebe assurance de email authoritative;
- testes cobrem aud de outro client, issuer errado, expiração, replay e cookie
  CSRF ausente/diferente.

## Fase 6 — Microsoft first-party

### Perfis explícitos

1. `consumers` para contas pessoais, incluindo Outlook/Hotmail;
2. `organizations` para qualquer tenant corporativo;
3. `tenant` para um tenant específico;
4. `common` somente como opt-in que aceita ambos e aplica policy após o token.

### Etapas

1. Authorization Code + PKCE para todos os perfis;
2. validar `aud`, nonce, assinatura, `iss` e `tid` de forma coerente com o
   endpoint escolhido;
3. usar allowlist de tenant quando a aplicação não for verdadeiramente aberta;
4. guardar `oid` e `tid` como atributos imutáveis opcionais, nunca email/UPN
   como identity key;
5. tratar `email` e `preferred_username` somente como hint até verificação
   local/policy;
6. implementar logout/revocation somente quando o descriptor efetivo afirmar
   suporte;
7. testar personal tenant, guest B2B, multi-tenant, issuer substitution e
   usuário com o mesmo email em tenants diferentes.

### Gate

- contas em tenants diferentes nunca colidem por email ou `oid` isolado;
- `common` não aceita tenant fora da policy;
- Outlook/Hotmail funciona via `consumers` sem regra especial baseada no
  domínio do email;
- scopes e capacidades efetivas aparecem no diagnóstico/CLI.

## Fase 7 — experiência pronta e Account Center

### Componentes

1. `SignIn` e `SignUp` orientados pelo Flow;
2. `UserButton` e menu de conta;
3. `UserProfile`;
4. `SecuritySettings` para senha, passkeys, MFA e recovery;
5. sessões/devices com revoke individual e revoke-all;
6. linked identities com link/revoke seguro;
7. Account Portal opcional sob domínio do cliente.

### Design e acessibilidade

- preset `forge` vermelho/preto permanece como identidade visual;
- tipografia distinta é opt-in e host-provided; nenhuma fonte entra no bundle;
- animações usam principalmente opacity/transform, duração curta e nunca
  bloqueiam input;
- `prefers-reduced-motion`, forced colors, RTL, teclado, screen reader e zoom
  de 200% são gates;
- botão Google preserva branding oficial dentro da composição;
- erros mantêm layout estável e não permitem enumeração de conta.

### Distribuição leve

- exports por fluxo: `ui/sign-in`, `ui/sign-up`, `ui/account`,
  `ui/organizations` e wrappers separados;
- custom elements só são registrados pelo entry importado;
- provider UI, locale e telas de conta usam dynamic import;
- wrappers React/Vue/Svelte/Solid não reimplementam estado;
- um entry `ui/all` pode existir por conveniência, mas não é o quickstart
  recomendado.

### Gate

- WCAG 2.2 AA e testes reais de teclado;
- login básico funciona sem animação e em conexão lenta;
- host pode substituir qualquer tela pelo modo headless;
- visual regression cobre tema claro, escuro, forge e alto contraste.

## Fase 8 — performance, distribuição e operação

### Budgets iniciais de bundle

- browser core: até 6 kB gzip;
- UI por fluxo inicial: até 12 kB gzip incluindo o shell compartilhado;
- CSS do preset: até 3 kB gzip;
- BFF framework-neutral: até 15 kB gzip;
- zero fonte obrigatória;
- zero SDK de provider no entry padrão;
- pacotes nativos não podem crescer mais de 10% sem relatório `cargo-bloat` e
  ganho funcional justificado.

### Medições server-side

1. separar tempo criptográfico intencional, banco e overhead do SDK;
2. registrar p50/p95/p99 para inspect, refresh, authorize, Flow submit e
   callbacks;
3. definir budget de queries por operação e falhar CI em N+1;
4. medir cold start e load do N-API por plataforma;
5. executar burst, soak, corrida e cancelamento;
6. manter `docs/PERFORMANCE.md` com tentativas mantidas e revertidas.

### Supply chain e release

1. prebuilds por plataforma em pacotes opcionais;
2. tarball allowlist, sem source maps, DB de teste ou secrets;
3. install scripts mínimos e verificáveis;
4. SBOM, checksums, provenance e assinatura;
5. `npm pack --dry-run` e instalação limpa Node 22/24 em CI;
6. CLI `doctor` para redirect, cookie, clock, migrations, provider e keys.

### Gate

- todo ganho de performance supera variância e mantém testes verdes;
- browser/UI continuam dentro dos budgets;
- operação não cresce em queries conforme providers/factors aumentam;
- packages instalam sem compilar Rust na máquina do usuário.

## Fase 9 — Organizations, tasks e vantagem de produto

Esta fase começa somente quando o fluxo pessoal e Account Center estiverem
estáveis.

1. `Organization`, `Membership`, invitations e domains como domínio separado;
2. active organization por sessão/aba, sempre revalidada no servidor;
3. `choose_organization`, `accept_terms`, `verify_email` e
   `enroll_second_factor` como Flow Tasks;
4. troca de organização com rotação/atualização atômica de contexto;
5. roles e permissions versionadas sobre o IAM existente;
6. Organization Switcher/Profile sobre a mesma UI headless;
7. webhooks/outbox idempotentes para lifecycle;
8. Enterprise OIDC/SAML/SCIM somente após isolamento tenant comprovado.

O objetivo não é copiar o estado global de uma aba. Cada aba pode possuir
contexto ativo próprio, mas toda autorização crítica resolve membership e
policy no servidor.

## Contrato de capabilities de provider

Substituir uma capability única por três projeções:

- `protocolCapabilities`: o que o provider documenta;
- `adapterCapabilities`: o que esta versão do adapter implementa e testa;
- `effectiveCapabilities`: interseção com configuração, scopes e policy do
  realm.

Somente `effectiveCapabilities` pode orientar UI e execução. O descriptor deve
ter versão, issuer policy, response modes, scopes mínimos, auth method do token
endpoint, logout, revocation, security events e requisitos especiais.

## Ordem recomendada de PRs

1. ADR e schemas públicos do Flow;
2. Node Flow binding + declarations;
3. BFF bridge + cookie binding + OpenAPI;
4. browser Flow client;
5. password/MFA atomic vertical slice;
6. idempotency ledger e retry-after-commit;
7. email OTP no Flow;
8. passkeys no Flow;
9. federation/linking no Flow;
10. `EmailEvidence` + migrations compatíveis;
11. `IdentityResolver` + race contract suite;
12. capabilities efetivas e provider diagnostics;
13. Google GIS/FedCM opcional;
14. Microsoft organizations/common + tenant policy;
15. `SignIn`/`SignUp` por Flow;
16. Account Center headless + UI;
17. budgets, native packaging e clean-install matrix;
18. auditoria completa antes de iniciar Organizations.

Cada PR deve possuir um único motivo verificável, contract tests no seam público
e atualização simultânea de types/OpenAPI/docs. Otimizações sem diferença acima
do ruído são revertidas.

## Release train sugerido

- `0.8.0-alpha.1`: Flow público em Node/BFF/browser e password+MFA atômico;
- `0.8.0-alpha.2`: OTP, passkey e federation no mesmo Flow;
- `0.8.0-beta.1`: Identity Resolver, antirreplicação e Google/Microsoft
  first-party;
- `0.9.0-beta.1`: Account Center, components completos e Organizations;
- `1.0.0-rc.1`: enterprise, conformance, supply chain e auditoria externa;
- `1.0.0`: somente após freeze de interface e evidência de segurança/performance.

## Métricas de produto para realmente comparar com Clerk

O projeto só deve afirmar “igual ou melhor” em dimensões medidas:

- tempo de instalação limpa até primeiro login funcional;
- quantidade de configuração obrigatória por provider;
- taxa de sucesso e abandono por step, sem PII nos eventos;
- p95/p99 e queries por operação;
- bytes gzip por fluxo;
- número de secrets/tokens acessíveis ao JavaScript, que deve permanecer zero;
- taxa de duplicação em testes concorrentes, que deve permanecer zero;
- tempo para revogar sessão/identity/membership em todas as instâncias;
- cobertura de conformance, browsers e providers reais;
- achados de auditoria por severidade e tempo de correção.

## Referências normativas e de produto

- OAuth 2.0 Security Best Current Practice, RFC 9700:
  <https://www.rfc-editor.org/rfc/rfc9700.html>
- Google Identity Services — offerings/FedCM:
  <https://developers.google.com/identity/gsi/web/guides/offerings>
- Google — verificar ID token no servidor:
  <https://developers.google.com/identity/gsi/web/guides/verify-google-id-token>
- Google — botão oficial:
  <https://developers.google.com/identity/gsi/web/guides/display-button>
- Microsoft — authorization code + PKCE:
  <https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow>
- Microsoft — claims de ID token:
  <https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference>
- Microsoft — OIDC:
  <https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc>
- Clerk — Account Portal:
  <https://clerk.com/docs/guides/account-portal/overview>
- Clerk — session tasks:
  <https://clerk.com/docs/guides/configure/session-tasks>
- Clerk — Organizations:
  <https://clerk.com/docs/guides/organizations/overview>
- Clerk — account linking:
  <https://clerk.com/docs/guides/configure/auth-strategies/social-connections/account-linking>

## Fora de escopo e decisões rejeitadas

- auto-link irrestrito por email;
- usar email, UPN ou username como subject;
- implicit flow ou bearer persistido em `localStorage`;
- botão Google falso/custom que viole o contrato GIS;
- esconder JavaScript como controle de segurança;
- criptografia própria;
- microserviços internos antes de existirem dois adapters reais para o seam;
- reimplementar invariantes em cada linguagem;
- adicionar providers antes de corrigir Flow, evidência e idempotência;
- prometer superioridade, AAL ou certificação sem medição/conformance.
