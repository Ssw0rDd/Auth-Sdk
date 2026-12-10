# Próximo corte do SDK-Auth 0.8 — confiança antes de amplitude

- Revisão: 2026-10-16
- Escopo: o próximo ciclo **executável**, não uma declaração de paridade com Clerk.
- Contexto: [plano 0.8](PLAN-0.8.md), [roadmap 1.0](../ROADMAP-1.0.md) e
  [pesquisa de plataformas](RESEARCH-AUTH-PLATFORMS-2026.md).

## Tese e estado verificado

Para competir em experiência, o SDK precisa fazer três coisas com uma só
implementação: funcionar sem UI própria, oferecer uma UI pronta e permitir um
portal implantável. O ganho distintivo será self-hosting, browser sem bearer e
um Core auditável — não copiar detalhes internos não documentados de outro
produto. A métrica de sucesso é um primeiro login seguro e reproduzível em uma
instalação limpa, não a contagem de providers.

O código já possui `AuthFlow` com CAS e expiração, stores Memory/SQLite/PostgreSQL,
um plano inicial `SignIn → VerifyPrimary(password)` que termina com sessão para
contas sem MFA e acrescenta `VerifySecondFactor` **após** senha válida para
contas com TOTP. O append do plano, challenge e receipt compartilham um commit
com CAS; Memory e SQLite passaram no contrato novo. Um contrato antigo passou
em PostgreSQL 18 real em 2026-10-13, mas isso **não** prova o append condicional
novo naquele adapter. Ver [ADR 0015](../adr/0015-conditional-mfa-after-primary-proof.md).

O Corte 1 avançou: `SecretVault::fingerprint` produz impressão keyed,
versionada e vinculada a contexto; os métodos alpha selam os resultados de
login por senha, challenge MFA e conclusão MFA sem dispositivo confiável e os
persistem atomicamente em Memory, SQLite e PostgreSQL (schema v12/v13). O contrato
compartilhado cobre replay com a mesma key/input, conflito com entrada
divergente, cancelamento, revogação e duas instâncias do serviço com conexões
independentes. Submits simultâneos da mesma key convergem para uma sessão.
A redação explícita de receipts vencidos agora deixa tombstone durável nos três
stores, mas o host ainda não a agenda e a remoção física depende de WAL,
vacuum e retenção de backups. `GET /flow`, cancelamento e submit exigem um
seletor secreto no `PendingFlowStore`. O BFF habilita `/flow/password` e
`/flow/mfa` somente com os dois métodos nativos idempotentes e store de binding
com exclusão mútua. Ele persiste retry keys, challenge e ID de sessão antes
do commit, recupera a mesma sessão após resposta perdida e impede que um GET
concorrente apague o binding. Testes HTTP, de store criptografado e de browser
passam localmente; faltam Redis entre processos reais, falhas de lease/failover
e smoke nativo de build final para distribuição. O smoke SQLite com binding
Node debug recém-compilado passou para o plano único nos ramos com e sem MFA,
mas o binário foi gerado antes da atualização pontual do `Cargo.lock`. Trusted
device não é suportado
nessas rotas por decisão explícita; ver
[ADR 0014](../adr/0014-idempotent-auth-flow-results.md).

Ainda coexistem o `PendingFlowStore` legado e o novo Flow. O browser submete
senha/MFA ao novo Flow, e a UI pronta oferece `mode: 'flow'` opt-in; OTP,
passkeys e OAuth ainda usam rotas especializadas legadas. `email_verified: bool` não
expressa a provenance da evidência; callbacks federados e cadastro local ainda
não compartilham um resolvedor canônico. Rust está em `0.6.0`, enquanto os
pacotes npm declaram `0.7.0-alpha.1`; alinhar a política de versão antes de
qualquer publicação. Os números históricos de bundle e latência precisam de
nova baseline no mesmo runner, não comparação com máquinas diferentes.

No gate de dependências de 2026-10-16, o lockfile passou de `chacha20 0.10.1`
(yanked) para `0.10.2`; `cargo audit --no-fetch --deny warnings --ignore
RUSTSEC-2023-0071` passou com a base local de advisories. `sdk-auth-crypto`
passou 12/12 testes e o contrato de senha/Flow passou 2/2 após a troca. A base
do audit em cache não substitui consulta atualizada em CI. A exceção de `rsa`
continua documentada em [AUDIT-0.7](../AUDIT-0.7.md), não corrigida por essa troca.

`npm pack --dry-run --ignore-scripts -w @sdk-auth/node` ainda incluiria dois
binários Windows anteriores ao código/lockfile atuais (o `.node` genérico de
15/10 e o prebuild `win32-x64-msvc` de 07/09). Portanto esse tarball local
**não pode ser tratado como release**. O job Linux de CI recompila antes de
empacotar, mas não prova a matriz de prebuilds Windows/macOS nem publicação
reproduzível. Falta gate que associe cada binário empacotado ao commit,
lockfile, plataforma e teste de consumo correspondentes.

## Ordem de entrega: seis cortes pequenos

### Corte 1 — resposta idempotente e transação completa (P0)

1. Definir em ADR a interface de `FlowAction`/`FlowResult`, a duração de retry e
   o que acontece quando a resposta de autenticação se perde **depois** do
   commit. Manter a interface pequena: `start`, `get`, `submit`, `cancel`; prova
   de password/MFA nunca passa por `advance` genérico de apresentação.
2. Criar ledger transacional por `(realm, operação, flow, idempotency key)` com
   digest autenticado do input, estado `in_progress/completed`, resultado e
   tombstone. A mesma key + mesmo input devolve o **mesmo** resultado; mesma key
   + input diferente retorna conflito. Um retry não pode criar outra sessão,
   consumir outro fator ou emitir segundo evento.
3. Como a resposta pode conter bearer para o BFF, nunca gravá-la em claro: se
   replay do mesmo token for necessário, selar um envelope com AEAD, TTL curto,
   AAD de realm/flow/operação e keyring rotacionável. Devolver apenas ao mesmo
   browser/Flow comprovado; após expirar o envelope, manter tombstone suficiente
   para impedir reexecução. Validar retenção, revogação e backup em ADR antes da
   migration. Alternativa: handshake de recuperação sem persistir bearer,
   **somente** se entregar o mesmo contrato após resposta perdida.
4. Executar o mesmo contrato em Memory, SQLite e PostgreSQL: N submits,
   cancelamento concorrente, timeout simulado imediatamente após commit,
   colisão de sessão/outbox, retry em outro processo, replay após expiração e
   restauração de backup. Cargas e falhas são injetadas na interface pública.

**Gate:** um resultado lógico, uma sessão, um consumo de prova e um evento; o
retry autorizado recupera a resposta, enquanto outro browser e payload
divergente não a recuperam. Nenhum secret aparece em logs ou coluna em claro.

### Corte 2 — expor o Flow de forma segura em Node → BFF → browser (P0)

1. Projetar os mesmos enums, erros e revisão em Rust, declarations Node,
   TypeScript e OpenAPI, com teste de paridade; validar inputs no limite externo.
2. Expor somente rotas de submit especializadas no BFF. O `advance` genérico
   continua server-only e nunca vira endpoint de autenticação.
3. Ligar Flow ao browser por cookie host-only `HttpOnly`, `Secure`, `SameSite`,
   expiração curta e CSRF/Origin policy. Confirmar vínculo ao mesmo Flow e
   revisão antes do Core; nunca confiar em `flowId` ou método só porque veio do
   corpo JSON. O cookie de GET/cancel já usa seletor secreto com binding
   server-side; estender essa posse a submit/replay antes de habilitar as rotas,
   conforme ADR 0014. O snapshot público não contém
   senha, OTP, PKCE, nonce ou bearer.
4. Publicar cliente browser com `start/get/submit/cancel` e retomada após reload.
   Em `pending_tasks`, negar recursos comuns até o passo obrigatório terminar.
5. Manter o caminho legado durante migração; só depreciar `PendingFlowStore`
   após OTP, passkeys, recovery e federation usarem o coordenador novo.

**Gate:** smoke em app instalado mostra login e MFA, reload, aba concorrente,
CSRF, replay e perda de resposta; zero tokens legíveis por JavaScript e nenhuma
sessão ativa com Flow cancelado ou task pendente.

### Corte 3 — uma identidade, não uma conta por método (P0)

1. Substituir internamente o boolean por `EmailEvidence` com fonte, instante e
   grau: hint, verificado pelo provider, authoritative e verificado localmente.
   Preservar compatibilidade de leitura durante a migration; nunca promover
   evidência antiga silenciosamente.
2. Criar um módulo profundo `IdentityResolver`: fatos normalizados + policy
   entram; sai `ExistingIdentity`, `ProofRequired`, `CompleteProfile`,
   `RegistrationAllowed` ou `Rejected`. Senha, OTP e federation usam o mesmo
   módulo. A interface inclui invariantes e erros, não HTTP nem UI.
3. Manter `User` único por `(realm, normalized_email)` quando há email local e
   `FederatedIdentity` única por `(realm, issuer, subject)`. Resolver corridas
   por constraints e transação; ao perder unicidade, reler o vencedor sem criar
   um segundo usuário. Email coincidente nunca é proof automática por default.
4. Fazer signup social sem email confiável prosseguir para perfil/OTP local,
   preservando subject verificado e Flow; não descartar callback nem cadastrar
   outra pessoa por pressão da UI. Separar merge administrativo de linking.

**Gate:** concorrência password + OTP + OAuth e dois callbacks do mesmo subject
termina em um owner canônico ou `ProofRequired`; nenhuma duplicata, takeover,
identidade órfã ou diferença de regra entre stores. Revogar/relinkar não remove
silenciosamente o último método de acesso.

### Corte 4 — Google, Microsoft e GitHub como perfis fiéis (P0)

1. Consolidar Authorization Code + PKCE S256, `state`, nonce OIDC, redirect
   exato e proteção de mix-up. Ligar o callback ao Flow e ao browser iniciador.
   Projetar `protocol`, `adapter` e `effective capabilities`; a UI só anuncia
   o que esta instalação executa.
2. **Google:** `sub` como identidade; validar token no servidor. Redirect OIDC
   é o default. GIS/FedCM/One Tap é melhoria opcional e lazy, com botão oficial,
   `g_csrf_token` double-submit e fallback. `email_verified` de domínio externo
   não dá linking automático.
3. **Microsoft:** perfis explícitos `consumers` (Outlook/Hotmail e outras contas
   pessoais), `organizations`, tenant fixo e `common` opt-in. Validar `iss`,
   `tid`, `aud`, assinatura e policy de tenant; email/UPN são hints, não IDs.
4. **GitHub:** OAuth Apps não são OIDC. Validar o callback, consultar `/user`
   para ID estável e `/user/emails` somente quando o fluxo precisar de email
   verificado; scopes mínimos. Não confundir OAuth App, GitHub App e device flow.
5. Adicionar conformance negativa: `state`/nonce trocado, code replay,
   `userinfo.sub` divergente, JWKS/issuer inesperado, tenant externo, email
   ausente/mutável, consentimento negado e dois callbacks concorrentes. Smoke
   remoto real é opt-in, com credenciais fora do repositório.

**Gate:** identidade estável em login repetido, nenhum callback cria sessão sem
Flow válido, e o diagnóstico declara com precisão o que cada provider suporta
e foi realmente testado.

### Corte 5 — UX pronta sem custo obrigatório (P1 após cortes 1–4)

1. Uma projeção headless do Flow alimenta `SignIn`, `SignUp`, MFA, recuperação
   e Account Center; a UI não implementa outra state machine. Oferecer portal
   self-hosted opcional com os mesmos endpoints e componentes, não outro auth.
2. Manter o preset vermelho/preto `forge` como opção: tipografia expressiva
   fornecida pelo host, animações curtas com `transform/opacity`, fallback sem
   animação e `prefers-reduced-motion`. O botão Google usa branding oficial.
3. Completar estados de erro, retomada, conta já existente, linking com proof,
   métodos indisponíveis e tasks pendentes. Gestão de passkeys, MFA, sessões,
   dispositivos e linked identities exige proof fresca por ação sensível.
4. Exports por fluxo e providers lazy. A11y por teclado/screen reader, mobile,
   zoom 200%, RTL, contraste forçado e WCAG 2.2 AA são critérios de aceite.
5. Quickstarts executáveis para Node/BFF e pelo menos um framework popular;
   modo headless e UI pronta devem levar ao **mesmo** resultado autenticado.

**Gate:** instalação limpa até primeiro login é cronometrada e reproduzível;
browser inicial até 6 kB gzip, UI inicial por fluxo até 12 kB gzip, CSS até
3 kB gzip e nenhuma fonte ou SDK de provider obrigatório. São budgets de
projeto a validar, não medições atuais.

Medição local de 2026-10-16 (`vite build`): browser 6,04 kB gzip, chunk de
login UI 9,03 kB gzip e CSS 0,69 kB gzip. A margem de 0,04 kB do browser
acima da meta não justifica uma refatoração sem traço de carregamento; faltam
baseline no runner de CI e dados reais de LCP/INP antes de alterar a estrutura.

### Corte 6 — desempenho, distribuição e release honesta (contínuo)

1. Medir antes/depois, no mesmo runner, bytes gzip, native size/cold start,
   Argon2, queries e p50/p95/p99 de login, refresh, inspect, Flow submit e
   callback. Separar custo criptográfico proposital do overhead evitável.
2. Corrigir apenas gargalos demonstrados; evitar cache de autorização sem
   versão/epoch e revogação. Registrar tentativas descartadas por ficarem
   dentro do ruído. Soak/burst verificam locks, memória e backpressure.
3. Alinhar versões Rust/npm/OpenAPI; distribuir prebuilds opcionais por
   plataforma, instalação sem toolchain Rust, `npm pack --dry-run`, SBOM,
   provenance, checksums e tarball allowlisted. Rodar matrix Node 22/24,
   PostgreSQL 16–18, SQLite e Redis suportado.
4. Fuzzing, pentest controlado e revisão externa cobrem Flow, parser,
   federation e recovery. Documentar riscos residuais; não prometer
   invulnerabilidade nem “criptografia ponta a ponta” onde o servidor precisa
   validar a prova. TLS e criptografia em repouso são controles distintos.
5. Publicar `doctor` para URI de redirect, cookies, origem, clock, schema,
   keyring e provider; exemplos e contratos rodam em CI.

**Gate:** nenhum alto/crítico aberto, instalação limpa, contratos de storage e
providers reais, budgets dentro da meta ou exceção justificada, API pública
congelada para o estágio de release escolhido. Não chamar alpha de produção.

## Sequência mínima de PRs

1. ADR de idempotência + schema/result contract + teste de resposta perdida.
2. Ledger transacional nos três stores + fault injection e concorrência.
3. Node/BFF/OpenAPI/browser: submit especializado, cookie e CSRF.
4. `EmailEvidence` + migration compatível + `IdentityResolver`.
5. Federation no Flow + callbacks idempotentes + race contract.
6. Conformance Google/Microsoft/GitHub e diagnostics efetivos.
7. UI headless/Account Center + quickstart e testes de acessibilidade.
8. Benchmark/packaging/security gates e beta **somente** com evidência.

Cada PR modifica o menor seam responsável, atualiza tipos/docs/testes do
contrato público e tem rollback. Nada de nova linguagem ou microserviço apenas
por prestígio: Rust mantém as invariantes; TypeScript/Node cuidam da integração
web e experiência; outras linguagens consomem sidecar/contrato gerado quando
houver demanda e conformance.

## Comparação com Clerk: metas que podem ser medidas

- Tempo de uma instalação limpa ao primeiro login, headless e UI pronta.
- Taxa de sucesso por etapa, abandono e erros sem PII.
- Bytes iniciais, p95/p99, queries, cold start e tempo de revogação.
- Repetição/corrida com zero duplicações e zero bearer em JavaScript.
- Conformance real por provider e matriz de navegador/dispositivo.
- Acessibilidade, migração dry-run e capacidade de operar self-hosted.

Somente dados reproduzíveis permitem dizer em **quais dimensões** o projeto
iguala ou supera Clerk. As fontes externas e inferências estão separadas em
[pesquisa de plataformas](RESEARCH-AUTH-PLATFORMS-2026.md).
