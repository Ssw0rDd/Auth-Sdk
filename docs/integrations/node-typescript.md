# Integração Node.js + TypeScript

Esta é a composição recomendada para 0.7: Rust cuida das regras e persistência,
o binding N-API faz somente tradução, o BFF possui cookies/CSRF e TypeScript
conecta o framework HTTP e a UI.

Variáveis de ambiente: copie [`.env.example`](../../.env.example) e leia
[CONFIGURATION.md](../CONFIGURATION.md). Setup geral:
[GETTING_STARTED.md](../GETTING_STARTED.md).

> Os pacotes nativos continuam privados durante o alpha. Use o workspace ou
> prebuilds verificados; não publique um binário local como release oficial.

```ts
import { NodeAuthService, migrateSqlite } from '@sdk-auth/node'
import { NodeOidcProvider } from '@sdk-auth/oauth-node'
import { createAuthBff, networkHash } from '@sdk-auth/bff'
import {
  createNativeOAuthAdapter,
  createNodeAuthBackend,
  createNodeEmailOtpBackend,
  createNodePasskeyBackend,
  createNodeRegistrationBackend,
} from '@sdk-auth/bff/node'
import {
  createEncryptedBffStores,
  createRedisAtomicBlobStore,
} from '@sdk-auth/bff/stores'

const origin = 'https://app.example.com'
const callback = `${origin}/auth/oauth/google/callback`
const realmId = '018f47a2-97e5-7b68-a8f4-58c33d3a6f10'

migrateSqlite('./auth.db')
const native = new NodeAuthService({
  sqlitePath: './auth.db',
  activeKeyId: 'mfa-2026-08',
  vaultKeys: [{ keyId: 'mfa-2026-08', material: mfaKeyFromSecretManager }],
  emailOtp: {
    mode: 'sign_in_or_sign_up',
    pepper: emailOtpPepperFromSecretManager,
  },
  webauthnRealms: [{
    realmId,
    rpId: 'app.example.com',
    rpName: 'Example',
    origins: [origin],
  }],
})

const googleNative = await NodeOidcProvider.google(
  process.env.GOOGLE_CLIENT_ID!,
  process.env.GOOGLE_CLIENT_SECRET!,
  callback,
)
const google = createNativeOAuthAdapter({
  providerId: 'google',
  issuer: 'https://accounts.google.com',
  redirectUri: callback,
  provider: googleNative,
})

const blobs = createRedisAtomicBlobStore(redisClient)
const stores = createEncryptedBffStores({
  blobs,
  prefix: 'production-main',
  activeKeyId: 'bff-2026-08',
  keys: { 'bff-2026-08': bffKeyFromSecretManager },
  // Chave HMAC separada, de 32 bytes, que não rotaciona com `keys`: o Redis
  // guarda HMAC(indexKey, id) em vez do valor do cookie.
  indexKey: bffIndexKeyFromSecretManager,
})

export const authFetch = createAuthBff({
  publicOrigin: origin,
  providers: { google },
  backend: createNodeAuthBackend({ realmId, service: native }),
  // Rede e user-agent de cada login. Sem isto o bloqueio por senha vale para
  // a conta inteira. `clientAddress` vem da sua lista de proxies confiáveis.
  device: async (request) => ({
    networkHash: await networkHash(clientAddress(request), networkKeyFromSecretManager),
    userAgent: request.headers.get('user-agent')?.slice(0, 512) || undefined,
  }),
  emailOtp: createNodeEmailOtpBackend({
    realmId,
    service: native,
    // A entrega roda em segundo plano: a resposta não espera o SMTP.
    deliverEmailOtp: async ({ email, code, expiresAt }) => {
      await mailQueue.enqueueEmailOtp(email, code, expiresAt)
    },
    onDeliveryError: (error, { kind }) => privateLog.error({ kind, error }),
  }),
  passkeys: createNodePasskeyBackend({ realmId, service: native }),
  registration: createNodeRegistrationBackend({
    realmId,
    service: native,
    deliverVerification: async ({ email, token, expiresAt }) => {
      // Host-owned: send email/SMS. Never log or return `token` to the browser.
      await mailer.sendVerification(email, token, expiresAt)
    },
  }),
  ...stores,
  postLoginPath: '/account',
  linkRequiredPath: '/login?flow=link',
  registrationRequiredPath: '/register?flow=federated',
})
```

Com `registration` configurado o browser chama:

- `POST /auth/register` via `BrowserAuthClient.register({ email, password })`
- `POST /auth/email/verify` via `BrowserAuthClient.verifyEmail({ token })`


O adapter do framework deve construir `Request` com a origem pública já
validada e devolver todos os headers `Set-Cookie`. Não confie diretamente em
`X-Forwarded-*`; configure uma lista de proxies confiáveis. Google, Microsoft e
GitHub exigem callback exatamente igual à configurada no provider.

Nunca logue options, retornos nativos, body de senha/MFA ou conteúdo dos stores.
`mfaKeyFromSecretManager`, `bffKeyFromSecretManager` e
`emailOtpPepperFromSecretManager` devem ser segredos independentes e não podem
morar no SQLite/Redis.

Para Apple, crie `NodeOidcProvider.apple(...)` com um client-secret JWT atual e
passe `responseMode: 'form_post'` ao `createNativeOAuthAdapter`. Para Hotmail,
use `NodeOidcProvider.microsoftConsumers(...)`; para Entra corporativo, fixe o
tenant com `microsoftTenant(...)` em vez de inferir autoridade pelo e-mail.

## Adaptadores de framework (`@sdk-auth/bff/adapters`)

O BFF é um handler Fetch, `(Request) => Promise<Response>`. Next.js (App
Router), Hono, Bun, Deno e Cloudflare usam esse formato direto. Para Express,
Fastify e `node:http`, use `toNodeHandler`:

```ts
import { CLIENT_ADDRESS_HEADER, honoHandler, nextRouteHandlers, toNodeHandler } from '@sdk-auth/bff/adapters'

// Express: monte antes de express.json(). Um corpo já lido é recusado.
app.use('/auth', toNodeHandler(authFetch, { publicOrigin: origin }))

// Fastify
fastify.all('/auth/*', (request, reply) => {
  reply.hijack()
  return toNodeHandler(authFetch, { publicOrigin: origin })(request.raw, reply.raw)
})

// Next.js: app/auth/[...sdk]/route.ts
export const runtime = 'nodejs'
export const { GET, POST } = nextRouteHandlers(authFetch)

// Hono
app.all('/auth/*', honoHandler(authFetch))
```

Proteções do `toNodeHandler`:

- **URL.** Sai do `publicOrigin` e do caminho, nunca do header `Host`. Alvo em
  forma absoluta (`GET http://outro/...`) recebe 400.
- **Corpo.** O limite padrão é 1 MiB; acima disso a resposta é 413.
- **Cookies.** Todos os `Set-Cookie` são devolvidos.
- **Endereço do cliente.** Vai no header `x-sdk-auth-client-address`
  (`CLIENT_ADDRESS_HEADER`). O valor vem do par TCP, ou da função
  `clientAddress(req)` quando o app está atrás de um proxy confiável. O adaptador
  descarta antes qualquer valor que o cliente tenha mandado com esse nome, então
  o hook `device` pode confiar nele:

  ```ts
  device: async (request) => ({
    networkHash: await networkHash(request.headers.get(CLIENT_ADDRESS_HEADER) ?? 'unknown', networkKey),
    userAgent: request.headers.get('user-agent')?.slice(0, 512) || undefined,
  }),
  ```

  Nos adaptadores Fetch nativos (Next, Hono), o endereço vem da plataforma, por
  exemplo `x-forwarded-for` reescrito pelo proxy da Vercel ou da Cloudflare.
  Nunca use um valor que o cliente possa escrever.

## Password + MFA em AuthFlow (alpha, somente servidor)

O binding Node expõe `loginInFlow(realmId, email, password, rememberMe,
flowId, expectedRevision)` e `completeLoginInFlow(realmId, challengeToken,
proofKind, proof, trustDevice, flowId, expectedRevision)`. Ambos delegam ao
Core; não chame `advanceAuthFlow` depois deles, pois a revisão já foi avançada
na mesma transação que a sessão ou o challenge. Um token vinculado não pode ser
concluído por `completeLogin` legado.

`createNodeAuthFlowBackend({ realmId, service: native, plan })` detecta esses
dois métodos e disponibiliza `password`/`completeSecondFactor` ao BFF somente
quando ambos existem. Os endpoints legados `/password` e `/mfa/complete`
continuam disponíveis.
Não encaminhe challenge token, bearer ou proof ao JavaScript do browser.

Para hosts Node confiáveis, o binding também expõe
`loginInFlowIdempotent(request)` e `completeLoginInFlowIdempotent(request)`.
Cada operação requer uma `retryKey` aleatória, independente, de 32–256 bytes
em ASCII; gere-a e mantenha-a no servidor. Uma repetição com a mesma key e
o mesmo pedido pode recuperar o mesmo resultado enquanto o receipt e a sessão
ou challenge ainda forem válidos. Pedido alterado causa `CONFLICT`; mudança de
segurança da conta, revogação ou expiração podem causar `TOKEN_REUSED`.
`completeLoginInFlowIdempotent` não cria dispositivo confiável.

```ts
import { randomBytes } from 'node:crypto'

const retryKey = randomBytes(32).toString('base64url')
const outcome = await native.loginInFlowIdempotent({
  realmId,
  flowId,
  expectedRevision: 0,
  email,
  password,
  rememberMe: false,
  retryKey,
})
// Persistir retryKey junto ao binding servidor-side antes de tentar o submit.
// Em retry, reutilizar exatamente o mesmo objeto; não gerar outra key.
```

O BFF agora fornece `/auth/flow/password` e `/auth/flow/mfa` somente quando
`flows` expõe **ambos** os métodos idempotentes e `pendingFlows` fornece
`runAuthFlowExclusive`. Ele persiste keys, challenge e um ID de sessão estável
no store criptografado antes do commit, exige o cookie de posse, Origin/CSRF e
recupera o mesmo cookie após resposta perdida. O browser usa
`submitFlowPassword`/`submitFlowSecondFactor` e não vê `retryKey`, `flowId`
como prova de posse ou bearer.

Para `sign_in`, configure `createNodeAuthFlowBackend.plan` com o mesmo plano
inicial `[{ kind: 'verify_primary', methods: [{ kind: 'password' }] }]` para
todos os usuários. O Core conclui a sessão sem MFA ou anexa
`verify_second_factor` **depois** da senha válida, sem revelar enrollment no
snapshot inicial. Memory e SQLite passaram no contrato condicional; ainda
faltam smoke com binário Node recém-compilado e execução PostgreSQL real desse
novo branch. Portanto, mantenha o modo Flow como opt-in alpha e não anuncie
`sign_up`/`recover` no coordenador enquanto suas ações de submit continuarem
legadas. Veja [ADR 0015](../adr/0015-conditional-mfa-after-primary-proof.md).

O `runExclusive` do store é parte da segurança de refresh rotation. Não troque o
adapter Redis por um mutex em memória quando houver mais de um processo.

## PostgreSQL e encerramento gracioso

Migrações continuam sendo um job único, antes do startup das réplicas. Em cada
processo, `connectPostgres` mantém um pool limitado. `postgresPoolStatus()` expõe
somente ocupação não secreta para readiness/load gates e retorna `null` no modo
SQLite:

```ts
const pool = native.postgresPoolStatus()
if (!pool || pool.closed) throw new Error('auth_postgres_pool_unavailable')
metrics.authPoolSize.set(pool.size)
metrics.authPoolIdle.set(pool.idle)
metrics.authPoolMax.set(pool.max)
```

Não registre a configuração de conexão nem use essas métricas como substituto de
uma query funcional. No `SIGTERM`/`SIGINT`, primeiro retire a réplica do tráfego,
pare novas requisições e então aguarde todos os recursos, mesmo que um falhe:

```ts
const results = await Promise.allSettled([
  native.close(),
  redisClient.quit(),
])
const failures = results.filter((result) => result.status === 'rejected')
if (failures.length > 0) throw new AggregateError(failures, 'auth shutdown failed')
```

`close()` é idempotente. O gate de shutdown PostgreSQL deve observar
`closed === true` e `size === 0`; após o close, não reutilize a instância.

## Restore de backup e piso de sessão

Revogação de sessão vive só no banco. Restaurar um dump anterior devolve ao
estado ativo qualquer sessão revogada depois daquele ponto. Para fechar essa
janela, o processo recebe um piso fora do backup:

```ts
const native = await NodeAuthService.connectPostgres({
  databaseUrl,
  activeKeyId,
  vaultKeys,
  // Gravado pelo operador no momento do restore, fora do banco.
  sessionIssuedAfter: process.env.SDK_AUTH_SESSION_ISSUED_AFTER,
})
```

Sessão criada antes desse instante responde `SESSION_REVOKED` em
`validateAccess` e em `refresh`; um login novo depois do piso passa. Data
inválida falha no construtor com `INVALID_INPUT`. O piso não substitui a
revogação explícita.

## Identidades externas ligadas

`listFederatedIdentities(realm, accessToken)` devolve as identidades ativas da
conta da sessão. `unlinkFederatedIdentity(realm, accessToken, issuer, subject,
proof)` exige a mesma prova fresca do link e recusa com
`CONFLICT:federated identity is the last access method` quando a conta não tem
senha, passkey ativa nem outra identidade ativa. O subject revogado deixa de
autenticar; um novo link com prova, para a mesma conta, reativa a linha. No BFF,
`createNodeAccountManagementBackend` expõe os dois métodos quando o binding os
tem, e as rotas são `GET /auth/identities` e `POST /auth/identities/unlink`.

O adapter OAuth classifica o e-mail do provider em `hint`,
`provider_verified` ou `authoritative` (`emailEvidence` em
`@sdk-auth/oauth-node`). Só `authoritative` cadastra ou localiza conta para link;
Microsoft e Google fora de `gmail.com` ficam em `provider_verified` e seguem
para cadastro com verificação local.
