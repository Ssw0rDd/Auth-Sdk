# SDK-Auth

<p align="center">
  <a href="README.md">English</a> · <strong>Português (Brasil)</strong>
</p>

<p align="center">
  <img src="docs/assets/banner.svg" alt="SDK-Auth — core de auth modular em Rust, BFF token-blind, WebAuthn, OAuth, MFA, RBAC" width="960" />
</p>

<p align="center">
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="Licença" /></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-MSRV%201.94+-orange?logo=rust" alt="Rust MSRV" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/node-%3E%3D22-brightgreen?logo=node.js" alt="Node.js" /></a>
  <img src="https://img.shields.io/badge/status-0.11.0--alpha-red" alt="Status alpha" />
</p>

SDK de autenticação modular e **headless**: um **Core em Rust** com adapters para Memory, SQLite, PostgreSQL, Redis, OAuth/OIDC, WebAuthn, Node.js (N-API) e WebAssembly, servido ao browser por um **backend token-blind** (o servidor Rust ou um BFF em TypeScript). Você monta a sua própria página de login, com o pequeno cliente `@sdk-auth/browser` ou com `fetch` puro; as telas prontas (`@sdk-auth/ui`) são um extra opcional.

Linha atual: `0.11.0`, a mesma versão para todo crate e pacote npm (ainda não publicados). Os crates seguem com `publish = false` até revisão independente da API e da segurança. Os pacotes TypeScript são alphas de workspace e **ainda não** estão aprovados para uso crítico em produção.

## Escolha seu caminho

Escolha um **backend** e depois monte a **página de login** do seu jeito.

| Backend: se você quer... | Use | Comece por |
|---|---|---|
| Um servidor pronto, em Docker, sem escrever Rust | `sdk-auth-server` | [`crates/sdk-auth-server/README.md`](crates/sdk-auth-server/README.md), [`examples/server`](examples/server/README.md) |
| Um BFF em Node/TypeScript | `@sdk-auth/bff` + `@sdk-auth/node` | [Integração Node + TypeScript](docs/integrations/node-typescript.md) |
| Autenticação como biblioteca num app Rust, com extractor axum | crate `sdk-auth` (e `sdk-auth-axum`) | [`crates/sdk-auth/README.md`](crates/sdk-auth/README.md), [`crates/sdk-auth-axum/README.md`](crates/sdk-auth-axum/README.md) |
| Outra linguagem (Python, Go, Java...) | servidor ou BFF como sidecar atrás do seu proxy | [Outras linguagens](docs/integrations/other-languages.md) |

| Front-end: se você quer... | Use | Comece por |
|---|---|---|
| A sua própria página de login, em qualquer framework | `@sdk-auth/browser`, ou `fetch` puro | **[Sua própria página de login](docs/guides/your-own-login-page.md)** (em inglês) |
| Telas prontas (extra opcional) | `@sdk-auth/ui` | [Telas prontas](#telas-prontas-opcional) |

Todo backend serve o mesmo contrato de navegador
([`bff.yaml`](docs/openapi/bff.yaml)), então a página que você escreve não muda
quando você troca o BFF Node pelo servidor Rust.

## Por que SDK-Auth

- **Regras de auth no Rust** — roots de composição finos; adapters de storage com contrato comum.
- **Browser sem bearers do SDK** — access/refresh, OAuth, MFA e cerimônia de passkey ficam no servidor, atrás de BFF same-origin.
- **Defaults rígidos** — tokens opacos, Argon2id, isolamento por realm, RBAC exato, rate limit fail-closed, vault MFA criptografado, BFF de produção com AES-256-GCM.

## Arquitetura

```mermaid
flowchart LR
  Page["Sua página de login"] -->|"@sdk-auth/browser ou fetch"| Browser["Browser"]
  UI["@sdk-auth/ui (opcional)"] -.-> Page
  Browser -->|same-origin| BFF["@sdk-auth/bff"]
  Browser -->|"same-origin, mesmo contrato"| Server["sdk-auth-server / sdk-auth-axum (Rust)"]
  BFF --> Node["Binding N-API"]
  Node --> Core["sdk-auth-core"]
  Server --> Core
  Core --> Store["SQLite / Postgres / Memory"]
  Core --> Redis["Redis rate limit"]
  Core --> OAuth["Adapters OAuth"]
  Core --> WebAuthn["Adapter WebAuthn"]
```

Detalhes: [Arquitetura](docs/ARCHITECTURE.md) · [Modelo de ameaças](docs/THREAT_MODEL.md) · [OpenAPI do BFF](docs/openapi/bff.yaml)

## Recursos

| Área | Destaques |
|------|-----------|
| Identidade | Registro, verificação de e-mail, login/logout, reset de senha, realms |
| Sessões | Access opaco + refresh com rotação, remember-me, detecção de replay |
| MFA | TOTP (RFC 6238), recovery codes, dispositivos confiáveis, vault selado |
| Passkeys | WebAuthn com UV, cerimônia server-side, origens exatas |
| Federação | Google, GitHub, Microsoft (pessoal / Entra) com PKCE S256 |
| AuthZ | RBAC exato, API keys com scopes, contas de serviço, bootstrap IAM |
| Escala | PostgreSQL multi-instância, Redis rate limit, outbox com lease |
| Frontend | cliente headless `@sdk-auth/browser` (ou `fetch` puro); telas opcionais `@sdk-auth/ui` (Web Components / React) |

## Início rápido

**Pré-requisitos:**

- **Node.js 22 ou mais novo.** O `.nvmrc` fixa o 22 (`nvm use`), e a CI roda o 24. O npm 11.16.0 vem do `packageManager` do `package.json`.
- **Rust pelo rustup.** O `rust-toolchain.toml` fixa o 1.97.1, e o rustup o instala no primeiro comando `cargo`. A MSRV é 1.94.
- **OpenSSL: não é preciso para os passos de Rust abaixo, mas é preciso para o backend Node.** O build padrão do `@sdk-auth/node` (o do backend da sua própria página de login) e os passkeys ligam o OpenSSL 3. Dê a eles os arquivos de desenvolvimento, ou compile com `--no-default-features` para um backend sem passkeys, ou compile o OpenSSL junto com Perl e um compilador C (`--features vendored-openssl`). No Windows, veja o [Troubleshooting](docs/TROUBLESHOOTING.md#building-with-openssl-and-perl-on-windows).

```bash
git clone https://github.com/Ssw0rDd/Auth-Sdk.git
cd Auth-Sdk
cp .env.example .env       # preencha localmente — nunca faça commit do .env
cargo test                 # membros portáteis do workspace padrão
npm ci --ignore-scripts    # versões exatas do package-lock.json, como na CI
npm run bff:test && npm run browser:test && npm run ui:test
```

Guia completo: **[Getting started](docs/GETTING_STARTED.md)** · variáveis: **[Configuration](docs/CONFIGURATION.md)** · dia a dia: **[Local development](docs/LOCAL_DEVELOPMENT.md)**

### Adicionar ao seu app Rust (escolha os logins por feature)

```toml
[dependencies]
sdk-auth = { git = "https://github.com/Ssw0rDd/Auth-Sdk", default-features = false,
             features = ["postgres", "google", "github", "email-otp", "tokio"] }
```

```rust,ignore
use sdk_auth::prelude::*;
use sdk_auth::{keys, storage};

let auth = AuthKit::builder()
    .vault_key(keys::vault_key_from_env()?)          // SDK_AUTH_VAULT_KEY_B64
    .store(storage::postgres(database_url).await?)
    .google(client_id, client_secret, "https://app.example.com/auth/oauth/google/callback")
    .build()
    .await?;
auth.methods(); // o que a tela de login pode oferecer
```

Features: `email-otp`, `passkey` (OpenSSL), `oauth`, `google`, `microsoft`,
`github`, `apple`, `linkedin`, `social`, `memory`, `sqlite`, `postgres`,
`redis`, `tokio`, `portable-full`, `full`. Senha, logout, sessões,
recuperação, TOTP e IAM vêm sempre. Detalhes em
[`crates/sdk-auth/README.md`](crates/sdk-auth/README.md).

### Compose manual mínimo em Rust (memória)

```rust
use std::sync::Arc;
use sdk_auth_core::{AuthConfig, SdkAuth};
use sdk_auth_crypto::{
    Argon2PasswordEngine, OsTokenGenerator, SoftwareCryptoProvider, VaultKey, XChaCha20Vault,
};
use sdk_auth_memory::MemoryAuthStore;
use sdk_auth_types::SecretBytes;

fn build(key_material: Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
    let vault = XChaCha20Vault::new(
        "auth-v1",
        vec![VaultKey::new("auth-v1", SecretBytes::new(key_material))?],
    )?;
    let crypto = SoftwareCryptoProvider::new(
        Arc::new(Argon2PasswordEngine::recommended()?),
        Arc::new(OsTokenGenerator),
        Arc::new(vault),
    );
    let sdk = SdkAuth::builder()
        .store(Arc::new(MemoryAuthStore::new()))
        .crypto_provider(Arc::new(crypto))
        .auth_config(AuthConfig::default())
        .build()?;
    // Guarde `sdk` e compartilhe com seus handlers.
    let _ = sdk;
    Ok(())
}
```

Forneça uma **chave de vault de 32 bytes gerida pelo host**. Nunca grave essa chave no banco.

### Sua própria página de login (headless)

```ts
import { BrowserAuthClient, isBrowserAuthError } from '@sdk-auth/browser'

const auth = new BrowserAuthClient() // same-origin, `${location.origin}/auth`
try {
  const outcome = await auth.password({ email, password })
  if (outcome.status === 'second_factor_required') showCodeForm(outcome.methods)
  else location.assign('/app')
} catch (error) {
  if (isBrowserAuthError(error, 'password_rejected')) show(error.reason) // too_short, too_common, ...
}
```

Cadastro, verificação de e-mail, segundo fator, passkeys, reset de senha,
logout, todos os erros e formulários acessíveis, escritos duas vezes (com
`@sdk-auth/browser` e com `fetch` puro): **[Sua própria página de
login](docs/guides/your-own-login-page.md)** (em inglês).

Em produção, use `@sdk-auth/bff/stores` (`createEncryptedBffStores`) sobre um KV distribuído e atômico. Stores em memória são só para testes/processo único.

### Telas prontas (opcional)

Você não precisa delas: [a sua própria página de login](docs/guides/your-own-login-page.md) é o caminho principal. O `@sdk-auth/ui` é um extra opcional, que recebe manutenção e correções de segurança, sem recursos novos.

```ts
import { BrowserAuthClient } from '@sdk-auth/browser'
import { connectAuthChallenge, connectAuthLogin } from '@sdk-auth/ui'
import '@sdk-auth/ui'
import '@sdk-auth/ui/theme.css'

const client = new BrowserAuthClient()
const login = document.querySelector('sdk-auth-login')
if (login) {
  login.showPasskey = true
  connectAuthLogin(login, client, {
    onAuthenticated: () => location.assign('/account'),
    onSecondFactorRequired: ({ methods }) => {
      const challenge = document.querySelector('sdk-auth-challenge')
      if (challenge) challenge.methods = methods
    },
  })
}
```

```html
<sdk-auth-login show-passkey>
  <a slot="forgot-password" href="/recover">Esqueci a senha</a>
  <a slot="register" href="/register">Criar conta</a>
</sdk-auth-login>
<sdk-auth-challenge></sdk-auth-challenge>
```

## Documentação

| Guia | Descrição |
|------|-----------|
| [Sua própria página de login](docs/guides/your-own-login-page.md) | Cadastro, login, segundo fator, passkey, reset e erros, com `@sdk-auth/browser` ou `fetch` puro (em inglês) |
| [Getting started](docs/GETTING_STARTED.md) | Pré-requisitos, clone, primeiro build |
| [Configuration](docs/CONFIGURATION.md) | `.env.example`, chaves vault/BFF, OAuth, cookies |
| [Local development](docs/LOCAL_DEVELOPMENT.md) | Scripts npm, testes, Postgres/Redis, pentest |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Binding nativo e builds com OpenSSL, cookies em http, 403/404/429/503, guardas de inicialização (em inglês) |
| [Contributing](CONTRIBUTING.md) | Quality gates e expectativas de PR |
| [Integração Node + TypeScript](docs/integrations/node-typescript.md) | Stack recomendada |
| [Browser + React](docs/integrations/browser-react.md) | Wiring do frontend |
| [Outras linguagens](docs/integrations/other-languages.md) | Host sidecar / proxy |
| [Migração 0.8 → 0.9](docs/MIGRATION-0.9.md) | Quebras do endurecimento: fila do Argon2, cabeçalhos, guardas do servidor e do BFF |
| [Migração 0.7 → 0.8](docs/MIGRATION-0.8.md) | Quebras de segurança e desempenho, esquema v14 |
| [Migração 0.6 → 0.7](docs/MIGRATION-0.7.md) | Schema e operações |
| [Arquitetura e auditorias](docs/) | ADR, threat model, audits por versão |
| [Política de segurança](SECURITY.md) | Relato de vulnerabilidades |
| [Roadmap](ROADMAP.md) | Linha de releases |
| [Changelog](CHANGELOG.md) | Mudanças publicadas |

## Notas de segurança

- Tokens e API keys são segredos; não aparecem em `Debug`.
- Apps web: TLS, cookies `HttpOnly` + `Secure` + `SameSite`, CSRF nas mutações do BFF.
- O host responde por CORS, CSP, proxies confiáveis, rate limit global, e-mail, backup, SIEM e autorização por recurso (anti-IDOR).
- `CLIENT_SECRET` OAuth e chaves vault/BFF são **somente servidor** — nunca `VITE_*` nem bundle do cliente.

Relate vulnerabilidades de forma privada — veja [SECURITY.md](SECURITY.md). Não abra issue pública para falhas de segurança.

## Licença

Código próprio: **MIT OU Apache-2.0**, à sua escolha. O adapter WebAuthn usa dependência MPL-2.0; consulte [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
