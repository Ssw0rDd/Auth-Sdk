# Política de segurança

## Como relatar uma vulnerabilidade

Relate em particular pelo formulário de Security Advisories do GitHub:
<https://github.com/Ssw0rDd/Auth-Sdk/security/advisories/new>.

**Não abra issue, pull request ou discussão pública** para vulnerabilidades.

Inclua, quando souber:

- componente afetado (crate, pacote npm, imagem do servidor ou documento) e versão;
- impacto e pré-condições;
- passos mínimos e seguros para reproduzir.

Não inclua credenciais, dados pessoais nem tokens reais. Use dados de teste.

### Prazos

Estas são metas do mantenedor, não garantias nem SLA:

- confirmar o recebimento em até 5 dias úteis;
- dar uma avaliação inicial (aceito, fora de escopo ou precisa de mais dados) em até 15 dias úteis.

Quando a correção estiver pronta, combinamos com quem relatou a divulgação
coordenada por meio do próprio advisory. O projeto não mantém programa de
recompensas.

## Versões suportadas

| Versão | Suportada |
|--------|-----------|
| 0.9.x  | Sim |
| 0.8.x e anteriores | Não |

As séries 0.8 e 0.9 ainda não foram publicadas em npm nem em crates.io (os
crates seguem com `publish = false`). Pacotes e crates são alphas de
workspace; leia o [README](README.md) antes de usar em produção.

## Escopo

Dentro do escopo:

- os crates Rust deste repositório (`sdk-auth` e os demais `sdk-auth-*`);
- os pacotes npm (`@sdk-auth/bff`, `@sdk-auth/browser`, `@sdk-auth/ui` e os
  bindings Node);
- o binário e a imagem Docker do `sdk-auth-server`, incluindo o
  `examples/server`;
- documentação, exemplos e configuração padrão que levem a um uso inseguro.

Fora do escopo:

- serviços de terceiros (provedores OAuth/OIDC, PostgreSQL, Redis, GitHub,
  registries);
- negação de serviço por volume de tráfego; limites de taxa globais e WAF são
  responsabilidade do host (veja abaixo);
- achados que exigem um host, uma conta de administrador do host ou o banco de
  dados já comprometidos;
- versões não suportadas;
- relatórios sem impacto demonstrável na segurança (por exemplo, saída de
  scanner sem prova de exploração).

## Controles da 0.9

Detalhes e provas estão em [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
(seção 0.9); o que muda na atualização, em
[docs/MIGRATION-0.9.md](docs/MIGRATION-0.9.md).

- A fila de hash Argon2 tem espera limitada. Fila cheia responde `503` com
  `Retry-After: 1`, igual para conta existente e inexistente, e não conta
  como tentativa falha.
- O JWKS do OIDC se renova sozinho, com cache limitado e sem seguir redirect.
- Logout com access token vencido revoga a sessão.
- O piso `SDK_AUTH_SESSION_ISSUED_AFTER` também recusa dispositivos
  confiáveis anteriores a ele.
- COOP, Permissions-Policy e HSTS são iguais no BFF TS e no servidor Rust.
- O servidor não sobe sem a chave de network-hash, salvo numa origem `http`
  de loopback de desenvolvimento.
- O BFF recusa stores em memória em produção e marca `guardUnavailable`
  quando um guard não roda.
- Um passo de Flow num nó com relógio atrasado vira `503`
  retentável (tolerância de 2 s).
- O PostgreSQL só aceita texto puro quando a conexão discada é loopback TCP:
  sem socket Unix, com todo `host`/`hostaddr` e o `PGHOSTADDR` em loopback,
  e com o endereço julgado fixado. O `sdk-auth-migrate` segue a mesma regra.
- A URL do PostgreSQL só aceita os parâmetros que o sqlx lê, e nenhum valor
  vai para log ou mensagem.
- O SDK monta o transporte do Redis, e a URL não consegue desligar a
  verificação de certificado. A query da URL só aceita `protocol`.
- Uma linha malformada do pgpass recusa a configuração (`MISCONFIGURED`), em
  vez de ir, com a senha, para o log do sqlx.
- Refresh e validação de acesso trocam por agora um `last_seen_at` mais de
  2 s no futuro, então um nó adiantado não estica a inatividade.
- Os loaders nativos não tentam pacotes de plataforma não publicados
  (dependency confusion), e os pacotes nativos declaram `exports`: só a raiz
  (o loader) e o `package.json` são importáveis.
- O binário da imagem leva a própria lista de dependências (`cargo
  auditable`). O CI varre a imagem com Trivy, que falha em HIGH ou CRITICAL
  com correção e em segredo, e gera SBOMs dela.
- O `cargo audit` está limpo, salvo as duas exceções do `deny.toml`.

## Controles do 0.8

O detalhamento e os riscos residuais estão em
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md); os critérios de liberação, em
[docs/QUALITY_GATES.md](docs/QUALITY_GATES.md).

- Login por senha usa três chaves de limite: conta + rede e rede com bloqueio
  duro, e conta com atraso progressivo. Quem só conhece o e-mail não tranca o
  dono que entra de outra rede.
- Falhas de segundo fator contam por conta entre desafios; pedidos de
  verificação e de reset têm limite por endereço, com resposta igual para conta
  existente e inexistente. Contas novas por rede também têm limite.
- Nenhuma sessão é criada antes da conclusão da segunda prova.
- O estado do BFF em produção é selado com AES-256-GCM (BFF TypeScript) ou
  XChaCha20-Poly1305 (servidor Rust); as chaves de armazenamento usam HMAC ou
  BLAKE3 com chave, então quem lê o Redis não obtém cookie nem token.
- O servidor Rust (`sdk-auth-axum`, `sdk-auth-server`) e o BFF TypeScript
  passam pela mesma suíte de conformidade HTTP (`security/conformance`), que
  cobre CSRF, `Origin`, corpos inválidos, enumeração de contas e links de uso
  único.
- O refresh roda sob lease por sessão, para que requisições concorrentes não
  sejam tratadas como reuso de token.
- Contas desabilitadas são recusadas em sessão, access token e refresh.
- Webhooks seguem o formato Standard Webhooks, assinados com HMAC-SHA256; a
  entrega só aceita `https` e recusa endereços internos (proteção contra SSRF).
- O piso `session_issued_after`, mantido fora do banco, recusa sessões criadas
  antes do instante configurado, o que fecha a janela de um restore de dump
  reativar sessões revogadas.
- A imagem do `sdk-auth-server` roda sem privilégios, sobre distroless, com
  imagens base fixadas por digest; o log de acesso nunca registra query,
  cabeçalho, cookie, endereço ou corpo.
- Cadeia de suprimentos: `deny.toml` é a única lista de exceções de advisories,
  o CI usa `--locked`, `npm ci --ignore-scripts` e ferramentas com versão fixa,
  e há fuzzing semanal dos quatro alvos.

Controles herdados das versões anteriores:

- Identidade federada usa issuer HTTPS exato mais subject; e-mail não faz
  auto-link e constraints transacionais evitam usuário duplicado.
- OAuth/OIDC usa Authorization Code, PKCE S256, state, nonce, callback por
  provider e validação de assinatura/issuer/audience/expiração.
- O browser é token-blind; bearers SDK/OAuth e challenges ficam no BFF.
- Mutações BFF exigem Origin exata, CSRF e cookies `__Host-` seguros.
- Builds browser não publicam source maps; nenhuma segurança depende de esconder
  código entregue ao cliente.
- `unsafe` proibido no código próprio, exceto o gerado pela fronteira N-API.
- Senhas protegidas por Argon2id e salts aleatórios.
- Tokens opacos com 256 bits; somente digests persistidos.
- Refresh token de uso único com revogação da família em caso de reuse.
- Erros públicos não expõem storage, stacktrace ou existência de conta.
- Toda identidade é isolada por `RealmId`.
- Seeds TOTP são selados com XChaCha20-Poly1305 e AAD contextual.
- TOTP, recovery codes e trusted devices possuem proteção contra replay.
- RBAC usa permissões exatas e deny-by-default; wildcard e herança não existem.
- API keys têm 256 bits, são persistidas por digest, limitadas por scopes,
  expiram, rotacionam e podem ser revogadas.
- Role e status do principal são reavaliados em toda autorização.
- O control plane exige sessão humana, senha atual, MFA fresco e permissão;
  API keys não podem administrar IAM.
- Mutação e revalidação do ator são atômicas nos adapters oficiais.
- Passkeys exigem user verification, RP ID estável e allow-list de origem exata.
- Estado WebAuthn permanece server-side e cerimônias são expiradas e single-use.
- Counter positivo anômalo revoga a passkey e nunca cria sessão.
- Email é usado somente para ownership/recovery; não existe login por magic link.
- PostgreSQL exige TLS `verify-full` fora de loopback, pool limitado e timeouts.
- Redis usa TLS fora de loopback, subjects keyed-BLAKE3 e falha fechado.
- Outbox distribuído exige claim válido, lease ativo e consumidor idempotente.
- Schema parcial e migração SQLite→PostgreSQL interrompida bloqueiam startup.

## Responsabilidade do host

O host deve aplicar TLS, cookies seguros, CSRF, origem confiável do endereço IP,
política de retenção, autorização por recurso contra IDOR, redaction de logs e
entrega segura dos eventos de email.
Todos os nós que compartilham um store devem rodar NTP (ou chrony): a
biblioteca tolera até 2 s de diferença entre os relógios de dois nós, e
acima disso passos de Flow falham com `503` (ver `docs/THREAT_MODEL.md`).
Aponte `NAPI_RS_NATIVE_LIBRARY_PATH` só para um binário que você mesmo
compilou: o loader carrega o que estiver ali, sem conferir.
O keyring do vault deve vir de secret manager/HSM, nunca do banco ou repositório.
O mesmo vale para o keyring dos stores BFF; KV e chave devem ter domínios de
acesso separados.
Mantenha chaves antigas até concluir e verificar o rewrap.
Mantenha OpenSSL e `webauthn-rs` atualizados; somente a versão upstream mais
recente suportada deve permanecer em produção.
