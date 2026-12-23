# Conformidade caixa-preta das rotas de navegador

Esta suíte fala HTTP cru com um servidor de verdade e só confere o que o
contrato `docs/openapi/bff.yaml` promete. Ela roda contra as duas
implementações:

- **`typescript`:** `createAuthBff` com `toNodeHandler`, sobre o binding
  nativo (`@sdk-auth/node`), com SQLite temporário e a gestão de conta
  completa.
- **`rust`:** o binário `sdk-auth-server`, com store em memória e entrega
  por webhook assinado.

Se uma implementação diverge da outra num ponto do contrato, o teste falha
aqui, antes de chegar a um navegador.

## O que cobre

- **CSRF:** token legível em cookie `__Host-`, `Secure`, sem `HttpOnly`, novo
  a cada pedido.
- **Capacidades honestas:** toda capacidade anunciada em `/capabilities`
  responde, e toda rota de capacidade desligada responde `404`.
- **Mutações:** 13 formas de pedido forjado respondem `403 request_rejected`
  antes de qualquer consulta:
  - sem `Origin`, `Origin` estranho, `Origin` com caminho, `Origin` com outro
    esquema ou `Origin` repetido;
  - `Sec-Fetch-Site` `cross-site` ou `same-site`;
  - sem cabeçalho CSRF, cabeçalho diferente ou repetido;
  - sem cookie CSRF ou cookie repetido;
  - token curto.
- **Corpo:** tipo de conteúdo errado, JSON malformado, array, chave
  desconhecida, flag não booleana e corpo grande demais respondem
  `400 invalid_request`.
- **Ciclo completo:** cadastro, link de verificação pela caixa de correio,
  login, leitura da sessão e logout. Confere os atributos do cookie de sessão
  e o "lembrar de mim".
- **Credenciais:** senha errada e conta inexistente respondem o mesmo `401`,
  sem cookie de sessão.
- **Enumeração:** cadastro, reenvio de verificação e pedido de reset respondem
  igual para endereço conhecido e desconhecido.
- **Links:** reset e verificação valem uma vez só.
- **Sessões da conta:**
  - sem sessão, `401 authentication_required`; query inválida, `400` antes
    de ler a sessão;
  - `/account/security` mostra o que a conta tem;
  - a lista traz as sessões ativas, com uma só marcada como atual e sem
    token;
  - cursor de sessão que acabou responde `400`, não derruba o login;
  - revogar outra sessão, as outras, a atual (este navegador sai) e todas
    (`/logout/all`).
- **Senha vazada no login (só o servidor Rust na 0.10):** o login com a
  senha certa consulta a senha depois de responder. Em `require_change`
  (padrão), a consulta que a acha encerra as sessões abertas da conta, o login
  seguinte responde `403 password_change_required` sem cookie e um link de
  redefinição chega pela caixa de correio, e a redefinição libera o login. Em
  `flag`, nenhuma sessão é encerrada e `/session` traz
  `user.passwordChangeRequired: true`. Uma senha limpa não é consultada de
  novo, nem depois de um login com senha errada.
- **Em toda resposta:** os cabeçalhos de segurança e nenhum bearer token no
  corpo.

A caixa de correio verifica a assinatura Standard Webhooks de cada entrega do
servidor Rust. Uma entrega forjada falha a suíte.

## Execução

```sh
cargo build -p sdk-auth-server
npm run build --workspace @sdk-auth/node   # ou um prebuild do binding
npx vitest run --root security/conformance
```

| Variável | Padrão |
|---|---|
| `SDK_AUTH_CONFORMANCE_TARGETS` | `typescript,rust` |
| `SDK_AUTH_CONFORMANCE_SERVER_BIN` | `target/debug/sdk-auth-server` |
| `SDK_AUTH_CONFORMANCE_NODE_BINDING` | `crates/sdk-auth-node/index.js` |

Um alvo selecionado que não sobe falha a execução, e nada é pulado em
silêncio. Tudo roda em loopback, com dados descartáveis.
