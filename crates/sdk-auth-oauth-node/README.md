# @sdk-auth/oauth-node

Native OAuth 2.0 and OpenID Connect adapters for a trusted Node.js server:
GitHub (`NodeGitHubProvider`) and OIDC providers (`NodeOidcProvider`: Google,
Microsoft, Apple, LinkedIn, or any issuer through `custom`). They build the
authorization URL with PKCE S256, exchange the code and return verified
claims. [`@sdk-auth/bff`](https://github.com/Ssw0rDd/Auth-Sdk/tree/main/packages/bff)
uses them for federated sign-in.

**Status:** 0.8, not published to npm yet. Build it from a clone of the
repository (below). Node 22 or later.

## Build

From the repository root, with Rust installed (no OpenSSL needed):

```bash
npm ci
npm run build --workspace @sdk-auth/oauth-node
npm run test --workspace @sdk-auth/oauth-node
```

`napi build --platform` writes `sdk-auth-oauth-node.<platform>.node` next to
the `index.js` loader, which picks the binary for the running OS. To load a
binary built elsewhere, set `NAPI_RS_NATIVE_LIBRARY_PATH` to its `.node` file.

## Use

Client secrets stay on the server. Every constructor and method is typed in
[`index.d.ts`](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/crates/sdk-auth-oauth-node/index.d.ts);
the composition with the BFF is in
[docs/integrations/node-typescript.md](https://github.com/Ssw0rDd/Auth-Sdk/blob/main/docs/integrations/node-typescript.md).

## License

MIT OR Apache-2.0.
