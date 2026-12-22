## What and why

<!-- What does this change, and why? Link the issue if there is one. -->

## Checklist

- [ ] No secrets, tokens, real emails or personal data in code, logs, tests or fixtures
- [ ] Tests added or updated for the change
- [ ] `docs/THREAT_MODEL.md` updated if security behavior changed
- [ ] `docs/MIGRATION-*.md` and `CHANGELOG.md` updated if behavior or APIs changed
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` passes
- [ ] `cargo test` passes
- [ ] npm checks pass (`npm run bff:test`, `npm run browser:test`, `npm run ui:test`, plus `bff:check` / `ui:check` when TypeScript changed)

Security vulnerabilities do not belong in a pull request. Report them privately:
https://github.com/Ssw0rDd/Auth-Sdk/security/advisories/new
