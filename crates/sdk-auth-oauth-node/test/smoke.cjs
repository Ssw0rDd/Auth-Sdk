const assert = require('node:assert/strict')

const { NodeGitHubProvider, NodeOidcProvider } = require(
  process.env.SDK_AUTH_OAUTH_NODE_BINDING || '..',
)

const github = new NodeGitHubProvider(
  'client-id',
  'server-only-client-secret',
  'https://app.example.com/auth/oauth/github/callback',
  'sdk-auth-ci/0.7',
)
const authorization = new URL(github.authorizationUrl(
  's'.repeat(43),
  'n'.repeat(43),
  'v'.repeat(64),
))

assert.equal(authorization.protocol, 'https:')
assert.equal(authorization.searchParams.get('state'), 's'.repeat(43))
assert.equal(authorization.searchParams.has('client_secret'), false)
assert.equal(typeof NodeOidcProvider.google, 'function')
assert.equal(typeof NodeOidcProvider.microsoftConsumers, 'function')
assert.equal(typeof NodeOidcProvider.microsoftTenant, 'function')
assert.equal(typeof NodeOidcProvider.microsoftOrganizations, 'function')
assert.equal(typeof NodeOidcProvider.microsoftCommon, 'function')
