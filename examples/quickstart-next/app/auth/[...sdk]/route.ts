import { nextRouteHandlers } from '@sdk-auth/bff/adapters'
import { createSdkAuthFromEnv } from '@sdk-auth/bff/env'

export const runtime = 'nodejs' // the native binding does not run on the edge

// Reads .env. Development only: a real app emails this link, and never logs a token.
// Without `fetchClientAddress` the lock after failures covers the whole account: in
// production pass what the platform reports, e.g. request.headers.get('x-real-ip').
const auth = createSdkAuthFromEnv(process.env, {
  migrate: true,
  deliverVerification: async ({ email, token }) => console.log(`verify ${email}: http://localhost:4402/#verify=${token}`),
})
const routes = nextRouteHandlers(async (request) => (await auth).handler(request))
export const { GET, POST } = routes
