import { dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import express from 'express'
import { createSdkAuthFromEnv } from '@sdk-auth/bff/env'

// Reads the SDK_AUTH_* variables of .env. Development only: a real app emails
// these links, and never logs a token.
const auth = await createSdkAuthFromEnv(process.env, {
  migrate: true,
  deliverVerification: ({ email, token }) => console.log(`verify ${email}: http://localhost:4400/#verify=${token}`),
})
const handle = auth.nodeHandler() // knows the client's address, unlike auth.handler

express()
  .all('/auth/*path', (req, res) => void handle(req, res))
  // The browser client, served as it is built: no bundler.
  .use('/vendor', express.static(dirname(fileURLToPath(import.meta.resolve('@sdk-auth/browser')))))
  .use(express.static('public'))
  .listen(4400, () => console.log('http://localhost:4400'))
