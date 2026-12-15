import { defineConfig } from '@playwright/test'

// The three quickstarts (examples/quickstart-*), each started by the spec on
// its own port: `npm run test:quickstart`. QUICKSTARTS=express narrows the run.
const all = [
  { name: 'express', port: 4400, command: ['node', 'server.mjs'] },
  { name: 'hono', port: 4401, command: ['node', 'server.mjs'] },
  { name: 'next', port: 4402, command: ['node', 'node_modules/next/dist/bin/next', 'dev', '-p', '4402'] },
]
const selected = (process.env.QUICKSTARTS ?? all.map((quickstart) => quickstart.name).join(',')).split(',')

export default defineConfig({
  testDir: './quickstart',
  workers: 1,
  retries: 0,
  timeout: 120_000, // the install happens in beforeAll, with its own longer timeout
  reporter: [['list']],
  use: { browserName: 'chromium' },
  projects: all
    .filter((quickstart) => selected.includes(quickstart.name))
    .map((quickstart) => ({
      name: quickstart.name,
      metadata: quickstart,
      use: { baseURL: `http://localhost:${quickstart.port}` },
    })),
})
