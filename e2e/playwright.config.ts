import { defineConfig } from '@playwright/test'

// ts and rust run the whole journey over http://localhost. ts-https runs the
// passkey test only: WebAuthn accepts https origins alone, so that host serves
// a throwaway self-signed certificate. The `headless*` projects drive the
// example page (examples/headless-login) on those same hosts, with each flavor
// of its auth file (`headless` uses @sdk-auth/browser, `headless-fetch` plain fetch).
const targets = [
  { name: 'ts', port: Number(process.env.E2E_PORT_TS ?? 4317), tls: false },
  { name: 'rust', port: Number(process.env.E2E_PORT_RUST ?? 4318), tls: false },
  { name: 'ts-https', port: Number(process.env.E2E_PORT_TS_HTTPS ?? 4319), tls: true },
] as const

// E2E_TARGETS=ts (or any comma list) narrows the run; the default runs all.
const selected = (process.env.E2E_TARGETS ?? targets.map((target) => target.name).join(',')).split(',').map((name) => name.trim())
const active = targets.filter((target) => selected.includes(target.name))

const baseOf = (target: (typeof targets)[number]) => `${target.tls ? 'https' : 'http'}://localhost:${target.port}`

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list'], ['json', { outputFile: 'test-results/report.json' }]],
  use: { browserName: 'chromium', trace: 'retain-on-failure' },
  projects: [
    ...active.map((target) => ({
      name: target.name,
      use: { baseURL: baseOf(target), ignoreHTTPSErrors: target.tls },
      ...(target.tls ? { testMatch: /(^|[\/])passkey\.spec\.ts$/ } : { testIgnore: /(headless|passkey|example-sync)/ }),
    })),
    { name: 'example-sync', testMatch: /example-sync.spec.ts$/ },
    ...active.flatMap((target) =>
      (target.tls ? ['headless'] : ['headless', 'headless-fetch']).map((page) => ({
        name: `${page}-${target.name}`,
        metadata: { path: `/${page}/` },
        testMatch: target.tls ? /headless-passkey\.spec\.ts$/ : /headless\.spec\.ts$/,
        use: { baseURL: baseOf(target), ignoreHTTPSErrors: target.tls },
      })),
    ),
  ],
  webServer: active.map((target, index) => ({
    // The first server also bundles the host page; the others wait for it.
    command: `${index === 0 ? 'node host/build.mjs && ' : ''}node host/server.mjs`,
    url: `${baseOf(target)}/`,
    ignoreHTTPSErrors: target.tls,
    reuseExistingServer: false,
    timeout: 120_000,
    env: {
      E2E_TARGET: target.name === 'rust' ? 'rust' : 'ts',
      E2E_PORT: String(target.port),
      E2E_TLS: target.tls ? '1' : '0',
    },
  })),
})
