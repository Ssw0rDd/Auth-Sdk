import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    environment: 'node',
    // Targets are real servers; Argon2 makes sign-in deliberately slow.
    testTimeout: 60_000,
    hookTimeout: 120_000,
    // One target at a time keeps ports and timing predictable.
    fileParallelism: false,
  },
})
