import { defineConfig } from 'vitest/config'

export default defineConfig({
  build: {
    lib: {
      entry: {
        index: 'src/index.ts',
        node: 'src/node.ts',
        stores: 'src/stores.ts',
        adapters: 'src/adapters.ts',
        env: 'src/env.ts',
        keyring: 'src/keyring.ts',
      },
      formats: ['es'],
    },
    rollupOptions: {
      external: [/^node:/u],
      output: { entryFileNames: '[name].js' },
    },
    sourcemap: false,
  },
  test: {
    environment: 'node',
  },
})
