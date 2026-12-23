import { defineConfig } from 'vitest/config'

import { squeezeLitCss } from './squeeze-lit-css.js'

export default defineConfig({
  plugins: [squeezeLitCss],
  build: {
    cssCodeSplit: true,
    lib: {
      entry: {
        index: 'src/index.ts',
        react: 'src/react.ts',
        identities: 'src/identities.ts',
        'identities-react': 'src/identities-react.ts',
        link: 'src/link.ts',
        'link-react': 'src/link-react.ts',
        entry: 'src/entry.ts',
        'entry-react': 'src/entry-react.ts',
        login: 'src/login.ts',
        'login-react': 'src/login-react.ts',
        challenge: 'src/challenge.ts',
        'challenge-react': 'src/challenge-react.ts',
        register: 'src/register.ts',
        'register-react': 'src/register-react.ts',
        recovery: 'src/recovery.ts',
        'recovery-react': 'src/recovery-react.ts',
        account: 'src/account.ts',
        'account-react': 'src/account-react.ts',
        'account-identities': 'src/account-identities.ts',
        'account-identities-react': 'src/account-identities-react.ts',
        'account-sessions': 'src/account-sessions.ts',
        'account-sessions-react': 'src/account-sessions-react.ts',
        'account-passkeys': 'src/account-passkeys.ts',
        'account-passkeys-react': 'src/account-passkeys-react.ts',
        'account-mfa': 'src/account-mfa.ts',
        'account-mfa-react': 'src/account-mfa-react.ts',
        'account-profile': 'src/account-profile.ts',
        theme: 'src/theme.css',
      },
      formats: ['es'],
    },
    rollupOptions: {
      external: ['lit', '@lit/react', 'react'],
      output: {
        entryFileNames: '[name].js',
        assetFileNames: (assetInfo) =>
          assetInfo.names?.some((name) => name.endsWith('.css')) === true
            ? 'theme.css'
            : 'assets/[name]-[hash][extname]',
      },
    },
    sourcemap: false,
  },
  test: {
    environment: 'jsdom',
  },
})
