// Rust target triple → the suffix, os, cpu and libc the NAPI-RS loader
// (`index.js`) expects for a platform package such as `@sdk-auth/node-linux-x64-gnu`.
export const PLATFORMS = {
  'x86_64-pc-windows-msvc': { suffix: 'win32-x64-msvc', os: 'win32', cpu: 'x64' },
  'aarch64-pc-windows-msvc': { suffix: 'win32-arm64-msvc', os: 'win32', cpu: 'arm64' },
  'x86_64-apple-darwin': { suffix: 'darwin-x64', os: 'darwin', cpu: 'x64' },
  'aarch64-apple-darwin': { suffix: 'darwin-arm64', os: 'darwin', cpu: 'arm64' },
  'x86_64-unknown-linux-gnu': { suffix: 'linux-x64-gnu', os: 'linux', cpu: 'x64', libc: 'glibc' },
  'x86_64-unknown-linux-musl': { suffix: 'linux-x64-musl', os: 'linux', cpu: 'x64', libc: 'musl' },
  'aarch64-unknown-linux-gnu': { suffix: 'linux-arm64-gnu', os: 'linux', cpu: 'arm64', libc: 'glibc' },
  'aarch64-unknown-linux-musl': { suffix: 'linux-arm64-musl', os: 'linux', cpu: 'arm64', libc: 'musl' },
}

export function platform(target) {
  const found = PLATFORMS[target]
  if (!found) throw new Error(`unsupported target ${target}`)
  return found
}

// File name of a `cdylib` built by cargo for `target`.
export function cdylibName(crateName, target) {
  const lib = crateName.replaceAll('-', '_')
  const { os } = platform(target)
  if (os === 'win32') return `${lib}.dll`
  if (os === 'darwin') return `lib${lib}.dylib`
  return `lib${lib}.so`
}
