#!/usr/bin/env node
// Type-checks the packed npm packages the way a strict ESM consumer sees them:
// `"module": "nodenext"`, `"moduleResolution": "nodenext"` and
// `"skipLibCheck": false`. The script builds the TypeScript packages, packs
// them with the native bindings' declarations, installs the tarballs into a
// throwaway app and runs `tsc` on a file that imports every entry point in
// each `exports` map. It also assigns `document.createElement('<tag>')` to the
// matching class for every `@sdk-auth/ui` element, so the
// `HTMLElementTagNameMap` augmentation must reach the consumer. Before that, it
// fails if a shipped .d.ts names a package that is not in the package's own
// dependencies or peerDependencies (strict installers such as pnpm would not
// resolve it), Node built-ins aside.
//
//   node scripts/check-consumer-types.mjs          check, then delete the app
//   node scripts/check-consumer-types.mjs --keep   keep the app and print its path
//
// The install needs the npm registry for the packages' own dependencies
// (`lit`, `@lit/react`) and the `@types` versions the packages develop with,
// all pinned to the versions in the root package-lock.json.
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { isBuiltin } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const keep = process.argv.includes('--keep')
const built = ['@sdk-auth/bff', '@sdk-auth/browser', '@sdk-auth/ui']
// Their index.d.ts is committed; packing needs no build (and no binary).
const native = ['@sdk-auth/node', '@sdk-auth/oauth-node']

const manifest = (dir) => JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))

// npm is a .cmd shim on Windows, so it runs through the shell; quote paths.
function run(command, cwd) {
  const result = spawnSync(command, { cwd, shell: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  if (result.status !== 0) {
    process.stdout.write(result.stdout)
    process.stderr.write(result.stderr)
    throw new Error(`failed (${result.status}): ${command}`)
  }
  return result.stdout
}

const app = mkdtempSync(join(tmpdir(), 'sdk-auth-consumer-types-'))
try {
  // The repo .npmrc sets ignore-scripts, so `npm pack` would not run prepack.
  for (const name of built) run(`npm run build --workspace ${name}`, root)
  const tarballs = join(app, 'tarballs')
  mkdirSync(tarballs)
  const workspaces = [...built, ...native].map((name) => `--workspace ${name}`).join(' ')
  const packed = JSON.parse(
    run(`npm pack --ignore-scripts --json --pack-destination "${tarballs}" ${workspaces}`, root),
  )

  // The third-party packages the consumer installs (`@types/*`, `lit`,
  // `@lit/react` and everything they pull in) are pinned to the exact versions
  // the root package-lock.json resolved, so a newly published release cannot
  // change the result of this check.
  const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages
  const pinned = new Map()
  const pin = (name) => {
    if (pinned.has(name)) return
    const entry = lock[`node_modules/${name}`]
    if (!entry) throw new Error(`package-lock.json does not resolve ${name}`)
    // Only a registry release: no git, tarball, file or URL spec, and a checksum.
    const registry = typeof entry.resolved === 'string' && entry.resolved.startsWith('https://registry.npmjs.org/')
    if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u.test(entry.version ?? '') || !registry || !entry.integrity) {
      throw new Error(`package-lock.json entry for ${name} is not a pinned npm registry release with an integrity hash`)
    }
    pinned.set(name, entry.version)
    for (const dep of Object.keys({ ...entry.dependencies, ...entry.peerDependencies })) pin(dep)
  }
  const thirdParty = ['@types/node', '@types/react', 'lit', '@lit/react']
  for (const name of thirdParty) pin(name)
  const dependencies = Object.fromEntries(packed.map((p) => [p.name, `file:tarballs/${p.filename}`]))
  for (const name of thirdParty) dependencies[name] = pinned.get(name)
  const overrides = Object.fromEntries([...pinned].filter(([name]) => !thirdParty.includes(name)))
  writeFileSync(
    join(app, 'package.json'),
    `${JSON.stringify({ name: 'consumer-types', private: true, type: 'module', dependencies, overrides }, null, 2)}\n`,
  )
  run('npm install --ignore-scripts --no-audit --no-fund --no-package-lock', app)

  // Every package a shipped .d.ts names must be one the package declares.
  const undeclared = []
  for (const { name } of packed) {
    const dir = join(app, 'node_modules', ...name.split('/'))
    const pkg = manifest(dir)
    const declared = new Set([name, ...Object.keys({ ...pkg.dependencies, ...pkg.peerDependencies })])
    const declarations = readdirSync(dir, { recursive: true }).filter(
      (file) => file.endsWith('.d.ts') && !file.split(/[\\/]/).includes('node_modules'),
    )
    for (const file of declarations) {
      // JSDoc examples are not imports.
      const text = readFileSync(join(dir, file), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')
      const specifiers = text.matchAll(
        /(?:\bfrom\s*|\bimport\s*\(\s*|^\s*import\s+|\/\/\/\s*<reference\s+types=)['"]([^'"]+)['"]/gm,
      )
      for (const [, specifier] of specifiers) {
        if (specifier.startsWith('.') || isBuiltin(specifier) || specifier === 'node') continue
        const parts = specifier.split('/')
        const dependency = specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0]
        if (!declared.has(dependency)) {
          undeclared.push(`${name}/${file.replaceAll('\\', '/')} imports ${dependency}`)
        }
      }
    }
  }
  if (undeclared.length > 0) {
    throw new Error(
      `declarations import packages missing from dependencies/peerDependencies:\n  ${[...new Set(undeclared)].join('\n  ')}`,
    )
  }

  // One namespace import per entry point that declares types.
  const imports = []
  const entryText = []
  for (const { name } of packed) {
    const dir = join(app, 'node_modules', ...name.split('/'))
    const pkg = manifest(dir)
    const entries = pkg.exports
      ? Object.entries(pkg.exports).filter(([, target]) => typeof target === 'object' && target.types)
      : [['.', { types: pkg.types }]].filter(([, target]) => target.types)
    if (entries.length === 0) throw new Error(`${name} declares no typed entry point`)
    for (const [subpath, { types }] of entries) {
      const local = `entry${imports.length}`
      imports.push({ local, specifier: name + subpath.slice(1) })
      entryText.push({ local, text: readFileSync(join(dir, types), 'utf8') })
    }
  }

  // Every element `@sdk-auth/ui` registers at run time must reach the
  // consumer's HTMLElementTagNameMap as a class some entry point exports.
  const uiDist = join(app, 'node_modules', '@sdk-auth', 'ui', 'dist')
  const defined = new Set()
  const tags = new Map()
  for (const file of readdirSync(uiDist).filter((file) => /\.(?:js|d\.ts)$/.test(file))) {
    const text = readFileSync(join(uiDist, file), 'utf8')
    if (file.endsWith('.js')) {
      for (const [, tag] of text.matchAll(/customElements\.define\(\s*['"]([a-z][a-z0-9-]*)['"]/g)) defined.add(tag)
    } else if (file.endsWith('.d.ts')) {
      for (const [, body] of text.matchAll(/interface HTMLElementTagNameMap\s*\{([^}]*)\}/g)) {
        for (const [, tag, cls] of body.matchAll(/['"]([a-z][a-z0-9-]*)['"]\s*:\s*(\w+)/g)) tags.set(tag, cls)
      }
    }
  }
  if (defined.size === 0) throw new Error('@sdk-auth/ui defines no custom elements')
  const untyped = [...defined].filter((tag) => !tags.has(tag))
  if (untyped.length > 0) {
    throw new Error(`@sdk-auth/ui defines ${untyped.map((tag) => `<${tag}>`).join(', ')} without an HTMLElementTagNameMap entry`)
  }
  const elements = [...tags].map(([tag, cls], index) => {
    const owner = entryText.find(({ text }) => new RegExp(`export \\{[^}]*\\b${cls}\\b[^}]*\\} from`).test(text))
    if (!owner) throw new Error(`<${tag}> is a ${cls}, which no @sdk-auth/ui entry point exports`)
    return `const element${index}: InstanceType<typeof ${owner.local}.${cls}> = document.createElement('${tag}')`
  })

  const source = [
    ...imports.map(({ local, specifier }) => `import * as ${local} from '${specifier}'`),
    '',
    `export const entries = [${imports.map(({ local }) => local).join(', ')}]`,
    // The documented composition: the native OIDC provider feeds the BFF adapter as generated.
    "import type { NodeOidcProvider } from '@sdk-auth/oauth-node'",
    "import { createNativeOAuthAdapter } from '@sdk-auth/bff/node'",
    'export const nativeAdapter = (provider: NodeOidcProvider) =>',
    "  createNativeOAuthAdapter({ providerId: 'google', issuer: 'https://accounts.google.com', redirectUri: 'https://app.example/cb', provider })",
    ...elements.map((line) => `export ${line}`),
    '',
  ].join('\n')
  writeFileSync(join(app, 'consumer.ts'), source)
  writeFileSync(
    join(app, 'tsconfig.json'),
    `${JSON.stringify(
      {
        compilerOptions: {
          target: 'ES2022',
          module: 'nodenext',
          moduleResolution: 'nodenext',
          lib: ['ES2022', 'DOM', 'DOM.Iterable'],
          // TypeScript 6+ no longer loads every @types package by default; a
          // Node app lists "node", which `@sdk-auth/bff/adapters` (node:http) needs.
          types: ['node'],
          strict: true,
          skipLibCheck: false,
          noEmit: true,
        },
        files: ['consumer.ts'],
      },
      null,
      2,
    )}\n`,
  )

  const tsc = spawnSync(process.execPath, [join(root, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', app], {
    cwd: app,
    encoding: 'utf8',
  })
  process.stdout.write(tsc.stdout)
  process.stderr.write(tsc.stderr)
  if (tsc.status !== 0) {
    console.error(`consumer type check failed; rerun with --keep to inspect the app`)
    process.exitCode = 1
  } else {
    console.log(
      `${imports.length} entry points from ${packed.length} packages and ${tags.size} ui elements type-check under nodenext with skipLibCheck off`,
    )
  }
} finally {
  if (keep) console.log(`consumer app kept at ${app}`)
  else rmSync(app, { recursive: true, force: true })
}
