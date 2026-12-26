// Writes THIRD-PARTY-NOTICES.md: what the released program contains of others, and under which licenses.
//   pnpm --dir web install --frozen-lockfile && node deploy/notices.mjs
import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'

const ROOT = join(import.meta.dirname, '..')
const TARGETS = ['x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu']
const LICENSE = /^(licen[sc]es?|copying|copyright|notice|unlicense)([-._].*)?$/i
const CODE = /\.(rs|c|h|js|mjs|cjs|ts|json|py|go|toml|ya?ml|html)$/i

const run = (command, ...args) =>
  execFileSync(command, args, { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 30, stdio: ['ignore', 'pipe', 'inherit'] })
const byText = (a, b) => (a < b ? -1 : a > b ? 1 : 0)

/** Also those of C code that a crate brings along in a directory of its own. */
function licenseFiles(directory) {
  const entries = readdirSync(directory, { withFileTypes: true }).sort((a, b) => byText(a.name, b.name))
  return entries.flatMap((entry) => {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) return ['node_modules', 'target', 'test', 'tests'].includes(entry.name) ? [] : licenseFiles(path)
    return entry.isFile() && LICENSE.test(entry.name) && !CODE.test(entry.name) ? [path] : []
  })
}

/** The crates that the program is made of. `cargo metadata` alone would add those that only tests turn on. */
function crates() {
  const platforms = TARGETS.flatMap((target) => ['--filter-platform', target])
  const { packages } = JSON.parse(run('cargo', 'metadata', '--format-version', '1', '--locked', ...platforms))
  const trees = TARGETS.map((target) =>
    run('cargo', 'tree', '--locked', '--package', 'mailculvert', '--edges', 'normal', '--prefix', 'none', '--format', '{p}', '--target', target))
  const used = new Set(trees.join('').split('\n').map((line) => line.split(' ').slice(0, 2).join(' ')))
  return packages.filter((it) => it.source !== null && used.has(`${it.name} v${it.version}`)).map((it) => ({
    name: it.name, version: it.version, license: it.license ?? `see ${it.license_file}`,
    source: `https://crates.io/crates/${it.name}/${it.version}`, directory: join(it.manifest_path, '..'),
  }))
}

/** What the dashboard is built from. A package for one system or processor is a tool of the build. */
function modules() {
  const found = Object.values(JSON.parse(run('pnpm', '--dir', 'web', 'licenses', 'list', '--prod', '--json'))).flat()
  return found.flatMap((it) => it.paths).flatMap((directory) => {
    const it = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8'))
    if (it.os || it.cpu) return []
    const license = typeof it.license === 'string' ? it.license : (it.license?.type ?? 'see its text')
    return [{ name: it.name, version: it.version, license, source: `https://www.npmjs.com/package/${it.name}/v/${it.version}`, directory }]
  })
}

function table(packages) {
  const rows = packages.map((it) => `| [${it.name}](${it.source}) | ${it.version} | ${it.license} | ${it.has ? 'yes' : 'none'} |`)
  return ['| Package | Version | License | Text in the package |', '|---|---|---|---|', ...rows].join('\n')
}

const texts = new Map()
function collect(packages) {
  const once = new Map(packages.map((it) => [`${it.name} ${it.version}`, it]))
  const sorted = [...once].sort((a, b) => byText(a[0], b[0]))
  return sorted.map(([label, it]) => {
    if (!existsSync(it.directory)) throw new Error(`the source of ${label} is missing`)
    const files = licenseFiles(it.directory)
    for (const file of files) {
      const text = readFileSync(file, 'utf8').replaceAll('\r\n', '\n').replace(/[ \t\f]+$/gm, '').trim()
      const users = texts.get(text) ?? []
      texts.set(text, [...users, `${label} (\`${relative(it.directory, file)}\`)`])
    }
    return { ...it, has: files.length > 0 }
  })
}

const [rust, web] = [collect(crates()), collect(modules())]
const copyleft = [...rust, ...web].filter((it) => it.license.includes('MPL-2.0'))
const parts = [...texts].map(([text, users]) => {
  const fence = '`'.repeat(Math.max(3, ...[...text.matchAll(/`+/g)].map(([run]) => run.length + 1)))
  return `### ${users.length === 1 ? users[0] : `${users.length} packages`}\n\n${users.length === 1 ? '' : `${users.join(', ')}\n\n`}${fence}text\n${text}\n${fence}\n`
})
writeFileSync(join(ROOT, 'THIRD-PARTY-NOTICES.md'), `# Third-party notices

Mailculvert is licensed under Apache-2.0, see \`LICENSE\`. The program contains the packages below, which are the work of others. \`deploy/notices.mjs\` writes this file from the lock files; do not edit it.

The program also contains the standard library of Rust (MIT or Apache-2.0, https://github.com/rust-lang/rust). The container image is based on Debian, whose notices are in the image under \`/usr/share/doc\`.

## Mozilla Public License 2.0

These packages are used without any change. Their source code is available at these addresses under the terms of the MPL-2.0 (https://mozilla.org/MPL/2.0/):

${copyleft.map((it) => `- ${it.name} ${it.version}: ${it.source}`).join('\n')}

## Rust crates

${table(rust)}

## Packages of the dashboard

Some of them only take part in the build.

${table(web)}

## License texts

As they are in the packages. A text that several packages have in common is here once.

${parts.join('\n')}`)
