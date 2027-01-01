// Turns the documents of the repository into pages, so that there is one source for both.
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { posix } from 'node:path'

const repository = 'https://github.com/ghalmasshandityaaa/mailculvert'
const root = new URL('../../', import.meta.url)
const target = new URL('../src/content/docs/docs/reference/', import.meta.url)

const pages = {
  'docs/operations.md': ['operations', 'Operations', 'Reach it over HTTPS, stop, upgrade, run several gateways, change settings and find problems.'],
  'docs/backup.md': ['backup', 'Backup and keys', 'Make, check and restore backups, and keep the master keys.'],
  'docs/storage.md': ['storage', 'Storage', 'SQLite, PostgreSQL and MySQL, and moving between them while mail flows.'],
  'docs/identity.md': ['identity', 'Members and sign-in', 'Roles, invitations, passkeys, single sign-on and recovery.'],
  'docs/metrics.md': ['metrics', 'Metrics', 'What every number means and where it is kept.'],
  'docs/alerts.md': ['alerts', 'Alerts', 'Rules, incidents, maintenance windows and channels.'],
  'docs/privacy.md': ['privacy', 'Personal data', 'What is stored about people, for how long, and how to export or erase it.'],
  'docs/deliverability.md': ['deliverability', 'Sending domains', 'The DNS records of a sending domain.'],
  'docs/providers.md': ['providers', 'Providers', 'What each provider adapter can do, and what was checked.'],
  'docs/api-contract.md': ['api', 'HTTP API', 'Conventions and endpoints of the management and submission API.'],
  'docs/architecture.md': ['architecture', 'Architecture', 'How the gateway stores, routes and sends a message.'],
  'docs/threat-model.md': ['threat-model', 'Threat model', 'What the gateway protects, against whom, and what stays open.'],
  'docs/versioning.md': ['versioning', 'Versions', 'What a version number promises.'],
  'CHANGELOG.md': ['changelog', 'Changelog', 'What changed in each version.'],
  'docs/connector-guide.md': ['add-a-source', 'Add a source', 'Add a broker or database that messages arrive from.'],
  'docs/provider-guide.md': ['add-a-provider', 'Add a provider', 'Add a service that mail is sent through.'],
}

const link = (from) => (all, open, href) => {
  if (/^([a-z]+:|#)/.test(href)) return all
  const [path, hash] = href.split('#')
  const file = posix.join(posix.dirname(from), path)
  const page = pages[file]
  return open + (page ? `../${page[0]}/` : `${repository}/blob/main/${file}`) + (hash ? `#${hash}` : '') + ')'
}

mkdirSync(target, { recursive: true })
// Only what differs is touched: a running `astro dev` loses pages that are deleted and written again.
const names = new Set(Object.values(pages).map(([slug]) => `${slug}.md`))
for (const name of readdirSync(target)) if (!names.has(name)) rmSync(new URL(name, target), { recursive: true })
for (const [file, [slug, label, description]] of Object.entries(pages)) {
  const [, title, body] = /^# (.+)\n([\s\S]*)$/.exec(readFileSync(new URL(file, root), 'utf8'))
  const front = { title, description, sidebar: { label }, editUrl: `${repository}/edit/main/${file}` }
  const text = body.replace(/(\]\()([^)\s]+)\)/g, link(file))
  const [page, content] = [new URL(`${slug}.md`, target), `---\n${JSON.stringify(front)}\n---\n${text}`]
  if (!existsSync(page) || readFileSync(page, 'utf8') !== content) writeFileSync(page, content)
}
copyFileSync(new URL('web/openapi.json', root), new URL('../public/openapi.json', import.meta.url))
