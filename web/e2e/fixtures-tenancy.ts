import { at, id, type Answer } from './fixtures'
import type { Account, AccountAccess, Page, Project, ProviderField, ProviderManifest, QuotaGroup, QuotaLimit, Workspace } from '../src/lib/types'

const page = <T>(items: T[], next_cursor: string | null = null): Page<T> => ({ items, next_cursor })
const workspace = (n: number, name: string, archived_at: string | null = null): Workspace => ({ id: id('wsp', n), name, archived_at, version: n })
const project = (n: number, workspaceNumber: number, name: string, environments: Project['environments'], archived_at: string | null = null): Project => ({ id: id('prj', n), workspace_id: id('wsp', workspaceNumber), name, environments, archived_at, version: 4 })

/** One workspace, as in most installations. */
export const tenancy: Answer = (call) => {
  if (call === 'GET /workspaces') return page([workspace(1, 'Acme')])
  if (call === 'GET /quota-groups') return page<QuotaGroup>([])
  if (/^GET \/accounts\/[^/]+\/access$/.test(call)) return { everybody: true, workspace_ids: [], senders: [{ pattern: '@example.com', workspace_ids: [id('wsp', 1)] }], version: 1 } satisfies AccountAccess
}

const field = (name: string, label: string, extra: Partial<ProviderField> = {}): ProviderField => ({ name, label, kind: 'text', required: true, secret: false, transport: null, options: [], ...extra })
const providers = (): ProviderManifest[] => [
  { kind: 'smtp', name: 'SMTP server', transports: ['smtp'], capture_only: false, usage: null, verification: 'Works with any provider that offers SMTP.', fields: [
    field('host', 'Host'), field('port', 'Port', { kind: 'number' }), field('tls', 'Encryption', { kind: 'select', options: [{ value: 'implicit', label: 'TLS from the start' }, { value: 'none', label: 'None, internal network only' }] }),
    field('username', 'Username', { required: false }), field('password', 'Password', { required: false, secret: true })] },
  { kind: 'brevo', name: 'Brevo', transports: ['http', 'smtp'], capture_only: false, usage: null, verification: 'Verify the sending domain at Brevo first.', fields: [
    field('transport', 'Connection', { kind: 'select', options: [{ value: 'http', label: 'HTTP API' }, { value: 'smtp', label: 'SMTP' }] }), field('api_key', 'API key', { secret: true, transport: 'http' }),
    field('username', 'SMTP login', { transport: 'smtp' }), field('smtp_key', 'SMTP key', { secret: true, transport: 'smtp' }), field('webhook_secret', 'Webhook secret', { required: false, secret: true })] },
]
const account = (n: number, provider: string, name: string, extra: Partial<Account>): Account => ({
  id: id('acc', n), workspace_id: null, provider, name, state: 'enabled', health: 'healthy', breaker: 'closed', settings: {}, secrets_set: [], senders: [], max_concurrency: 5, cost: null, capture_only: false, version: 6, blocked_reasons: [],
  events: { supported: false, configured: false, last_event_at: null }, details_hidden: false, ...extra,
})
export const accounts = (): Account[] => [
  account(1, 'smtp', 'Main relay', { settings: { host: 'smtp.example.com', port: 465, tls: 'implicit', username: 'relay', allow_internal_destination: true }, secrets_set: ['password'],
    senders: [{ pattern: '@acme.example', verified_at: at(9000), workspace_ids: [id('wsp', 1)] }, { pattern: 'news@globex.example', verified_at: at(9000), workspace_ids: [] }] }),
  account(2, 'brevo', 'Brevo marketing', { settings: { transport: 'http' }, secrets_set: ['api_key', 'webhook_secret'], senders: [{ pattern: '@acme.example', verified_at: at(9000), workspace_ids: [id('wsp', 1)] }] }),
  account(3, 'brevo', 'Brevo receipts', { settings: { transport: 'smtp', username: 'acme' }, secrets_set: ['smtp_key'], state: 'disabled', senders: [{ pattern: '@acme.example', verified_at: at(9000), workspace_ids: [id('wsp', 1)] }] }),
  account(4, 'smtp', 'Globex own server', { workspace_id: id('wsp', 2), settings: { host: 'mail.globex.example', port: 465, tls: 'implicit' }, state: 'tested', senders: [{ pattern: '@globex.example', verified_at: at(9000), workspace_ids: null }] }),
]
/** The first account, for somebody whose workspace only uses it. */
export const sharedAccount = (): Account => account(1, 'smtp', 'Main relay', { details_hidden: true, senders: [{ pattern: '@acme.example', verified_at: at(9000), workspace_ids: null }] })
export const limit = (n: number, kind: QuotaLimit['owner']['kind'], owner: string, extra: Partial<QuotaLimit> = {}): QuotaLimit => ({
  id: id('lim', n), owner: { kind, id: owner }, purpose: 'cap', unit: 'recipients', cap: 50_000, period: { kind: 'day', zone: 'UTC', at: '00:00:00' }, version: 3, is_shared: false, consumed: 38_000, reserved: 0, elsewhere: 0, kept_free: 0, provider_reading: null, remaining: 12_000, next_reset_at: at(-20_000), exhausted_at: null, ...extra,
})

export const projects = (): Project[] => [
  project(1, 1, 'Storefront', ['staging', 'production']),
  project(2, 1, 'Newsletter', ['production'], at(400_000)),
  project(3, 2, 'Storefront', ['production']),
  project(4, 3, 'Old shop', ['production'], at(900_000)),
]
/** Several workspaces, two projects of the same name, archived ones, and accounts that are shared. */
export const severalWorkspaces: Answer = (call, url) => {
  switch (call) {
    // On two pages, because names and choices must not stop at the first.
    case 'GET /workspaces': return url.searchParams.has('cursor') ? page([workspace(3, 'Former customer', at(900_000))]) : page([workspace(1, 'Acme'), workspace(2, 'Globex')], 'next')
    case 'GET /projects': return page(projects())
    case 'GET /providers': return page(providers())
    case 'GET /accounts': return page(accounts())
    case `GET /accounts/${id('acc', 1)}/access`: return { everybody: false, workspace_ids: [id('wsp', 1), id('wsp', 2)], senders: [{ pattern: '@acme.example', workspace_ids: [id('wsp', 1)] }, { pattern: 'news@globex.example', workspace_ids: [] }], version: 6 } satisfies AccountAccess
    case 'GET /quota-groups': return page<QuotaGroup>([
      { id: id('qgr', 1), provider: 'brevo', name: 'Acme at Brevo', account_ids: [id('acc', 2), id('acc', 3)], version: 2 },
      { id: id('qgr', 2), provider: 'smtp', name: 'Relay contract', account_ids: [id('acc', 1)], version: 1 },
    ])
    case 'GET /limits': return page([limit(1, 'quota_group', id('qgr', 1)), limit(2, 'account', id('acc', 1), { cap: 300, remaining: 180, consumed: 120 }), limit(3, 'project', id('prj', 1), { remaining: 49_000, consumed: 1000 })])
  }
}
