import { at, id, type Answer } from './fixtures'
import { limit } from './fixtures-tenancy'
import type { Account, Budget, ErasedData, OutcomeTarget, Page, PersonalFindings, ProviderManifest, QuotaLimit } from '../src/lib/types'

const page = <T>(items: T[]): Page<T> => ({ items, next_cursor: null })
const copies = () => ({ backups: 7, backups_until: at(-600_000), previous_database: false })

export const findings = (): PersonalFindings => ({
  found: [
    { kind: 'messages_received', count: 1284, first_at: at(7_000_000), last_at: at(900) },
    { kind: 'messages_sent', count: 2, first_at: at(4_000_000), last_at: at(3_000_000) },
    { kind: 'message_contents', count: 311, first_at: at(2_000_000), last_at: at(900) },
    { kind: 'provider_events', count: 1260, first_at: at(7_000_000), last_at: at(800) },
    { kind: 'suppressions', count: 1, first_at: at(500_000), last_at: at(500_000) },
    { kind: 'saved_searches', count: 1, first_at: at(80_000), last_at: at(80_000) },
  ],
  waiting: { messages: 3, with_others: 1 },
  elsewhere: ['member', 'sender'],
  earlier_copies: copies(),
})
export const erased = (extra: Partial<ErasedData> = {}): ErasedData => ({ messages: 1284, suppressions: 1, saved_searches: 1, cancelled: 3, complete: true, waiting: 0, earlier_copies: copies(), ...extra })

const target = (n: number, destination: OutcomeTarget['destination'], extra: Partial<OutcomeTarget> = {}): OutcomeTarget => ({
  id: id('otg', n), workspace_id: id('wsp', 1), project_id: id('prj', 1), environment: 'production', destination, events: ['failed', 'bounced', 'complained'], enabled: true, shows_addresses: false, version: 4,
  waiting: 0, failures: 0, problem: null, last_sent_at: null, lost: 0, ...extra,
})
export const webhook = (extra: Partial<OutcomeTarget> = {}) => target(1, { kind: 'webhook', url: 'https://app.example.com/hooks/mail-outcomes', allow_internal_destination: false }, extra)
export const reports = (verified_at: string | null = null) => target(2, { kind: 'mail', from: 'gateway@example.com', to: 'team@example.com', verified_at })

export const budget = (n: number, owner: Budget['owner'], extra: Partial<Budget> = {}): Budget => ({
  id: id('lim', 50 + n), owner, amount: { micros: 200_000_000, currency: 'USD' }, spent: { micros: 91_450_000, currency: 'USD' }, reserved: { micros: 1200, currency: 'USD' }, spent_percent: 45, currency: 'USD', zone: 'Asia/Jakarta', stops: [],
  counted_from: at(9_000_000), resets_at: at(-1_200_000), forecast: { spent: { micros: 160_000_000, currency: 'USD' }, spent_percent: 80, reached_at: null }, uncounted_account_ids: [], version: 5, ...extra,
})
const budgets = (): Budget[] => [
  budget(1, { kind: 'project', id: id('prj', 1) }, { uncounted_account_ids: [id('acc', 2)] }),
  budget(2, { kind: 'account', id: id('acc', 1) }, { spent: { micros: 204_000_000, currency: 'USD' }, spent_percent: 102, stops: ['otp', 'marketing'], forecast: { spent: { micros: 330_000_000, currency: 'USD' }, spent_percent: 165, reached_at: at(4000) } }),
  budget(3, { kind: 'workspace', id: id('wsp', 1) }, { amount: null, spent: null, reserved: null, spent_percent: 12, stops: ['marketing'], counted_from: at(40_000), forecast: null }),
]

const account = (n: number, provider: string, name: string, transport: string): Account => ({
  id: id('acc', n), workspace_id: null, provider, name, state: 'enabled', health: 'healthy', breaker: 'closed', settings: { transport }, secrets_set: [], senders: [], max_concurrency: 5, cost: { micros: 100, currency: 'USD' }, capture_only: false, version: 1, blocked_reasons: [],
  events: { supported: true, configured: false, last_event_at: null }, details_hidden: false,
})
const provider = (kind: string, name: string, usage: ProviderManifest['usage']): ProviderManifest => ({ kind, name, transports: ['http', 'smtp'], fields: [], capture_only: false, verification: '', usage })
const limits = (): QuotaLimit[] => [
  limit(1, 'account', id('acc', 1), { elsewhere: 4200, kept_free: 5000, provider_reading: { state: 'read', detail: null, read_at: at(300), next_at: at(-600) }, remaining: 7000 }),
  limit(2, 'account', id('acc', 2), { provider_reading: { state: 'forbidden', detail: 'User is not authorized to perform ses:GetAccount.', read_at: null, next_at: at(-80_000) } }),
  limit(3, 'account', id('acc', 3)),
  limit(4, 'account', id('acc', 4)),
]

/** One of everything: a webhook that fails, an address without its code, budgets, and limits that the provider counts. */
export const equipped: Answer = (call) => {
  switch (call) {
    case 'GET /outcome-targets': return page([webhook({ failures: 4, problem: 'The application answered 503.', waiting: 18, lost: 240, last_sent_at: at(90_000) }), reports()])
    case 'GET /budgets': return page(budgets())
    case 'GET /accounts': return page([account(1, 'brevo', 'Brevo main', 'http'), account(2, 'ses', 'SES Jakarta', 'http'), account(3, 'ses', 'SES Singapore', 'http'), account(4, 'ses', 'SES over SMTP', 'smtp')])
    case 'GET /providers': return page([provider('brevo', 'Brevo', { permission: null }), provider('ses', 'Amazon SES', { permission: 'the IAM action ses:GetAccount' })])
    case 'GET /limits': return page(limits())
  }
}

/** Personal data, and nothing set up of the rest. */
export const privacy: Answer = (call) => {
  switch (call) {
    case 'GET /outcome-targets': return page<OutcomeTarget>([])
    case 'GET /budgets': return page<Budget>([])
    case 'POST /personal-data/find': return findings()
    case 'POST /personal-data/erase': return erased()
  }
}
