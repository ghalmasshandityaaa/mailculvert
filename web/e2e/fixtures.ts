import type { Page } from '@playwright/test'
import type { Account, Attempt, Credential, Message, MessageSummary, Period, PolicyDocument, SetupState, TimelineEvent } from '../src/lib/types'

const now = Date.now()
const at = (secondsAgo: number) => new Date(now - secondsAgo * 1000).toISOString()
const id = (prefix: string, n: number) => `${prefix}_${String(n).padStart(26, '0')}`

const states = ['delivered', 'provider_accepted', 'deferred', 'unknown', 'bounced', 'queued', 'dead', 'partial', 'sending', 'suppressed']
const summary = (n: number): MessageSummary => ({
  id: id('msg', n),
  submission_id: id('sub', n),
  parent_message_id: null,
  project_id: id('prj', 1),
  environment: 'production',
  class: n % 3 ? 'transactional' : 'otp',
  state: states[n % states.length] ?? 'queued',
  ingress: n % 2 ? 'smtp' : 'rest',
  sender: 'r***@billing.example.com',
  recipients_preview: [n % 7 ? `c***${n}@example.net` : 'a-very-long-recipient-name-that-has-to-truncate***@subdomain.of.a.long.example.org'],
  recipient_count: n % 5 ? 1 : 3,
  size_bytes: 4200 + n,
  created_at: at(n * 95),
  expires_at: at(-3600),
  finished_at: null,
})
export const unknownMessage = id('msg', 3)

const attempt = (ordinal: number, outcome: string, account: number, name: string): Attempt => ({
  id: id('att', ordinal), ordinal, account_id: id('acc', account), account_name: name, phase: 'finished', outcome,
  upstream_id: outcome === 'unknown' ? null : '0102019a3f-example', smtp_code: outcome === 'unknown' ? null : 451, enhanced_code: outcome === 'unknown' ? null : '4.7.0',
  error: outcome === 'unknown' ? 'The connection closed before the provider answered.' : 'Rate limit reached. Try again later.',
  started_at: at(300 - ordinal * 60), finished_at: at(299 - ordinal * 60), policy_id: id('rte', 1), policy_version: 4,
  decision: { path: [id('pol', 1)], strategy: 'weighted_round_robin', excluded: [{ account_id: id('acc', 3), reason: 'quota_exhausted' }], fallback: [id('acc', 2)], scores: [] },
})
const event = (n: number, kind: string, text: string): TimelineEvent => ({ id: id('evt', n), at: at(300 - n * 20), kind, recipient_id: null, attempt_id: null, summary: text, detail: {} })
const account = (n: number, name: string, state: Account['state'], extra: Partial<Account> = {}): Account => ({
  id: id('acc', n), workspace_id: null, provider: 'smtp', name, state, health: 'healthy', breaker: 'closed', settings: {}, secrets_set: [], senders: [{ pattern: '@example.com', verified_at: at(9000) }],
  max_concurrency: 5, cost: null, capture_only: false, version: 1, blocked_reasons: [], ...extra,
})

const depth = (cls: string, state: string, jobs: number, age: number, paused = false) => ({ project_id: id('prj', 1), environment: 'production', class: cls, state, paused, jobs, oldest_at: at(age), oldest_age_seconds: age })
const limit = (n: number, kind: string, owner: string, cap: number, remaining: number, period: Period, exhausted_at: string | null = null, is_shared = false) => ({ id: id('lim', n), owner: { kind, id: owner }, purpose: 'cap', unit: 'recipients', cap, period, version: 1, is_shared, consumed: is_shared ? null : cap - remaining, reserved: is_shared ? null : 0, remaining, next_reset_at: at(-20000), exhausted_at })
const credential = (n: number, name: string, revoked_at: string | null): Credential => ({ id: id('key', n), project_id: id('prj', 1), environment: 'production', kind: n % 2 ? 'smtp' : 'api', name, created_at: at(900000), expires_at: null, revoked_at })
const policy: PolicyDocument = {
  rules: [{ name: 'One-time codes', when: { class: 'otp' }, action: { use_pool: id('pol', 1) } }, { name: 'Weekend', when: { any: [{ class: 'marketing' }, { recipient_domain: 'example.org' }] }, action: 'deny' }],
  default: { use_pool: id('pol', 2) },
  pools: [
    { id: id('pol', 1), name: 'Urgent', strategy: 'priority', members: [{ target: id('acc', 1), priority: 0 }, { target: id('acc', 2), priority: 1 }], fallback: [{ pool: id('pol', 2), on: ['throttled', 'quota_exhausted'] }] },
    { id: id('pol', 2), name: 'Everything else', strategy: 'weighted_round_robin', members: [{ target: id('acc', 1), weight: 3 }, { target: id('acc', 2), weight: 1 }], fallback: [] },
  ],
  limits: { max_attempts: 8, max_elapsed_seconds: 86_400, cooldown_seconds: 60 },
}

export type Options = { setup?: SetupState; signedIn?: boolean; accounts?: Account[]; messages?: 'many' | 'none' | 'denied' | 'down' }

/** Answers every API call from fixtures. Unknown calls fail loudly, so the UI cannot depend on an undocumented route. */
export async function mockApi(page: Page, { setup = 'complete', signedIn = true, accounts, messages = 'many' }: Options = {}) {
  const list = (items: unknown[], next_cursor: string | null = null) => ({ json: { items, next_cursor } })
  const problem = (status: number, code: string, detail: string) => ({ status, contentType: 'application/problem+json', json: { status, code, detail, request_id: id('req', 1) } })
  // A fulfilled route always ends, which EventSource treats as a lost connection.
  await page.addInitScript(() => {
    class FakeEventSource extends EventTarget {
      onopen: (() => void) | null = null
      onerror: (() => void) | null = null
      constructor() {
        super()
        Object.assign(window, { eventSource: this })
        setTimeout(() => this.onopen?.())
      }
      close() {}
    }
    Object.assign(window, { EventSource: FakeEventSource })
  })
  let verified = false
  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url())
    const path = url.pathname.replace('/api/v1', '')
    const call = `${route.request().method()} ${path}`
    if (call === 'GET /setup') return route.fulfill({ json: { state: setup } })
    if (call === 'GET /session') {
      if (!signedIn) return route.fulfill(problem(401, 'authentication_required', 'Sign in to continue.'))
      return route.fulfill({ json: { user: { id: id('usr', 1), email: 'ops@example.com', display_name: 'Ada Operator' }, csrf_token: 'test', verified_at: at(10),
        grants: [{ role: 'super_admin', scope: {}, permissions: ['message.read', 'provider.manage', 'settings.manage', 'queue.control', 'message.replay', 'message.resolve_unknown', 'route.manage', 'quota.manage', 'credential.manage'], expires_at: null }] } })
    }
    if (call === 'POST /session/verify') {
      verified = route.request().postDataJSON().password === 'correct horse battery'
      return route.fulfill(verified ? { status: 204 } : problem(401, 'authentication_failed', 'The password is wrong.'))
    }
    if (call === 'POST /credentials') {
      if (!verified) return route.fulfill(problem(403, 'verification_required', 'Confirm your password to continue.'))
      return route.fulfill({ status: 201, json: { username: 'mc_smtp_abc', secret: 'shown-once', smtp_endpoint: { host: 'mail.example.com', starttls_port: 2525, tls_port: 4650 },
        credential: { id: id('key', 1), project_id: id('prj', 1), environment: 'production', kind: 'smtp', name: 'Shop', created_at: at(1), expires_at: null, revoked_at: null } } })
    }
    if (call === 'POST /session') return route.fulfill(problem(401, 'authentication_failed', 'The email or password is wrong.'))
    if (call === 'GET /projects') return route.fulfill(list([{ id: id('prj', 1), workspace_id: id('wsp', 1), name: 'Storefront', environments: ['development', 'staging', 'production'] }]))
    if (call === 'GET /providers') return route.fulfill(list([
      { kind: 'smtp', name: 'SMTP server', transports: ['smtp'], capture_only: false, verification: 'Works with any provider that offers SMTP.', fields: [
        { name: 'host', label: 'Host', kind: 'text', required: true, secret: false, options: [] },
        { name: 'port', label: 'Port', kind: 'number', required: true, secret: false, options: [] },
        { name: 'tls', label: 'Encryption', kind: 'select', required: true, secret: false, options: [{ value: 'implicit', label: 'TLS from the start' }, { value: 'starttls', label: 'STARTTLS (required)' }, { value: 'none', label: 'None, internal network only' }] },
        { name: 'username', label: 'Username', kind: 'text', required: false, secret: false, options: [] },
        { name: 'password', label: 'Password', kind: 'text', required: false, secret: true, options: [] }] }]))
    if (call === 'GET /accounts') return route.fulfill(list(accounts ?? [
      account(1, 'Primary SES', 'enabled'), account(2, 'Brevo backup', 'enabled', { health: 'degraded', blocked_reasons: ['breaker_open'] }),
      account(3, 'Resend', 'draft'), account(4, 'Mailpit', 'tested', { capture_only: true })]))
    if (call === 'GET /messages') {
      if (messages === 'denied') return route.fulfill(problem(403, 'permission_denied', 'You need permission to read messages in this project.'))
      if (messages === 'down') return route.abort('connectionrefused')
      if (messages === 'none') return route.fulfill(list([]))
      const offset = Number(url.searchParams.get('cursor') ?? 0)
      return route.fulfill(list(Array.from({ length: 100 }, (_, i) => summary(offset + i + 1)), offset < 400 ? String(offset + 100) : null))
    }
    if (call === `GET /messages/${unknownMessage}`) {
      const message: Message = { ...summary(3), request_id: id('req', 3), external_message_id: null, parent_message_id: id('msg', 1),
        recipients: [{ id: id('rcp', 1), address: 'c***3@example.net', state: 'unknown', reason: 'connection_lost_after_commit', smtp_code: null, enhanced_code: null, updated_at: at(20) }] }
      return route.fulfill({ json: message })
    }
    if (call === `GET /messages/${unknownMessage}/timeline`) return route.fulfill(list([
      event(1, 'accepted', 'Accepted over SMTP and stored'), event(2, 'queued', 'Queued for delivery'), event(3, 'attempt_finished', 'Primary SES throttled the message'),
      event(4, 'fallback', 'Moved to Brevo backup'), event(5, 'held', 'Connection lost after hand-over. Held to avoid a duplicate')]))
    if (call === `GET /messages/${unknownMessage}/attempts`) return route.fulfill(list([attempt(1, 'throttled', 1, 'Primary SES'), attempt(2, 'unknown', 2, 'Brevo backup')]))
    if (call === 'GET /queue') return route.fulfill(list([depth('otp', 'queued', 3, 41), depth('transactional', 'queued', 1840, 380), depth('transactional', 'deferred', 22, 5400), depth('marketing', 'queued', 52000, 9000, true)]))
    if (call === 'GET /queue/pauses') return route.fulfill(list([{ project_id: id('prj', 1), environment: 'production', class: 'marketing', reason: 'Waiting for the new footer', paused_at: at(9000) }]))
    if (call === 'POST /queue/pause') return route.fulfill({ json: { in_progress: 2 } })
    if (call === 'GET /queue/jobs') return route.fulfill(list(Array.from({ length: 6 }, (_, i) => ({ id: id('job', i), message_id: id('msg', i + 1), project_id: id('prj', 1), environment: 'production', class: 'transactional', state: i % 2 ? 'deferred' : 'queued', reason: i % 2 ? 'throttled' : null,
      next_attempt_at: at(-60 * i), expires_at: at(-9000), first_attempt_at: null, attempt_count: i, requested_order: i === 3 ? 'pause' : null, paused: false, created_at: at(600) })), 'more'))
    if (call === 'GET /unknown-outcomes') return route.fulfill(list([{ message_id: unknownMessage, project_id: id('prj', 1), environment: 'production', class: 'otp', held_since: at(700), expires_at: at(-700), repeats_at: null, attempt_id: id('att', 2), account_id: id('acc', 2), account_name: 'Brevo backup', upstream_id: null, unknown_recipients: 1, waiting_recipients: 0 }]))
    if (call === `POST /messages/${unknownMessage}/resolve`) return route.fulfill({ json: { state: 'queued' } })
    if (call === 'GET /dead-letters') return route.fulfill(list([1, 2, 3].map((n) => ({ message_id: id('msg', 40 + n), project_id: id('prj', 1), environment: 'production', class: n === 3 ? 'otp' : 'transactional', reason: 'attempts_exhausted', created_at: at(90000), ended_at: at(4000 * n), expires_at: at(100),
      failed_recipients: 1, recipient_count: 3, policy_id: null, policy_version: null, payload_kept_until: at(-2_000_000), payload_deleted: false, replayed_by: n === 2 ? id('msg', 50) : null, attempts: [] }))))
    if (call === 'POST /replays/preview' || call === 'POST /replays') {
      const ids = route.request().postDataJSON().message_ids as string[]
      return route.fulfill(list(ids.map((m, i) => ({ message_id: m, can_replay: i === 0, refusal: i === 0 ? null : 'expired_for_good', recipients: 1, replay_id: i === 0 && call === 'POST /replays' ? id('msg', 60) : null }))))
    }
    if (call === 'GET /policies') return route.fulfill(list([{ id: id('rte', 1), workspace_id: id('wsp', 1), name: 'Production mail', version: 9, active_version: 4, latest_version: 4, bindings: [{ project_id: id('prj', 1), environment: 'production' }] }]))
    if (call === `GET /policies/${id('rte', 1)}/versions`) return route.fulfill(list([4, 3].map((version) => ({ version, created_by: id('usr', 1), created_at: at(86_400 * (5 - version)) }))))
    if (call === `GET /policies/${id('rte', 1)}/versions/4`) return route.fulfill({ json: { policy_id: id('rte', 1), version: 4, document: policy } })
    if (call === `GET /policies/${id('rte', 1)}/difference`) return route.fulfill(list([{ path: 'pools[0].strategy', before: 'weighted_round_robin', after: 'priority' }]))
    if (call === `PUT /policies/${id('rte', 1)}`) {
      if (route.request().headers()['if-match'] !== '"9"') throw new Error('the policy was saved without its version')
      return route.fulfill({ ...problem(422, 'validation_failed', 'The policy has problems.'), json: { status: 422, code: 'validation_failed', detail: 'The policy has problems.', request_id: id('req', 1), errors: [{ path: 'pools[1].members', code: 'empty', message: 'A pool needs a member.' }] } })
    }
    if (call === 'POST /routing/simulate') return route.fulfill({ json: { routes: [{ recipients: [0], policy_id: null, policy_version: null, rule: { index: 0, name: 'One-time codes' }, skipped_rules: [], route: 'send', selected: { account_id: id('acc', 1), pools: [id('pol', 1)], on: null },
      fallbacks: [{ account_id: id('acc', 2), pools: [id('pol', 1)], on: null }], retry_at: null, exclusions: [{ account_id: id('acc', 3), reasons: ['account_not_enabled'] }], scores: [], is_exploration: false }] } })
    if (call === 'GET /limits') return route.fulfill(list([limit(1, 'account', id('acc', 1), 50000, 9200, { kind: 'rolling_24_hours' }), limit(2, 'project', id('prj', 1), 100000, 3000, { kind: 'month', zone: 'Asia/Jakarta', day: 1, at: '00:00:00' }, at(-90000)), limit(3, 'account', id('acc', 2), 300, 180, { kind: 'day', zone: 'UTC', at: '00:00:00' }, null, true)]))
    if (call === 'GET /suppressions') return route.fulfill(list([['j***@example.net', 'hard_bounce', null], ['m***@example.org', 'complaint', id('prj', 1)]].map(([address, reason, project_id], i) => ({ id: id('sup', i), workspace_id: id('wsp', 1), project_id, address, reason, created_at: at(80000), expires_at: null, sensitive: false }))))
    if (call === 'POST /suppressions/import') return route.fulfill({ json: { added: 1, already_present: 1, invalid: [2] } })
    if (call === 'GET /credentials') return route.fulfill(list([credential(1, 'Shop backend', null), credential(2, 'Old worker', at(4000))]))
    throw new Error(`no fixture for ${call}`)
  })
}
