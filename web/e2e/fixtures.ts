import type { Page, Route } from '@playwright/test'
import document from '../openapi.json' with { type: 'json' }
import { analytics } from './fixtures-analytics'
import { gaps } from './fixtures-gaps'
import { operating } from './fixtures-operating'
import { privacy } from './fixtures-privacy'
import { settings } from './fixtures-settings'
import { sources } from './fixtures-sources'
import { severalWorkspaces, tenancy } from './fixtures-tenancy'
import type { Account, Attempt, Credential, Member, Message, MessageSummary, Period, PolicyDocument, SetupState, TimelineEvent } from '../src/lib/types'

/** The body for a call that this part of the dashboard owns, or undefined. `call` is like `GET /overview`. */
export type Answer = (call: string, url: URL, route: Route) => unknown

const now = Date.now()
export const at = (secondsAgo: number) => new Date(now - secondsAgo * 1000).toISOString()
export const id = (prefix: string, n: number) => `${prefix}_${String(n).padStart(26, '0')}`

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
  id: id('acc', n), workspace_id: null, provider: 'smtp', name, state, health: 'healthy', breaker: 'closed', settings: {}, secrets_set: [], senders: [{ pattern: '@example.com', verified_at: at(9000), workspace_ids: [id('wsp', 1)] }],
  max_concurrency: 5, cost: null, capture_only: false, version: 1, blocked_reasons: [], events: { supported: false, configured: false, last_event_at: null }, details_hidden: false, ...extra,
})

const depth = (cls: string, state: string, jobs: number, age: number, paused = false) => ({ project_id: id('prj', 1), environment: 'production', class: cls, state, paused, jobs, oldest_at: at(age), oldest_age_seconds: age })
const limit = (n: number, kind: string, owner: string, cap: number, remaining: number, period: Period, exhausted_at: string | null = null, is_shared = false) => ({ id: id('lim', n), owner: { kind, id: owner }, purpose: 'cap', unit: 'recipients', cap, period, version: 1, is_shared, consumed: is_shared ? null : cap - remaining, reserved: is_shared ? null : 0, remaining, next_reset_at: at(-20000), exhausted_at })
const member = (n: number, name: string, role: string, scope: Record<string, string>): Member => ({ id: id('usr', n), email: `${name.split(' ')[0]?.toLowerCase()}@example.com`, display_name: name, disabled: false, second_factor: n === 1, created_at: at(9_000_000), last_sign_in_at: at(3000 * n),
  grants: [{ id: id('grn', n), principal_id: id('usr', n), role, role_name: role, permissions: [], scope, expires_at: null, identity_provider_id: null, granted_by: id('usr', 1), created_at: at(9_000_000) }] })
const credential = (n: number, name: string, revoked_at: string | null): Credential => ({ id: id('key', n), project_id: id('prj', 1), environment: 'production', kind: n % 2 ? 'smtp' : 'api', name, null_sender: n === 1, created_at: at(900000), expires_at: null, previous_expires_at: null, revoked_at })
const policy: PolicyDocument = {
  rules: [{ name: 'One-time codes', when: { class: 'otp' }, action: { use_pool: id('pol', 1) } }, { name: 'Weekend', when: { any: [{ class: 'marketing' }, { recipient_domain: 'example.org' }] }, action: 'deny' }],
  default: { use_pool: id('pol', 2) },
  pools: [
    { id: id('pol', 1), name: 'Urgent', strategy: 'priority', members: [{ target: id('acc', 1), priority: 0 }, { target: id('acc', 2), priority: 1 }], fallback: [{ pool: id('pol', 2), on: ['throttled', 'quota_exhausted'] }] },
    { id: id('pol', 2), name: 'Everything else', strategy: 'weighted_round_robin', members: [{ target: id('acc', 1), weight: 3 }, { target: id('acc', 2), weight: 1 }], fallback: [] },
  ],
  limits: { max_attempts: 8, max_elapsed_seconds: 86_400, cooldown_seconds: 60 },
}

export type Options = { setup?: SetupState; signedIn?: boolean; accounts?: Account[]; messages?: 'many' | 'none' | 'denied' | 'down'; secondFactor?: 'enroll' | 'verify' | null; restored?: boolean; several?: boolean; /** Answers before the fixtures do. */ first?: Answer }

const operations = Object.entries(document.paths as Record<string, Record<string, { parameters?: { name: string; in: string }[] }>>)
  .map(([path, methods]) => ({ pattern: new RegExp(`^${path.replace(/\{[^}]+\}/g, '[^/]+')}$`), literal: !path.includes('{'), methods }))
  .sort((a, b) => Number(b.literal) - Number(a.literal))

/** The gateway refuses query parameters that it does not know, so this does too. */
function checkQuery(method: string, url: URL) {
  const known = operations.find((o) => o.pattern.test(url.pathname) && o.methods[method.toLowerCase()])?.methods[method.toLowerCase()]
  if (!known) throw new Error(`the API has no ${method} ${url.pathname}`)
  const names = known.parameters?.filter((p) => p.in === 'query').map((p) => p.name) ?? []
  for (const name of url.searchParams.keys()) if (!names.includes(name)) throw new Error(`${method} ${url.pathname} has no parameter ${name}`)
}

/** Answers every API call from fixtures. Unknown calls fail loudly, so the UI cannot depend on an undocumented route. */
export async function mockApi(page: Page, { setup = 'complete', signedIn = true, accounts, messages = 'many', secondFactor = null, restored = false, several = false, first }: Options = {}) {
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
    checkQuery(route.request().method(), url)
    const own = first?.(call, url, route)
    if (own !== undefined) return route.fulfill({ json: own })
    const tenant = several ? severalWorkspaces(call, url, route) : undefined
    if (tenant !== undefined) return route.fulfill({ json: tenant })
    if (call === 'GET /setup') return route.fulfill({ json: { state: setup } })
    if (call === 'GET /session') {
      if (!signedIn) return route.fulfill(problem(401, 'authentication_required', 'Sign in to continue.'))
      return route.fulfill({ json: { user: { id: id('usr', 1), email: 'ops@example.com', display_name: 'Ada Operator' }, csrf_token: 'test', verified_at: at(10), second_factor: secondFactor,
        grants: [{ role: 'super_admin', scope: {}, permissions: ['message.read', 'provider.manage', 'settings.manage', 'queue.control', 'message.replay', 'message.resolve_unknown', 'route.manage', 'quota.manage', 'credential.manage', 'provider.read', 'route.read', 'quota.read', 'member.manage', 'role.manage', 'project.manage', 'storage.manage', 'backup.manage', 'key.manage', 'metrics.read', 'audit.read', 'export.create', 'alert.manage', 'incident.acknowledge', 'source.manage', 'message.read_sensitive', 'message.send', 'personal_data.manage'], expires_at: null }] } })
    }
    if (call === 'GET /session/options') return route.fulfill({ json: { password: true, passkeys: true, identity_providers: [{ id: id('idp', 1), name: 'Example SSO' }] } })
    if (call === 'POST /session/oidc') return route.fulfill({ json: { authorization_url: '/recovery?from=provider' } })
    if (call === 'POST /session/oidc/complete') return route.fulfill(problem(401, 'authentication_failed', 'This sign-in was not accepted.'))
    if (call === 'POST /invitations/accept') return route.fulfill(problem(409, 'conflict', 'This address already has an account. Sign in, then open the link again.'))
    if (call === 'POST /recovery') return route.fulfill(problem(401, 'authentication_failed', 'The code is wrong or no longer valid.'))
    if (call === 'GET /session/factors') return route.fulfill({ json: { password: true, totp: false, passkeys: [], recovery_codes_left: 0 } })
    if (call === 'POST /session/totp') return route.fulfill({ json: { challenge: 'c', secret: 'JBSWY3DPEHPK3PXP', url: 'otpauth://totp/Mailculvert:ops@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Mailculvert' } })
    if (call === 'POST /session/totp/confirm') return route.fulfill({ json: { recovery_codes: Array.from({ length: 10 }, (_, i) => `abcd-${i}efg-hjkm`) } })
    if (call === 'GET /session/identities') return route.fulfill(list([]))
    if (call === 'GET /sessions') return route.fulfill(list([{ id: id('ses', 1), current: true, created_at: at(500), last_seen_at: at(1), expires_at: at(-9000), source: '203.0.113.7', user_agent: 'Firefox on Linux' }, { id: id('ses', 2), current: false, created_at: at(50000), last_seen_at: at(4000), expires_at: at(-9000), source: '198.51.100.20', user_agent: '' }]))
    if (call === 'GET /session/history') return route.fulfill(list([{ id: id('evt', 1), at: at(500), method: 'password', succeeded: true, source: '203.0.113.7' }, { id: id('evt', 2), at: at(900), method: 'password', succeeded: false, source: '192.0.2.99' }]))
    if (call === 'GET /members') return route.fulfill(list([member(1, 'Ada Operator', 'super_admin', {}), member(2, 'Budi Santoso', 'developer', { workspace_id: id('wsp', 1), project_id: id('prj', 1), environment: 'staging' })]))
    if (call === `GET /members/${id('usr', 2)}/permissions`) return route.fulfill(list([{ permission: 'message.read', grant_id: id('grn', 2) }]))
    if (call === 'GET /roles') return route.fulfill(list([{ id: id('rol', 1), workspace_id: id('wsp', 1), name: 'Support', permissions: ['message.read', 'message.replay'], version: 2 }]))
    if (call === 'GET /invitations') return route.fulfill(list([]))
    if (call === 'POST /invitations') return route.fulfill({ status: 201, json: { invitation: { id: id('inv', 1), email: 'new@example.com', role: 'viewer', scope: {}, grant_expires_at: null, invited_by: id('usr', 1), created_at: at(0), expires_at: at(-600000) }, link: 'https://mail.example.com/invitation#mc_invite_example' } })
    if (call === 'GET /service-accounts') return route.fulfill(list([{ id: id('sva', 1), workspace_id: id('wsp', 1), name: 'Deployment', disabled: false, created_at: at(90000), grants: [], tokens: [{ id: id('tok', 1), name: 'CI', allowed_networks: [], created_at: at(9000), expires_at: at(-900000), revoked_at: null, last_used_at: null }] }]))
    if (call === 'GET /storage') return route.fulfill({ json: { active: 'sqlite', is_configured: true, moves: [{ id: id('mov', 1), state: 'ready', source: 'sqlite', target: 'postgres at db.internal', started_by: id('usr', 1), started_at: at(900), switch_requested_at: null, switched_at: null, finished_at: null, source_deleted_at: null, rows_total: 91000, rows_done: 91000, expected_pause_ms: 7400, pause_started_at: null, pause_ms: null, problem: 'still_sending', verified: null, bodies_missing: null }] } })
    if (call === `POST /storage/moves/${id('mov', 1)}/switch`) return route.fulfill({ status: 202 })
    if (call === 'GET /backups') return route.fulfill({ json: { directory: '/data/backups', every_hours: 24, keep: 7, version: 2, last_done_at: at(200000), failed: 'target_full', overdue: true, backups: [
      { id: id('bak', 2), cause: 'schedule', state: 'failed', started_at: at(9000), finished_at: at(8990), file: null, bytes: null, messages: null, bodies_missing: null, key_version: null, problem: 'target_full' },
      { id: id('bak', 1), cause: 'schedule', state: 'done', started_at: at(200000), finished_at: at(199900), file: '/data/backups/mailculvert-20261223.mcb', bytes: 48_000_000, messages: 91000, bodies_missing: 0, key_version: 1, problem: null }] } })
    if (call === 'GET /restoration') return restored ? route.fulfill({ json: { backup_at: at(90000), restored_at: at(500), paused: 40, paused_before: 0, held: 2, quotas_marked_at: null, decided_at: null } }) : route.fulfill(problem(404, 'not_found', 'This installation was never restored.'))
    if (call === 'POST /restoration/decide') return route.fulfill({ json: { messages: 42 } })
    if (call === 'GET /keys') return route.fulfill({ json: { versions: [{ version: 2, state: 'active', values: 91000, backups: 0, in_use_by: 1 }, { version: 1, state: 'available', values: 0, backups: 1, in_use_by: 0 }], counted_at: at(60), remaining: 0, unreadable: 0 } })
    if (call === 'GET /security') return route.fulfill({ json: { require_second_factor: false, password_sign_in: true, version: 3 } })
    if (call === 'GET /identity-providers') return route.fulfill(list([{ id: id('idp', 1), name: 'Example SSO', issuer: 'https://sso.example.com/realms/main', client_id: 'mailculvert', client_secret_set: true, groups_claim: 'groups', domains: [], rules: [], satisfies_second_factor: false, allow_internal_destination: false, enabled: true, version: 1 }]))
    if (call === 'POST /session/verify') {
      verified = route.request().postDataJSON().password === 'correct horse battery'
      return route.fulfill(verified ? { status: 204 } : problem(401, 'authentication_failed', 'The password is wrong.'))
    }
    if (call === 'POST /credentials') {
      if (!verified) return route.fulfill(problem(403, 'verification_required', 'Confirm your password to continue.'))
      return route.fulfill({ status: 201, json: { username: 'mc_smtp_abc', secret: 'shown-once', smtp_endpoint: { host: 'mail.example.com', starttls_port: 2525, tls_port: 4650 },
        credential: { id: id('key', 1), project_id: id('prj', 1), environment: 'production', kind: 'smtp', name: 'Shop', null_sender: false, created_at: at(1), expires_at: null, previous_expires_at: null, revoked_at: null } } })
    }
    if (call === 'POST /session') return route.fulfill(problem(401, 'authentication_failed', 'The email or password is wrong.'))
    if (call === 'GET /projects') return route.fulfill(list([{ id: id('prj', 1), workspace_id: id('wsp', 1), name: 'Storefront', environments: ['development', 'staging', 'production'], archived_at: null, version: 1 }]))
    if (call === 'GET /providers') return route.fulfill(list([
      { kind: 'smtp', name: 'SMTP server', transports: ['smtp'], capture_only: false, verification: 'Works with any provider that offers SMTP.', fields: [
        { name: 'host', label: 'Host', kind: 'text', required: true, secret: false, options: [] },
        { name: 'port', label: 'Port', kind: 'number', required: true, secret: false, options: [] },
        { name: 'tls', label: 'Encryption', kind: 'select', required: true, secret: false, options: [{ value: 'implicit', label: 'TLS from the start' }, { value: 'starttls', label: 'STARTTLS (required)' }, { value: 'none', label: 'None, internal network only' }] },
        { name: 'username', label: 'Username', kind: 'text', required: false, secret: false, options: [] },
        { name: 'password', label: 'Password', kind: 'text', required: false, secret: true, options: [] }] }]))
    if (call === 'GET /accounts') return route.fulfill(list(accounts ?? [
      account(1, 'Primary SES', 'enabled'), account(2, 'Brevo backup', 'enabled', { health: 'degraded', blocked_reasons: ['breaker_open'] }),
      account(3, 'Resend', 'draft', { provider: 'resend', events: { supported: true, configured: false, last_event_at: null } }), account(4, 'Mailpit', 'tested', { capture_only: true })]))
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
      const ids = (route.request().postDataJSON().message_ids ?? [id('msg', 41), id('msg', 42)]) as string[]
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
    for (const answer of [analytics, sources, operating, tenancy, settings, privacy, gaps]) {
      const json = answer(call, url, route)
      if (json !== undefined) return route.fulfill({ json })
    }
    throw new Error(`no fixture for ${call}`)
  })
}
