import type { Page } from '@playwright/test'
import type { Account, Attempt, Message, MessageSummary, SetupState, TimelineEvent } from '../src/lib/types'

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
        grants: [{ role: 'super_admin', scope: {}, permissions: ['message.read', 'provider.manage', 'settings.manage'], expires_at: null }] } })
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
    throw new Error(`no fixture for ${call}`)
  })
}
