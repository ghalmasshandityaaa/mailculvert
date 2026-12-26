import { at, id, unknownMessage, type Answer } from './fixtures'
import type { AccountEvents, AuditEntry, LogEntry, MessageContent, RecentLogs, SavedFilter, SendingDomain } from '../src/lib/types'

const entry = (seq: number, action: string, resource: string, before: AuditEntry['before'], after: AuditEntry['after']): AuditEntry => ({
  seq, id: id('aud', seq), at: at(9000 - seq * 60), actor_kind: 'user', actor_id: id('usr', 1), workspace_id: null, project_id: null, action, resource, before, after, source: '203.0.113.7', request_id: id('req', seq),
})
const log = (seq: number, level: string, event: string, fields: LogEntry['fields']): LogEntry => ({ seq, at: at(100 - seq), level, target: 'mailculvert', event, fields })
const list = <T>(items: T[]) => ({ items, next_cursor: null })

/** What the pages for one message, the audit trail, the log, domains and developers ask for. */
export const operating: Answer = (call, url, route) => {
  if (call === 'GET /audit') {
    const all = [entry(3, 'account.state', id('acc', 1), { state: 'tested' }, { state: 'enabled' }), entry(2, 'message.reveal', id('msg', 3), null, null), entry(1, 'credential.create', id('key', 1), null, { name: 'Shop', kind: 'smtp', allowed_senders: ['@example.com'], delivery_mode: 'durable' })]
    return list(all.filter((e) => e.action.startsWith(url.searchParams.get('action') ?? '')))
  }
  if (call === 'GET /audit/chain') return { checked_at: at(3000), duration_ms: 84, intact: true, entries: 4182, broken_at: null }
  if (call === 'POST /audit/chain') return { checked_at: at(0), duration_ms: 84, intact: false, entries: 4182, broken_at: 97 }
  if (call === 'GET /logs') {
    const items = [log(3, 'WARN', 'delivery.attempt.finished', { account: 'Primary SES', outcome: 'throttled', smtp_code: 451 }), log(2, 'INFO', 'smtp.message.accepted', { message_id: id('msg', 3), size: 4203 }), log(1, 'ERROR', 'metrics.unavailable', { reason: 'connection refused' })]
    return { ...list(items.filter((e) => e.event.startsWith(url.searchParams.get('event') ?? ''))), dropped_events: 12, kept_from: at(100) } satisfies RecentLogs
  }
  if (call === 'GET /domains') return list<SendingDomain>([
    { workspace_id: null, domain: 'example.com', providers: ['ses', 'resend'], report: { checked_at: at(4000), age_seconds: 4000, selectors: ['resend'], findings: [
      { check: 'spf', status: 'pass', code: 'spf_ok', name: 'example.com', record: 'v=spf1 include:amazonses.com ~all', message: 'SPF allows Amazon SES.', publish: null },
      { check: 'dmarc', status: 'fail', code: 'dmarc_missing', name: '_dmarc.example.com', record: null, message: 'There is no DMARC record.', publish: { name: '_dmarc.example.com', kind: 'TXT', value: 'v=DMARC1; p=none; rua=mailto:dmarc@example.com', note: 'Start with p=none and read the reports before you make it stricter.' } }],
      setup: [{ provider: 'resend', records: [{ name: 'send.example.com', kind: 'MX', value: null, note: 'The value is shown in the Resend dashboard.' }], sources: ['https://resend.com/docs/dashboard/domains/introduction'] }] } },
    { workspace_id: null, domain: 'a-rather-long-subdomain.notifications.example.org', providers: ['smtp'], report: null }])
  if (call === 'POST /domains/diagnose') return { workspace_id: null, domain: 'example.com', providers: ['ses'], report: null }
  if (call === 'GET /session/filters') return list<SavedFilter>([{ id: id('flt', 1), name: 'Throttled today', filter: { outcome: 'throttled' }, created_at: at(9000) }])
  if (call === 'POST /session/filters') return { id: id('flt', 2) }
  if (call === `GET /messages/${unknownMessage}/content`) return {
    subject: 'Your code is on its way', headers: [{ name: 'Subject', value: 'Your code is on its way' }], text: 'Your code is on its way.', html: '<h1>Hello</h1><p>Your code is on its way.</p>', blocked_images: 2,
    attachments: [{ name: 'terms.pdf', content_type: 'application/pdf', size_bytes: 24000 }], truncated: false } satisfies MessageContent
  if (call === `GET /accounts/${id('acc', 3)}/events`) return { supported: true, configured: false, address: 'https://mail.example.com/webhooks/acc_3/a-long-secret-part-of-the-address', last_event_at: null, refused_calls: 3, sns_topics: null, version: 7 } satisfies AccountEvents
  if (call === `PUT /accounts/${id('acc', 3)}/events` || call.endsWith('/rotate')) {
    if (call.startsWith('PUT') && route.request().headers()['if-match'] !== '"7"') throw new Error('the delivery reports were saved without their version')
    return call.startsWith('PUT') ? {} : { username: 'mc_smtp_abc', secret: 'the-new-secret', smtp_endpoint: null, credential: { id: id('key', 1), project_id: id('prj', 1), environment: 'production', kind: 'smtp', name: 'Shop backend', created_at: at(9), expires_at: null, previous_expires_at: at(-86_400), revoked_at: null } }
  }
  return undefined
}
