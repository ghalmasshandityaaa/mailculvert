import { at, id, type Answer } from './fixtures'
import type { AlertChannel, AlertChannelKind, Alerting, AlertRule, Incident, IncidentReport, InAppNotice, Inputs, QuarantinedMessage, Source, SourceField, SourceKind } from '../src/lib/types'

const field = (name: string, label: string, extra: Partial<SourceField> = {}): SourceField => ({ name, label, kind: 'text', required: true, secret: false, default: null, min: null, max: null, options: [], ...extra })
const tls = field('tls', 'Encryption', { kind: 'select', options: [{ value: 'verify', label: 'TLS with a verified certificate' }, { value: 'none', label: 'None, inside your own network only' }] })
const sourceKinds: SourceKind[] = [
  { kind: 'rabbitmq', name: 'RabbitMQ', reads_local_file: false, advice: 'Use a quorum queue with x-delivery-limit set to -1: with its usual limit RabbitMQ itself deletes a message that came back too often. Every message needs a message_id.', fields: [
    field('host', 'Host'), field('port', 'Port', { kind: 'port', required: false, default: '5671' }), tls, field('certificate_authorities', 'Certificate authorities to trust besides the public ones', { kind: 'certificates', required: false }),
    field('username', 'Username'), field('password', 'Password', { secret: true }), field('virtual_host', 'Virtual host', { required: false, default: '/' }), field('queue', 'Queue'), field('dead_letter_queue', 'Queue for refused messages', { required: false })] },
  { kind: 'nats', name: 'NATS Core (messages can be lost)', reads_local_file: false, advice: 'At most once: messages published while the gateway is down, disconnected, paused or busy are lost.', fields: [field('host', 'Host'), field('port', 'Port', { kind: 'port', required: false, default: '4222' }), tls, field('username', 'Username'), field('password', 'Password', { secret: true }), field('subject', 'Subject')] },
  { kind: 'webhook', name: 'Signed webhook', reads_local_file: false, advice: 'Sign as in the Standard Webhooks specification. The sender repeats a delivery until it gets a 2xx status, with the same id.', fields: [
    field('tolerance_seconds', 'Accepted age of a signature, in seconds', { kind: 'seconds', required: false, default: '300', min: 30, max: 3600 }), field('secret', 'Signing secret', { secret: true }), field('previous_secret', 'Previous signing secret', { secret: true, required: false })] },
]

const source = (n: number, kind: string, name: string, extra: Partial<Source>): Source => ({
  id: id('src', n), workspace_id: id('wsp', 1), project_id: id('prj', 1), environment: 'production', kind, name, settings: {}, secrets_set: ['password'], allow_internal_destination: false, senders: ['@example.com'], null_sender: false,
  classes: ['transactional'], max_size: 26_214_400, max_recipients: 100, concurrency: 4, prefetch: 20, rate_per_second: null, enabled: true, paused: false, endpoint: null, loss_warning: null, status: 'running',
  health: { since: at(90_000), problem: null, lag: 12, in_flight: 3, accepted: 18_204, duplicates: 12, refused: 3, retried: 40, last_accepted_at: at(20), lost: null }, ...extra,
})
const broker = { host: 'mq.example.com', tls: 'verify', username: 'app', queue: 'mail' }
const inputs = (): Inputs => ({ version: 7, smtp: true, rest: false, sources: [
  source(1, 'rabbitmq', 'Order queue', { settings: broker }),
  source(2, 'nats', 'Notifications', { settings: { ...broker, subject: 'mail.out' }, status: 'failing', loss_warning: 'NATS Core keeps nothing: messages published while the gateway is down, disconnected, paused or busy are lost. Use NATS JetStream if none may be lost.',
    health: { since: at(90_000), problem: 'The server refused the sign-in.', lag: null, in_flight: 0, accepted: 210, duplicates: 0, refused: 0, retried: 0, last_accepted_at: at(4000), lost: 17 } }),
  source(3, 'webhook', 'Partner webhook', { secrets_set: ['secret'], endpoint: `/v1/sources/${id('src', 3)}/messages`, status: 'paused', paused: true, health: null }),
  source(4, 'rabbitmq', 'Old invoices', { settings: { ...broker, queue: 'invoices' }, enabled: false, status: 'disabled', health: null }),
] })
const quarantine = (): QuarantinedMessage[] => [
  { id: id('evt', 91), source_id: id('src', 1), source_name: 'Order queue', project_id: id('prj', 1), environment: 'production', code: 'sender_not_authorized', reason: 'The sender is not allowed for this source.', size_bytes: 5120, at: at(700) },
  { id: id('evt', 90), source_id: id('src', 9), source_name: 'Trial', project_id: id('prj', 1), environment: 'production', code: 'validation_failed', reason: 'The document does not follow the contract.', size_bytes: 210, at: at(90_000) },
]

const channelField = (name: string, label: string, extra: Partial<AlertChannelKind['fields'][number]> = {}): AlertChannelKind['fields'][number] => ({ name, label, kind: 'text', required: true, secret: false, options: [], ...extra })
const channelKinds: AlertChannelKind[] = [
  { kind: 'smtp', name: 'Email through its own server', advice: 'Use a server and a sign-in that no sending account of the gateway uses.', may_be_internal: true, is_email: true, fields: [
    channelField('host', 'Host'), channelField('port', 'Port', { kind: 'port' }), channelField('tls', 'Encryption', { kind: 'select', options: [{ value: 'implicit', label: 'TLS from the start' }, { value: 'starttls', label: 'STARTTLS' }] }),
    channelField('username', 'Username', { required: false }), channelField('password', 'Password', { required: false, secret: true }), channelField('from', 'Sender address')] },
  { kind: 'gateway', name: 'Email through the gateway', advice: 'It stops when the gateway cannot deliver. A rule about delivery needs another channel.', may_be_internal: false, is_email: true, fields: [
    channelField('workspace_id', 'Workspace'), channelField('project_id', 'Project'), channelField('environment', 'Environment', { kind: 'select', options: [{ value: 'production', label: 'Production' }, { value: 'staging', label: 'Staging' }] }), channelField('from', 'Sender address')] },
  { kind: 'slack', name: 'Slack', advice: 'Create an app with an incoming webhook for the Slack channel.', may_be_internal: false, is_email: false, fields: [channelField('webhook_url', 'Webhook URL', { secret: true })] },
]
const channel = (n: number, kind: AlertChannel['kind'], name: string, settings: AlertChannel['settings'], secrets_set: string[]): AlertChannel => ({ id: id('ach', n), scope: {}, kind, name, settings, secrets_set, allow_internal_destination: false })
const rule = (n: number, name: string, extra: Partial<AlertRule>): AlertRule => ({ id: id('alr', n), scope: {}, name, enabled: true, severity: 'warning', condition: { kind: 'account_unhealthy' }, hold_seconds: 120, clear_seconds: 300, notify: [{ kind: 'in_app' }], escalate_after_seconds: null, escalate_to: [], remind_every_seconds: null, ...extra })
const alerting = (): Alerting => ({
  version: 5,
  rules: [
    rule(1, 'One-time codes waiting', { severity: 'critical', condition: { kind: 'oldest_queued', class: 'otp', seconds: 60 }, hold_seconds: 30, notify: [{ kind: 'in_app' }, { kind: 'channel', channel: id('ach', 1) }], escalate_after_seconds: 900, escalate_to: [{ kind: 'contact', channel: id('ach', 2), address: 'oncall@example.com' }] }),
    rule(2, 'Account unhealthy', { notify: [{ kind: 'in_app' }, { kind: 'members', channel: id('ach', 3), role: { builtin: 'operator' } }] }),
    rule(3, 'Quota running low', { condition: { kind: 'quota_low', remaining_percent: 10, runs_out_within_minutes: 60 }, hold_seconds: 60 }),
    rule(4, 'Budget reached', { condition: { kind: 'budget_reached', percent: 100 }, enabled: false }),
  ],
  channels: [
    channel(1, 'slack', 'Operations room', {}, ['webhook_url']),
    channel(2, 'smtp', 'Pager mail', { host: 'smtp.other.example', port: 465, tls: 'implicit', username: 'pager', from: 'alerts@example.com' }, ['password']),
    channel(3, 'gateway', 'Mail to members', { workspace_id: id('wsp', 1), project_id: id('prj', 1), environment: 'production', from: 'alerts@example.com' }, []),
    channel(4, 'slack', 'Unused room', {}, ['webhook_url']),
  ],
  windows: [
    { id: id('mnt', 1), scope: {}, name: 'Database update', zone: 'Europe/Berlin', schedule: { repeats: 'once', from: '2027-01-10T22:00:00', to: '2027-01-11T02:00:00' } },
    { id: id('mnt', 2), scope: { workspace_id: id('wsp', 1), project_id: id('prj', 1), environment: 'production' }, name: 'Nightly import', zone: 'UTC', schedule: { repeats: 'weekly', days: ['monday', 'thursday'], from: '23:00:00', to: '01:00:00' } },
  ],
  concerns: [{ kind: 'only_through_gateway', rule_id: id('alr', 2) }, { kind: 'shares_delivery', channel_id: id('ach', 2) }],
})

const incident = (n: number, extra: Partial<Incident>): Incident => ({
  id: id('inc', n), condition: 'account_unhealthy', title: 'A sending account is not healthy', severity: 'warning', state: 'open', name: 'Brevo backup', subject: { kind: 'account', id: id('acc', 2), scope: {}, class: null },
  detail: 'paused by the gateway after repeated failures', rule: 'Account unhealthy', opened_at: at(1300 * n), acknowledged_at: null, escalated_at: null, resolved_at: null, ...extra,
})
const incidents = (): Incident[] => [
  incident(1, {}),
  incident(2, { condition: 'oldest_queued', title: 'Mail is waiting too long', severity: 'critical', state: 'acknowledged', name: 'Storefront, production', acknowledged_at: at(900), rule: 'One-time codes waiting', detail: '3 waiting for class otp, the oldest for 4 minutes', subject: { kind: 'queue', id: null, class: 'otp', scope: { workspace_id: id('wsp', 1), project_id: id('prj', 1), environment: 'production' } } }),
  incident(3, { condition: 'quota_low', title: 'Sending quota is running low', state: 'resolved', name: 'A quota that the installation shares', subject: null, detail: null, rule: null, resolved_at: at(500) }),
]
const report = (): IncidentReport => ({
  incident: incident(1, {}),
  history: [
    { id: id('evt', 81), at: at(1300), kind: 'opened', actor: null, reason: null },
    { id: id('evt', 82), at: at(400), kind: 'escalated', actor: null, reason: null },
  ],
  deliveries: [
    { id: id('dlv', 1), channel_id: id('ach', 1), address: null, state: 'sent', created_at: at(1299), attempts: 1, trouble: null },
    { id: id('dlv', 2), channel_id: id('ach', 3), address: 'b***@example.com', state: 'failed', created_at: at(1299), attempts: 9, trouble: 'The gateway refused the sender.' },
    { id: id('dlv', 3), channel_id: id('ach', 2), address: 'o***@example.com', state: 'withheld', created_at: at(399), attempts: 0, trouble: null },
  ],
})

export const sources: Answer = (call, url) => {
  const list = (items: unknown[]) => ({ items, next_cursor: null })
  switch (call) {
    case 'GET /source-kinds': return list(sourceKinds)
    case 'GET /inputs': return inputs()
    case 'PATCH /inputs': return { ...inputs(), version: 8 }
    case `POST /sources/${id('src', 1)}/test`: return { ok: false, steps: [{ name: 'connection', status: 'passed', detail: 'Connected to mq.example.com with TLS.', duration_ms: 41 }, { name: 'queue', status: 'failed', detail: 'The queue does not exist.', duration_ms: 6 }] }
    case 'GET /quarantine': return list(quarantine().filter((m) => m.source_id === (url.searchParams.get('source_id') ?? m.source_id)))
    case 'GET /alert-channel-kinds': return list(channelKinds)
    case 'GET /alerts': return alerting()
    case 'PATCH /alerts': return { ...alerting(), version: 6 }
    case `POST /alert-channels/${id('ach', 2)}/test`: return { arrived: false, trouble: 'The server refused the sign-in.' }
    case 'GET /incidents': return list(incidents().filter((i) => i.state === (url.searchParams.get('state') ?? i.state) && i.severity === (url.searchParams.get('severity') ?? i.severity)))
    case `GET /incidents/${id('inc', 1)}`: return report()
    case 'GET /notices': return list(incidents().map((i, n): InAppNotice => ({ id: id('evt', 70 + n), at: at(600 * (n + 1)), kind: n === 2 ? 'resolved' : 'opened', count: n + 1, incident: i })))
  }
}
