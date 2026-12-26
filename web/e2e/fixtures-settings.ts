import { at, id, type Answer } from './fixtures'
import type { CurrentSettings, GatewaySettings, ImportedConfiguration, SettingsEffects, SettingsVersion, StartupValue, TlsCertificate } from '../src/lib/types'

export const values: GatewaySettings = {
  retention: { body_days: 30, history_days: 90, quarantine_days: 30, sign_in_days: 90, log_days: 14, audit_days: null },
  delivery: { workers: 32, attempt_timeout_seconds: 3600, connect_timeout_seconds: 15, default_max_attempts: 12, default_max_elapsed_seconds: 345_600, max_message_bytes: 33_554_432, disk_reserve_mb: 512 },
  smtp: { max_sessions: 512, max_sessions_per_address: 100, sign_in_timeout_seconds: 60, command_timeout_seconds: 100, data_timeout_seconds: 180, message_timeout_seconds: 1800 },
  dashboard: { session_idle_minutes: 60, session_hours: 12, time_zone: 'Asia/Jakarta' },
}
export const current = (more: Partial<CurrentSettings> = {}): CurrentSettings => ({
  version: 3, settings: values, changed_by: id('usr', 1), changed_at: at(9000), reason: 'Office moved to Jakarta', pinned: [{ path: 'delivery.workers', value: 4, key: 'workers' }], ...more,
})
const version = (n: number, reason: string, changed_by: string, differences: SettingsVersion['differences']): SettingsVersion => ({ version: n, settings: values, changed_by, changed_at: at(90_000 * (4 - n)), reason, differences })

/** The differences as the server finds them, and what a shorter retention deletes. */
function effectsOf(changes: Record<string, Record<string, unknown>>): SettingsEffects {
  const old = values as Record<string, Record<string, unknown>>
  const differences = Object.entries(changes).flatMap(([section, names]) => Object.entries(names).map(([name, after]) => ({ path: `${section}.${name}`, before: old[section]?.[name], after })))
  return { differences, effects: Number(changes.retention?.body_days ?? 30) < 30 ? [{ kind: 'bodies_deleted', count: 1204 }, { kind: 'audit_entries_deleted', count: 1 }] : [] }
}

const startup = (key: string, value: string | null, source: StartupValue['source'] = 'default', change: StartupValue['change'] = 'restart'): StartupValue => ({ key, value, source, change })
export const plan = (): ImportedConfiguration => ({
  fingerprint: 'f00d',
  items: [
    { kind: 'settings', action: 'change', name: '', differences: [{ path: 'retention.body_days', before: 30, after: 9 }] },
    { kind: 'account', action: 'keep', name: 'Main relay', differences: [] },
    { kind: 'account', action: 'create', name: 'Acme / Brevo marketing', differences: [] },
    { kind: 'policy', action: 'change', name: 'Production mail', differences: [{ path: 'pools[Urgent].strategy', before: 'priority', after: 'weighted_round_robin' }] },
    { kind: 'limit', action: 'create', name: 'Acme / Storefront', differences: [] },
  ],
  effects: [{ kind: 'bodies_deleted', count: 870 }],
})
export const certificate = (managed: Partial<NonNullable<TlsCertificate['managed']>> = {}): TlsCertificate => ({
  source: 'managed', names: ['mail.example.com'], expires_at: at(-86_400 * 20),
  managed: { state: 'failing', authority: 'https://acme-v02.api.letsencrypt.org/directory', names: ['mail.example.com', 'smtp.example.com'], last_error: 'smtp.example.com: another server answered on port 80.', failed_at: at(1800), next_attempt_at: at(-5400), ...managed },
})

export const settings: Answer = (call, _url, route) => {
  switch (call) {
    case 'GET /settings': return current()
    case 'POST /settings/preview': {
      const body = route.request().postDataJSON() as { changes?: Record<string, Record<string, unknown>>; version?: number }
      return effectsOf(body.changes ?? { retention: { body_days: 14 } })
    }
    case 'GET /settings/versions': return { items: [
      version(3, 'Office moved to Jakarta', id('usr', 1), [{ path: 'dashboard.time_zone', before: 'UTC', after: 'Asia/Jakarta' }]),
      version(2, 'Auditors want everything', id('usr', 2), [{ path: 'retention.audit_days', before: 730, after: null }, { path: 'smtp.command_timeout_seconds', before: 300, after: 100 }]),
      version(1, 'First setup', 'sva_deployment', [{ path: 'smtp.max_sessions_per_address', before: 64, after: 100 }]),
    ], next_cursor: null }
    case 'GET /settings/startup': return { items: [
      startup('data_dir', '/data'), startup('http_listen', '0.0.0.0:8080', 'default', 'restart_and_ports'), startup('public_host', 'mail.example.com', 'file'), startup('acme_names', null),
      startup('database_url', 'set', 'variable'), startup('workers', '4', 'variable'), startup('trusted_proxies', '10.0.0.0/8, fd00::/8', 'file'),
    ], next_cursor: null }
    case 'GET /configuration/export': return { format: 1, names: {}, settings: values, accounts: [], policies: [], limits: [] }
    case 'POST /configuration/import/preview': case 'POST /configuration/import': return plan()
    case 'GET /certificate': return { source: 'generated', names: ['mailculvert.localhost'], expires_at: at(-86_400 * 300), managed: null } satisfies TlsCertificate
  }
}
