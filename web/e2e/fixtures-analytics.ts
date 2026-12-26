import type { CostEstimate, Incident, MessageCounts, MetricAnomaly, MetricAnswer, MetricPoint, Overview, Page, RuntimeReading } from '../src/lib/types'
import { at, id, type Answer } from './fixtures'

const hour = 3_600_000
const units: Record<string, string> = { accepted_messages: 'messages', attempts: 'attempts', delivered: 'recipients', delivery_rate: 'ratio', attempt_latency_p95: 'milliseconds' }

const counts = (from: string, to: string, accepted: number): MessageCounts => ({
  from, to, accepted, delivered: accepted - 390, provider_accepted: 300, partial: 4, failed: 61, unknown: 3, waiting: 22,
  states: { delivered: accepted - 391, complained: 1, provider_accepted: 300, partial: 4, bounced: 48, rejected: 11, expired: 2, unknown: 3, queued: 20, deferred: 2 },
})

export const overview = (): Overview => ({
  messages: counts(at(86_400), at(0), 18_422),
  messages_before: counts(at(172_800), at(86_400), 17_905),
  waiting: [{ class: 'otp', messages: 3, oldest_at: at(41) }, { class: 'transactional', messages: 1862, oldest_at: at(5400) }],
  blocked_accounts: [
    { id: id('acc', 2), name: 'Brevo backup', provider: 'brevo', state: 'enabled', blocked_reasons: ['breaker_open', 'sender_not_verified'] },
    { id: id('acc', 3), name: 'Resend', provider: 'resend', state: 'draft', blocked_reasons: ['account_not_enabled'] },
  ],
  low_limits: [
    { id: id('lim', 1), owner: { kind: 'account', id: id('acc', 1) }, purpose: 'cap', unit: 'recipients', cap: 50_000, period: { kind: 'day', zone: 'UTC', at: '00:00:00' }, version: 1, is_shared: false, consumed: 40_800, reserved: 0, elsewhere: 0, kept_free: 0, provider_reading: null, remaining: 9200, next_reset_at: at(-20_000), exhausted_at: at(-9000) },
    { id: id('lim', 3), owner: { kind: 'account', id: id('acc', 2) }, purpose: 'cap', unit: 'recipients', cap: 300, period: { kind: 'day', zone: 'UTC', at: '00:00:00' }, version: 1, is_shared: true, consumed: null, reserved: null, elsewhere: null, kept_free: null, provider_reading: null, remaining: 12, next_reset_at: at(-20_000), exhausted_at: null },
  ],
  account_troubles: [
    { account_id: id('acc', 2), account_name: 'Brevo backup', outcome: 'throttled', attempts: 312, messages: 118, last_at: at(240) },
    { account_id: id('acc', 1), account_name: 'Primary SES', outcome: 'unknown', attempts: 3, messages: 3, last_at: at(700) },
  ],
  problems: [{ name: 'metrics_unavailable', detail: 'The metrics database does not answer. Mail goes on, and the numbers follow when it is back.', since: at(900) }],
})

const incident = (): Incident => ({
  id: id('inc', 1), condition: 'account_unhealthy', title: 'Sending account is unhealthy', severity: 'critical', state: 'open', name: 'Brevo backup',
  subject: { kind: 'account', id: id('acc', 2), scope: {}, class: null }, detail: 'Its last 10 attempts failed.', rule: 'Accounts', opened_at: at(1900), acknowledged_at: null, escalated_at: null, resolved_at: null,
})

/** 24 hours: a gap in the ninth, few samples in the fourteenth, and the last one is not over. */
export function metrics(params: URLSearchParams): MetricAnswer {
  const measure = params.get('measure') ?? ''
  const unit = units[measure] ?? 'recipients'
  const end = Math.ceil(Date.now() / hour) * hour
  const isWhole = params.has('to')
  const answer = (days: number, keys: string[][]): MetricAnswer => {
    const time = (i: number) => new Date(end - days * 24 * hour - (24 - i) * hour).toISOString()
    const point = (i: number, line: number): MetricPoint => {
      const count = Math.round((500 + 300 * Math.sin(i / 3)) / (line + 1)) + days * 25
      const base = { from: time(i), to: time(i + 1), sample: count }
      if (days === 0 && i === 8) return { ...base, value: null, sample: 0, note: 'gap' }
      if (unit !== 'messages' && days === 0 && i === 13) return { ...base, value: null, sample: 7, note: 'too_few' }
      const value = unit === 'ratio' ? 0.9 + (count % 90) / 1000 : unit === 'milliseconds' ? count * 3 : count
      return { ...base, value, note: days === 0 && i === 23 && !isWhole ? 'partial' : null }
    }
    const total = (line: number): MetricPoint => ({ from: time(0), to: time(24), value: unit === 'ratio' ? 0.9421 : unit === 'milliseconds' ? 1840 : Math.round(12_345 / (line + 1)) - days * 1000, sample: 12_345, note: days ? null : isWhole ? null : 'gap' })
    return {
      measure, unit, from: time(0), to: time(24), time_zone: params.get('time_zone') ?? 'UTC', complete_to: days ? time(24) : at(20), complete_from: at(9_000_000),
      gaps: days ? [] : [{ from: time(8), to: time(9), reason: 'dropped', events: 340 }],
      group_by: params.get('group_by')?.split(',') ?? [], total: total(0), omitted_series: keys.length > 1 ? 2 : 0, folded: keys.length > 1, comparison: null,
      series: keys.map((key, line) => ({ key, total: total(line), change: null, points: Array.from({ length: 24 }, (_, i) => point(i, line)) })),
      reporting: measure === 'delivery_rate' ? { accounts: 3, silent_accounts: 1, recipients: 9000, silent_recipients: 1200 } : null,
    }
  }
  const keys = { class: [['transactional'], ['otp'], ['marketing']], account: [[id('acc', 1)], [id('acc', 2)], [id('acc', 3)]] }[params.get('group_by') ?? ''] ?? [[]]
  const now = answer(0, keys)
  if (!params.has('compare')) return now
  return { ...now, series: now.series.map((s) => ({ ...s, change: isWhole ? 0.124 : null })), comparison: answer(1, keys) }
}

const anomaly = (): MetricAnomaly => ({ from: new Date(Math.floor(Date.now() / hour - 1) * hour).toISOString(), to: new Date(Math.floor(Date.now() / hour) * hour).toISOString(), verdict: 'high', value: 1204, usual: 610, score: 9.1, weeks: 7 })

const cost = (reference: string | null): CostEstimate => ({
  from: at(86_400), to: at(0), confidence: 'low', doubts: ['unpriced', 'unknown_outcomes'], totals: [{ micros: 1_842_200, currency: 'USD' }, { micros: 420_000, currency: 'EUR' }],
  accounts: [
    { account_id: id('acc', 1), attempts: 18_422, charged_units: 18_422, cost: { micros: 1_842_200, currency: 'USD' } },
    { account_id: id('acc', 2), attempts: 840, charged_units: 840, cost: { micros: 420_000, currency: 'EUR' } },
    { account_id: id('acc', 3), attempts: 12, charged_units: null, cost: null },
  ],
  saving: reference === null ? null : { reference_account_id: reference, micros: -230_500, currency: 'USD', left_out: [id('acc', 2), id('acc', 3)] },
})

const reading = (gauge: string, origin: string, value: number | null, reason: string | null = null): RuntimeReading => ({ gauge, origin, value, reason })
const runtime: RuntimeReading[] = [
  reading('cpu_cores', 'process', 0.42), reading('cpu_cores', 'container', null, 'needs two readings'), reading('memory_bytes', 'process', 184_000_000),
  reading('memory_limit_bytes', 'container', null, 'no limit is set'), reading('memory_limit_bytes', 'host', 16_600_000_000), reading('disk_free_bytes', 'host', 212_000_000_000),
  reading('uptime_seconds', 'process', 262_000), reading('smtp_sessions', 'process', 0), reading('workers_busy', 'process', 7), reading('queue_depth', 'process', 1865),
]
const page = <T,>(items: T[]): Page<T> => ({ items, next_cursor: null })

export const analytics: Answer = (call, { searchParams }) => {
  if (call === 'GET /overview') return overview()
  if (call === 'GET /incidents' && searchParams.get('state') === 'open') return page([incident()])
  if (call === 'GET /problems') return page(overview().problems)
  if (call === 'GET /metrics') return metrics(searchParams)
  if (call === 'GET /metrics/anomaly') return anomaly()
  if (call === 'GET /metrics/cost') return cost(searchParams.get('reference_account_id'))
  if (call === 'GET /metrics/runtime') return page(runtime)
  return undefined
}
