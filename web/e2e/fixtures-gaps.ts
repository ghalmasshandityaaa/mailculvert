import { at, id, type Answer } from './fixtures'
import { limit } from './fixtures-tenancy'
import type { ExpiringCredential, LimitAdjustment, LimitPeriod, MetricsDatabase, Page, QuotaLimit, QueuedJob, ReplayResult, RoutingPolicy } from '../src/lib/types'

const page = <T>(items: T[], next_cursor: string | null = null): Page<T> => ({ items, next_cursor })
const database = (extra: Partial<MetricsDatabase> = {}): MetricsDatabase => ({ database_id: 'mdb_1', problem: null, waiting_events: 0, oldest_waiting_at: null, latest_move: null, ...extra })
const move = () => ({ state: 'running', target: 'postgres at db.internal', started_at: at(300), finished_at: null, rows_total: 91_000, rows_done: 40_000, problem: null })
export const movingMetrics = () => database({ latest_move: move(), waiting_events: 1204, oldest_waiting_at: at(300) })
export const lostMetrics = () => database({ problem: { name: 'metrics_lost', detail: 'The file metrics.db is gone.', since: at(900) }, latest_move: { ...move(), state: 'failed', finished_at: at(1000), problem: 'The connection was lost.' } })

/** What the other pages ask for, when nothing of it needs attention. */
export const gaps: Answer = (call) => {
  if (call === 'GET /credentials/expiring') return page<ExpiringCredential>([])
  if (call === 'GET /metrics/database') return database()
  if (/^GET \/workspaces\/[^/]+\/security$/.test(call)) return { require_second_factor: false }
}

const custom: QuotaLimit['period'] = { kind: 'custom', zone: 'Asia/Jakarta', first: '2026-01-31', at: '06:30:15', every: { months: 3 } }
export const limits = (): QuotaLimit[] => [
  limit(1, 'account', id('acc', 1), { period: { kind: 'week', zone: 'UTC', starts_on: 'sunday', at: '06:30:15' } }),
  limit(2, 'project', id('prj', 1), { period: custom }),
  limit(3, 'account', id('acc', 2), { period: { kind: 'sliding', length: 100 } }),
  limit(4, 'account', id('acc', 2), { purpose: 'free_allowance', unit: 'messages', cap: 300, consumed: 120, remaining: 180, period: { kind: 'day', zone: 'UTC', at: '00:00:00' } }),
  limit(5, 'account', id('acc', 1), { period: { kind: 'rolling_24_hours' } }),
]
const policy = (n: number, workspace: number, name: string, bindings: RoutingPolicy['bindings']): RoutingPolicy => ({ id: id('rte', n), workspace_id: id('wsp', workspace), name, version: 9, active_version: 4, latest_version: 4, bindings })
const planned = (): QueuedJob => ({ id: id('job', 90), message_id: id('msg', 50), project_id: id('prj', 1), environment: 'production', class: 'transactional', state: 'scheduled', reason: null, next_attempt_at: at(-90_000), expires_at: at(-180_000), first_attempt_at: null, attempt_count: 0, requested_order: null, paused: false, created_at: at(60) })
const replay = (n: number, refusal: ReplayResult['refusal'], replay_id: string | null = null): ReplayResult => ({ message_id: id('msg', n), can_replay: refusal === null, refusal, recipients: refusal ? 0 : 1, replay_id })

/** One of everything that the pages can show. */
export const full: Answer = (call, url, route) => {
  switch (call) {
    case 'GET /limits': return page(limits())
    case `GET /limits/${id('lim', 1)}/history`: return page<LimitPeriod>([{ at: at(100_000), consumed: 38_000, reserved: 12, elsewhere: 400 }, { at: at(700_000), consumed: 49_100, reserved: 0, elsewhere: 0 }])
    case `GET /limits/${id('lim', 1)}/adjustments`: return page<LimitAdjustment>([{ id: id('adj', 1), at: at(9000), delta: -500, source: 'operator', reason: 'Counted twice after the restore', actor: id('usr', 1) }])
    case 'GET /policies': return page([
      policy(1, 1, 'Production mail', [{ project_id: id('prj', 1), environment: 'production' }]),
      policy(2, 1, 'Quiet hours', []),
    ])
    case 'GET /credentials/expiring': return page<ExpiringCredential>([
      { kind: 'service_account_token', id: id('tok', 1), name: 'CI', scope: { workspace_id: id('wsp', 1) }, expires_at: at(-86_400 * 3) },
      { kind: 'smtp', id: id('key', 1), name: 'Shop backend', scope: { workspace_id: id('wsp', 1), project_id: id('prj', 1), environment: 'production' }, expires_at: at(-86_400 * 9) },
      { kind: 'previous_secret', id: id('key', 1), name: 'Shop backend', scope: { workspace_id: id('wsp', 1), project_id: id('prj', 1), environment: 'production' }, expires_at: at(-86_400) },
    ])
    case 'GET /queue/jobs': return url.searchParams.get('state') === 'scheduled' ? page([planned()]) : undefined
    case 'POST /replays/preview': case 'POST /replays': {
      const isDone = call === 'POST /replays'
      const { filter } = route.request().postDataJSON() as { filter?: { cursor: string | null } }
      if (!filter) return undefined
      return filter.cursor ? page([replay(43, null, isDone ? id('msg', 63) : null)]) : page([replay(41, null, isDone ? id('msg', 61) : null), replay(42, 'already_replayed', id('msg', 50))], 'part-2')
    }
    case 'GET /metrics/database': return movingMetrics()
    case `GET /workspaces/${id('wsp', 1)}/security`: return { require_second_factor: true }
  }
}
