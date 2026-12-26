import { formatBytes } from './format'
import type { Period, QuotaLimit } from './types'

export const periodNames: Record<Period['kind'], string> = {
  second: 'per second', minute: 'per minute', hour: 'per hour', rolling_24_hours: 'in any 24 hours',
  day: 'per day', week: 'per week', month: 'per month', custom: 'per custom period', sliding: 'in a sliding window',
}
export const amount = (limit: QuotaLimit, value: number) => (limit.unit === 'bytes' ? formatBytes(value) : value.toLocaleString())

export function describePeriod(period: Period): string {
  if (period.kind === 'sliding') return `in any ${period.length / 60} minutes`
  return 'zone' in period ? `${periodNames[period.kind]}, ${period.zone} time` : periodNames[period.kind]
}
export const describeLimit = (l: QuotaLimit) => `${amount(l, l.cap)} ${l.unit === 'bytes' ? '' : `${l.unit} `}${describePeriod(l.period)}`
