import { formatBytes, humanize } from './format'
import type { Account, Period, ProviderManifest, QuotaGroup, QuotaLimit } from './types'

export const periodNames: Record<Period['kind'], string> = {
  second: 'per second', minute: 'per minute', hour: 'per hour', rolling_24_hours: 'in any 24 hours',
  day: 'per day', week: 'per week', month: 'per month', custom: 'per custom period', sliding: 'in a sliding window',
}
export const amount = (limit: QuotaLimit, value: number) => (limit.unit === 'bytes' ? formatBytes(value) : value.toLocaleString())

export function describePeriod(period: Period): string {
  if (period.kind === 'sliding') return period.length % 60 ? `in any ${period.length} seconds` : `in any ${period.length / 60} minutes`
  if (period.kind === 'week') return `per week from ${humanize(period.starts_on)}, ${period.zone} time`
  if (period.kind === 'custom') {
    const [unit, number] = Object.entries(period.every)[0] ?? []
    return `every ${number} ${unit}, counted from ${period.first}, ${period.zone} time`
  }
  return 'zone' in period ? `${periodNames[period.kind]}, ${period.zone} time` : periodNames[period.kind]
}
export const describeLimit = (l: QuotaLimit) => `${amount(l, l.cap)} ${l.unit === 'bytes' ? '' : `${l.unit} `}${describePeriod(l.period)}`

/** A limit that the provider counts too, so that others can use it up. */
export const isCountedByProvider = ({ owner }: Pick<QuotaLimit, 'owner'>) => ['account', 'provider', 'quota_group'].includes(owner.kind)

/** The provider that the gateway can ask how much of the limit is used. That works only over HTTP. */
export function askableProvider({ owner }: Pick<QuotaLimit, 'owner'>, accounts: Account[], groups: QuotaGroup[], providers: ProviderManifest[]): ProviderManifest | undefined {
  const members = owner.kind === 'account' ? [owner.id] : owner.kind === 'quota_group' ? groups.find((g) => g.id === owner.id)?.account_ids ?? [] : []
  const account = accounts.find((a) => members.includes(a.id) && a.settings.transport === 'http')
  return providers.find((p) => p.kind === account?.provider && p.usage)
}

/** What the form for a limit adds to its change. What is left out stays. */
export const readProviderFields = (form: FormData, limit: QuotaLimit, provider?: ProviderManifest) => ({
  ...(isCountedByProvider(limit) && { kept_free: Number(form.get('kept_free')) }),
  ...(provider && { follows_provider: form.has('follows_provider') }),
})
