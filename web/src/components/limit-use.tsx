import { amount } from '@/lib/limits'
import type { QuotaLimit } from '@/lib/types'

/** What is left of a limit. */
export function LimitUse({ limit }: { limit: QuotaLimit }) {
  const used = limit.cap === 0 ? 100 : Math.min(100, Math.round(((limit.cap - limit.remaining) / limit.cap) * 100))
  const tone = used >= 95 ? 'bg-destructive' : used >= 80 ? 'bg-warning' : 'bg-primary'
  return (
    <div>
      <div className="flex justify-between gap-2 text-xs"><span>{amount(limit, limit.remaining)} left of {amount(limit, limit.cap)}</span><span className="text-muted-foreground tabular-nums">{used}% used</span></div>
      <div aria-hidden className="mt-1 h-1.5 rounded-full bg-muted"><div className={`h-full rounded-full ${tone}`} style={{ width: `${used}%` }} /></div>
    </div>
  )
}
