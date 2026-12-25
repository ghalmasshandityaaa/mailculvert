import { AlertTriangle, Ban, CheckCheck, Check, CircleDashed, CircleHelp, Clock, Loader2, Pause, X, type LucideIcon } from 'lucide-react'
import { humanize } from '@/lib/format'
import { cn } from '@/lib/utils'

type Look = { icon: LucideIcon; tone: string; label?: string }

const muted = 'text-muted-foreground'
const looks: Record<string, Look> = {
  queued: { icon: CircleDashed, tone: muted },
  scheduled: { icon: Clock, tone: muted },
  sending: { icon: Loader2, tone: 'text-info' },
  deferred: { icon: Clock, tone: 'text-warning', label: 'Waiting to retry' },
  // Accepted is deliberately not shown as delivered: only a provider event proves delivery.
  provider_accepted: { icon: Check, tone: 'text-success', label: 'Accepted by provider' },
  accepted: { icon: Check, tone: 'text-success' },
  delivered: { icon: CheckCheck, tone: 'text-success' },
  partial: { icon: AlertTriangle, tone: 'text-warning', label: 'Partly accepted' },
  unknown: { icon: CircleHelp, tone: 'text-warning', label: 'Outcome unknown' },
  held: { icon: CircleHelp, tone: 'text-warning' },
  throttled: { icon: Clock, tone: 'text-warning' },
  quota_exhausted: { icon: Clock, tone: 'text-warning' },
  transient_rejection: { icon: Clock, tone: 'text-warning', label: 'Temporary rejection' },
  pre_submission_failure: { icon: X, tone: 'text-destructive', label: 'Not handed over' },
  auth_failure: { icon: X, tone: 'text-destructive', label: 'Sign-in failed' },
  permanent_rejection: { icon: X, tone: 'text-destructive', label: 'Rejected' },
  policy_denied: { icon: Ban, tone: 'text-destructive', label: 'Refused by policy' },
  bounced: { icon: X, tone: 'text-destructive' },
  complained: { icon: AlertTriangle, tone: 'text-destructive', label: 'Marked as spam' },
  rejected: { icon: X, tone: 'text-destructive' },
  failed: { icon: X, tone: 'text-destructive' },
  dead: { icon: X, tone: 'text-destructive', label: 'Dead letter' },
  suppressed: { icon: Ban, tone: muted },
  expired: { icon: Clock, tone: 'text-destructive' },
  paused: { icon: Pause, tone: 'text-warning' },
  leased: { icon: Loader2, tone: 'text-info', label: 'Being sent' },
  revoked: { icon: Ban, tone: muted },
  cancelled: { icon: Ban, tone: muted },
  enabled: { icon: Check, tone: 'text-success' },
  tested: { icon: Check, tone: 'text-info', label: 'Tested, not enabled' },
  draft: { icon: CircleDashed, tone: muted },
  draining: { icon: Clock, tone: 'text-warning' },
  disabled: { icon: Ban, tone: muted },
  healthy: { icon: Check, tone: 'text-success' },
  degraded: { icon: AlertTriangle, tone: 'text-warning' },
  unhealthy: { icon: X, tone: 'text-destructive' },
}

/** State as icon and words, so it never depends on color alone. */
export function StateLabel({ state, className }: { state: string; className?: string }) {
  const look = looks[state] ?? { icon: CircleHelp, tone: muted }
  const Icon = look.icon
  return (
    <span className={cn('inline-flex items-center gap-1.5 whitespace-nowrap', look.tone, className)}>
      <Icon aria-hidden className={cn('size-3.5 shrink-0', state === 'sending' && 'animate-spin')} />
      {look.label ?? humanize(state)}
    </span>
  )
}
