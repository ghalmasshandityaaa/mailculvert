import { Check, Minus, X } from 'lucide-react'
import { formatDuration, humanize } from '@/lib/format'
import type { AccountTest } from '@/lib/types'

const stepIcons = { passed: Check, failed: X, skipped: Minus }

export function TestSteps({ steps }: Pick<AccountTest, 'steps'>) {
  return (
    <ol className="divide-y rounded-md border text-sm" aria-label="Test results">
      {steps.map((step) => {
        const Icon = stepIcons[step.status]
        return (
          <li key={step.name} className="flex gap-3 px-3 py-2">
            <Icon aria-hidden className={step.status === 'failed' ? 'mt-0.5 size-4 text-destructive' : step.status === 'passed' ? 'mt-0.5 size-4 text-success' : 'mt-0.5 size-4 text-muted-foreground'} />
            <div className="min-w-0 flex-1">
              <span className="font-medium">{humanize(step.name)}</span> <span className="text-muted-foreground">{step.status}</span>
              <p className="break-words text-muted-foreground">{step.detail}</p>
            </div>
            <span className="text-xs text-muted-foreground tabular-nums">{formatDuration(step.duration_ms)}</span>
          </li>
        )
      })}
    </ol>
  )
}
