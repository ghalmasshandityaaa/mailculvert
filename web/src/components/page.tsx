import type { ReactNode } from 'react'
import { FileWarning, Inbox, RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError } from '@/lib/api'
import { formatDateTime } from '@/lib/format'

export function PageHeader({ title, description, actions }: { title: ReactNode; description?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="page-heading">
      <div className="min-w-0">
        <h1>{title}</h1>
        {description && <div className="mt-1.5 max-w-2xl text-sm text-muted-foreground">{description}</div>}
      </div>
      {actions && <div className="flex min-w-0 flex-wrap items-center gap-2">{actions}</div>}
    </header>
  )
}

export function EmptyState({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="vacant">
      <Inbox aria-hidden className="mb-3 size-6 text-muted-foreground" strokeWidth={1.4} />
      <h2 className="text-base font-medium">{title}</h2>
      <p className="mt-1 text-sm text-muted-foreground">{children}</p>
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  )
}

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  const problem = error instanceof ApiError ? error : null
  const title =
    problem?.status === 403 ? 'You do not have access to this' : problem?.status === 404 ? 'Not found in this scope' : 'This could not be loaded'
  return (
    <div role="alert" className="vacant">
      <FileWarning aria-hidden className="mb-3 size-6 text-destructive" strokeWidth={1.4} />
      <h2 className="text-base font-medium">{title}</h2>
      <p className="mt-1 text-sm text-muted-foreground">{problem?.message ?? 'The dashboard hit an unexpected error.'}</p>
      {problem?.requestId && <p className="mt-2 font-mono text-xs text-muted-foreground">Request {problem.requestId}</p>}
      {retry && problem?.status !== 403 && (
        <Button variant="outline" className="mt-4" onClick={retry}>
          <RefreshCw aria-hidden /> Try again
        </Button>
      )}
    </div>
  )
}

/** Data from before a refresh that failed. */
export function StaleNotice({ query }: { query: { isRefetchError: boolean; dataUpdatedAt: number; refetch: () => unknown } }) {
  if (!query.isRefetchError) return null
  return (
    <div role="status" className="flex flex-wrap items-center justify-between gap-2 border-b bg-warning/10 px-4 py-1.5 text-sm md:px-6">
      <span>This could not be refreshed. What you see is from {formatDateTime(new Date(query.dataUpdatedAt).toISOString())}.</span>
      <Button variant="outline" size="sm" onClick={() => void query.refetch()}>Try again</Button>
    </div>
  )
}

export function RowsSkeleton({ rows = 8 }: { rows?: number }) {
  return (
    <div role="status" aria-label="Loading" className="space-y-2 p-4 md:px-6">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-7 w-full" />
      ))}
    </div>
  )
}

export function FormError({ error }: { error: unknown }) {
  if (!error) return null
  return (
    <p role="alert" className="text-sm text-destructive">
      {error instanceof Error ? error.message : 'Something went wrong.'}
      {error instanceof ApiError && error.errors.map((e) => <span key={e.path + e.code} className="block">{e.path}: {e.message}</span>)}
    </p>
  )
}

export function Field({ id, label, hint, children }: { id: string; label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="field">
      <label htmlFor={id} className="text-sm font-medium">{label}</label>
      {children}
      {hint && <p id={`${id}-hint`} className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  )
}
