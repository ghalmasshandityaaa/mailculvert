import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { EmptyState, ErrorState, FormError } from '@/components/page'
import { Button } from '@/components/ui/button'
import { api, ApiError } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import type { KnownProblem, Page } from '@/lib/types'

function Unavailable({ retry }: { retry: () => void }) {
  const problems = useQuery({ queryKey: ['problems'], queryFn: () => api<Page<KnownProblem>>('/problems') })
  const known = problems.data?.items.find((p) => p.name.startsWith('metrics_'))
  return (
    <div role="alert">
      <EmptyState title="The metrics database does not answer" action={<Button variant="outline" onClick={retry}>Try again</Button>}>
        Mail is not affected: it is accepted and sent as usual. Only the numbers are missing here, and that does not mean zero.
        {known && <span className="mt-2 block">Since {formatDateTime(known.since)}. {known.detail}</span>}
      </EmptyState>
    </div>
  )
}

export function MetricsError({ error, retry }: { error: unknown; retry: () => void }) {
  const status = error instanceof ApiError ? error.status : 0
  if (status === 503) return <Unavailable retry={retry} />
  if (status !== 422) return <ErrorState error={error} retry={retry} />
  return (
    <div className="space-y-3 px-4 py-6 md:px-6">
      <FormError error={error} />
      <Button variant="outline" nativeButton={false} render={<Link to="/analytics" search={{}} />}>Reset the view</Button>
    </div>
  )
}
