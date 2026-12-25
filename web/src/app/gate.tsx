import { useQuery } from '@tanstack/react-query'
import { Shell } from '@/app/shell'
import { ErrorState, RowsSkeleton } from '@/components/page'
import { ApiError } from '@/lib/api'
import { sessionQuery, setupQuery } from '@/lib/queries'
import { CreateAdmin, SignIn } from '@/pages/sign-in'

export function Gate() {
  const setup = useQuery(setupQuery)
  const session = useQuery(sessionQuery)
  if (setup.isPending || session.isPending) return <RowsSkeleton />
  if (setup.isError) return <ErrorState error={setup.error} retry={() => void setup.refetch()} />
  if (setup.data.state === 'needs_admin') return <CreateAdmin />
  if (session.data) return <Shell />
  if (session.error instanceof ApiError && session.error.status === 401) return <SignIn />
  return <ErrorState error={session.error} retry={() => void session.refetch()} />
}
