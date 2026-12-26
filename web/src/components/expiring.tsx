import { useQuery } from '@tanstack/react-query'
import { FormError } from '@/components/page'
import { api } from '@/lib/api'
import { formatAge, formatDateTime } from '@/lib/format'
import { usePlaceName } from '@/lib/names'
import type { ExpiringCredential, Page } from '@/lib/types'

const kindNames: Record<string, string> = { api: 'REST credential', smtp: 'SMTP credential', previous_secret: 'the old secret, while the new one goes on', service_account_token: 'token of a service account' }

/** What stops working within 30 days, in every place that this person manages. */
export function Expiring({ kinds }: { kinds: string[] }) {
  const placeName = usePlaceName()
  const expiring = useQuery({ queryKey: ['credentials', 'expiring'], queryFn: () => api<Page<ExpiringCredential>>('/credentials/expiring') })
  if (expiring.isError) return <div className="border-b px-4 py-2 md:px-6"><FormError error={new Error('Whether something ends soon could not be checked.')} /></div>
  const items = expiring.data?.items.filter((e) => kinds.includes(e.kind)) ?? []
  if (items.length === 0) return null
  return (
    <details open={items.length <= 5} className="border-b bg-warning/10 px-4 py-2 text-sm md:px-6">
      <summary className="cursor-pointer font-medium">{items.length === 1 ? 'One ends' : `${items.length} end`} in the next 30 days</summary>
      <ul className="mt-1 space-y-1">
        {items.map((e) => <li key={e.kind + e.id}><span className="font-medium">{e.name}</span> for {placeName(e.scope)}: {kindNames[e.kind]}, ends <time dateTime={e.expires_at}>{formatAge(e.expires_at)}, on {formatDateTime(e.expires_at)}</time></li>)}
      </ul>
    </details>
  )
}
