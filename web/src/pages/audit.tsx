import { useQuery } from '@tanstack/react-query'
import { getRouteApi } from '@tanstack/react-router'
import { ActionDialog } from '@/components/action-dialog'
import { PagedList, type Column } from '@/components/data-list'
import { PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { DateField } from '@/components/date-field'
import { Input } from '@/components/ui/input'
import { api, query } from '@/lib/api'
import { formatDateTime, formatDuration, humanize, startOfDay } from '@/lib/format'
import { useCan, usePaged } from '@/lib/queries'
import type { AuditChainCheck, AuditEntry, Member, Page } from '@/lib/types'

const route = getRouteApi('/audit')
const show = (value: unknown) => (value === undefined || value === null ? 'none' : typeof value === 'object' ? JSON.stringify(value) : String(value))

function Changes({ entry }: { entry: AuditEntry }) {
  const { before, after } = entry
  const names = [...new Set([...Object.keys(before ?? {}), ...Object.keys(after ?? {})])].filter((name) => show(before?.[name]) !== show(after?.[name]))
  if (names.length === 0) return <span className="text-muted-foreground">No values recorded</span>
  return (
    <details>
      <summary className="cursor-pointer text-muted-foreground hover:text-foreground">{names.slice(0, 3).map(humanize).join(', ')}{names.length > 3 && ` and ${names.length - 3} more`}</summary>
      <dl className="mt-1 space-y-1 text-xs">
        {names.map((name) => <div key={name}><dt className="text-muted-foreground">{humanize(name)}</dt><dd className="break-all">{before && <><del className="text-muted-foreground">{show(before[name])}</del> to </>}{show(after?.[name])}</dd></div>)}
      </dl>
    </details>
  )
}

function Chain() {
  const chain = useQuery({ queryKey: ['audit-chain'], retry: false, queryFn: () => api<AuditChainCheck>('/audit/chain') })
  // Only instance administrators may ask, and before the first check there is no answer.
  const check = chain.data
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-2 text-sm md:px-6">
      {check ? (
        check.intact
          ? <p>The trail is unbroken: {check.entries?.toLocaleString() ?? 'all'} entries checked {formatDateTime(check.checked_at)} in {formatDuration(check.duration_ms)}.</p>
          : <p role="alert" className="text-destructive">The trail is broken at entry {check.broken_at?.toLocaleString() ?? 'unknown'}. Entries were changed or removed outside the gateway. Compare with a backup or an earlier export.</p>
      ) : <p className="text-muted-foreground">Each entry is sealed to the one before it. A check shows whether any was changed or removed.</p>}
      <ActionDialog trigger="Check now" title="Check the audit trail" confirm="Check" description="Reads every entry and compares its seal. Mail goes on meanwhile. It is also done every six hours."
        run={() => api<AuditChainCheck>('/audit/chain', { method: 'POST' })} done={(result) => (result.intact ? 'The audit trail is unbroken' : 'The audit trail is broken')} />
    </div>
  )
}

const columns = (names: Map<string, string>): Column<AuditEntry>[] => [
  { name: 'When', width: '12rem', cell: (e) => <time dateTime={e.at} className="tabular-nums">{formatDateTime(e.at)}</time> },
  { name: 'Action', width: '13rem', cell: (e) => <span className="font-medium">{e.action}</span> },
  { name: 'Who', width: 'minmax(0,1fr)', cell: (e) => <>{names.get(e.actor_id) ?? <>{humanize(e.actor_kind)} <span className="font-mono text-xs break-all text-muted-foreground">{e.actor_id}</span></>}{e.source && <span className="block text-xs text-muted-foreground">from {e.source}</span>}</> },
  { name: 'What', width: 'minmax(0,1fr)', cell: (e) => <span className="font-mono text-xs break-all">{e.resource}</span> },
  { name: 'Change', width: 'minmax(0,1.2fr)', cell: (e) => <Changes entry={e} /> },
]

export function Audit() {
  const { action, actor, resource, from, to } = route.useSearch()
  const navigate = route.useNavigate()
  const canExport = useCan('export.create')
  const members = useQuery({ queryKey: ['members', 'names'], enabled: useCan('member.manage'), queryFn: () => api<Page<Member>>('/members') })
  const params = { action, actor, resource, from: startOfDay(from), to: startOfDay(to, 1) }
  const entries = usePaged<AuditEntry>('audit', '/audit', params)
  const isFiltered = Boolean(action ?? actor ?? resource ?? from ?? to)
  return (
    <>
      <PageHeader title="Audit trail" description="Who changed what, and who opened protected content." actions={canExport && <Button variant="outline" nativeButton={false} render={<a href={`/api/v1/audit/export${query(params)}`} download />}>Export as JSON</Button>} />
      <Chain />
      <form key={JSON.stringify(params)} role="search" className="flex flex-wrap items-end gap-2 border-b px-4 py-2 md:px-6" onSubmit={(event) => {
        event.preventDefault()
        const form = new FormData(event.currentTarget)
        void navigate({ search: Object.fromEntries(['action', 'actor', 'resource', 'from', 'to'].map((name) => [name, String(form.get(name)).trim() || undefined])) })
      }}>
        <Input name="action" defaultValue={action} data-page-search aria-label="Action" placeholder="Action, such as account." className="w-full sm:w-52" />
        <Input name="actor" defaultValue={actor} aria-label="Who" placeholder="Person or key ID" className="w-full sm:w-52" />
        <Input name="resource" defaultValue={resource} aria-label="What" placeholder="Resource ID" className="w-full sm:w-52" />
        <div className="flex items-center gap-2 text-sm"><label htmlFor="audit-from">From</label><DateField id="audit-from" name="from" type="date" defaultValue={from} className="w-36" /></div>
        <div className="flex items-center gap-2 text-sm"><label htmlFor="audit-to">To</label><DateField id="audit-to" name="to" type="date" defaultValue={to} className="w-36" /></div>
        <Button type="submit" variant="outline">Search</Button>
        {isFiltered && <Button type="button" variant="ghost" onClick={() => void navigate({ search: {} })}>Clear filters</Button>}
      </form>
      <PagedList layout="stream" query={entries} label="Audit trail" columns={columns(new Map(members.data?.items.map((m) => [m.id, m.display_name])))} rowKey={(e) => e.id} empty={isFiltered ? { title: 'No entries match', text: 'Change or clear the filters to see more.' } : { title: 'No entries', text: 'Changes to this installation appear here.' }} />
    </>
  )
}
