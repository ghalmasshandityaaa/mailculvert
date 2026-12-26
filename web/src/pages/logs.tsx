import { useState } from 'react'
import { getRouteApi } from '@tanstack/react-router'
import { PagedList, type Column } from '@/components/data-list'
import { ChoiceField } from '@/components/choice-field'
import { PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { formatClock, formatDateTime } from '@/lib/format'
import { usePaged } from '@/lib/queries'
import type { LogEntry, RecentLogs } from '@/lib/types'

const route = getRouteApi('/logs')
const tones: Record<string, string> = { error: 'text-destructive', warn: 'text-warning' }
const columns: Column<LogEntry>[] = [
  { name: 'Time', width: '8rem', cell: (e) => <time dateTime={e.at} title={formatDateTime(e.at)} className="tabular-nums">{formatClock(e.at)}</time> },
  { name: 'Level', width: '5rem', cell: (e) => <span className={tones[e.level.toLowerCase()] ?? 'text-muted-foreground'}>{e.level.toLowerCase()}</span> },
  { name: 'Event', width: '16rem', cell: (e) => <span className="font-medium break-all">{e.event}</span> },
  { name: 'Details', width: 'minmax(0,1fr)', cell: (e) => <span className="font-mono text-xs break-all">{Object.entries(e.fields).map(([name, value]) => <span key={name} className="mr-3 inline-block"><span className="text-muted-foreground">{name}=</span>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</span>)}</span> },
]

export function Logs() {
  const { level, event } = route.useSearch()
  const navigate = route.useNavigate()
  const [isHeld, setHeld] = useState(false)
  const logs = usePaged<LogEntry>('logs', '/logs', { level, event, limit: '200' }, !isHeld)
  const newest = logs.data?.pages[0] as RecentLogs | undefined
  return (
    <>
      <PageHeader title="Gateway log" description="The latest events of this gateway, without message content or complete addresses. Older ones are in the log files."
        actions={<Button variant="outline" aria-pressed={isHeld} onClick={() => setHeld(!isHeld)}>{isHeld ? 'Resume updates' : 'Hold updates'}</Button>} />
      <form role="search" className="flex flex-wrap items-center gap-2 border-b px-4 py-2 md:px-6" onSubmit={(e) => { e.preventDefault(); void navigate({ search: { level, event: String(new FormData(e.currentTarget).get('event')).trim() || undefined } }) }}>
        <div className="w-40"><ChoiceField aria-label="Level" value={level ?? ''} onValueChange={(selected) => void navigate({ search: { event, level: selected || undefined } })}><option value="">Any level</option>{['error', 'warn', 'info', 'debug'].map((name) => <option key={name} value={name}>{name}</option>)}</ChoiceField></div>
        <Input key={event} name="event" defaultValue={event} data-page-search aria-label="Event" placeholder="Event, or its beginning" className="w-full sm:w-64" />
        {isHeld && <p role="status" className="text-sm text-warning">Updates are held.</p>}
      </form>
      {newest && newest.dropped_events > 0 && <p role="status" className="border-b bg-warning/10 px-4 py-1.5 text-sm md:px-6">{newest.dropped_events.toLocaleString()} events were dropped since the start because the log could not be written fast enough. The audit trail never drops any.</p>}
      <PagedList layout="stream" query={logs} label="Gateway log" columns={columns} rowKey={(e) => String(e.seq)} empty={{ title: 'No events', text: level ?? event ? 'No recent event matches the filters.' : 'The gateway has not written any event since it started.' }} />
    </>
  )
}
