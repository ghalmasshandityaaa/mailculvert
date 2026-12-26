import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { ActionDialog } from '@/components/action-dialog'
import { DataList, PagedList, type Column } from '@/components/data-list'
import { ChoiceField } from '@/components/choice-field'
import { EmptyState, ErrorState, Field, PageHeader, RowsSkeleton } from '@/components/page'
import { ReplayDialog } from '@/components/replay-dialog'
import { ResolveDialog } from '@/components/resolve-dialog'
import { StateLabel } from '@/components/state'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { DateField } from '@/components/date-field'
import { all, api, query } from '@/lib/api'
import { formatAge, formatDateTime, formatDuration, humanize, readLocalTime } from '@/lib/format'
import { useCan, usePaged } from '@/lib/queries'
import { useScope, type DeadFilters } from '@/lib/scope'
import type { DeadLetter, OrderResult, Page, QueueDepth, QueuedJob, QueuePause, UnknownOutcome } from '@/lib/types'

const route = getRouteApi('/queue')
const classes = ['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing']

const messageLink = (id: string) => <Link to="/messages/$messageId" params={{ messageId: id }} className="font-mono text-xs break-all text-primary underline underline-offset-2">{id}</Link>

function Overview() {
  const { projectId, environment } = useScope()
  const canControl = useCan('queue.control')
  const scope = query({ project_id: projectId, environment })
  const depth = useQuery({ queryKey: ['queue', 'depth', scope], enabled: projectId !== undefined, queryFn: () => api<Page<QueueDepth>>(`/queue${scope}`) })
  const pauses = useQuery({ queryKey: ['queue', 'pauses', scope], enabled: projectId !== undefined, queryFn: () => api<Page<QueuePause>>(`/queue/pauses${scope}`) })
  if (depth.isPending) return <RowsSkeleton rows={3} />
  if (depth.isError) return <ErrorState error={depth.error} retry={() => void depth.refetch()} />
  const open = depth.data.items.filter((d) => d.jobs > 0)
  const largest = open.reduce((max, d) => Math.max(max, d.jobs), 0)
  const longest = open.reduce((max, d) => Math.max(max, d.oldest_age_seconds), 0)
  return (
    <section aria-label="Queue by class">
      {pauses.data?.items.map((pause) => (
        <div key={`${pause.project_id}-${pause.environment}-${pause.class}`} className="flex flex-wrap items-center justify-between gap-2 border-b bg-warning/10 px-4 py-2 text-sm md:px-6">
          <span>
            {pause.class ? humanize(pause.class) : 'All'} mail is paused {pause.project_id ? 'here' : 'for every project'} since {formatDateTime(pause.paused_at)}: {pause.reason}
          </span>
          {canControl && (
            <ActionDialog trigger="Resume" about={pause.class ?? 'all'} title="Resume sending" description="Waiting messages are sent again, within the usual limits." confirm="Resume"
              run={() => api('/queue/resume', { method: 'POST', body: { project_id: pause.project_id, environment: pause.environment, class: pause.class } })} done={() => 'Sending resumed'} />
          )}
        </div>
      ))}
      {open.length === 0 ? (
        <EmptyState title="Nothing is waiting">Every accepted message in this project and environment has been handled.</EmptyState>
      ) : (
        <DataList label="Queue by class" rows={open} rowKey={(d) => d.class + d.state + d.paused} columns={[
          { name: 'Class', width: 'minmax(8rem,0.7fr)', cell: (d) => <span className="font-medium">{humanize(d.class)}</span> },
          { name: 'State', width: 'minmax(9rem,0.8fr)', cell: (d) => <StateLabel state={d.paused ? 'paused' : d.state} /> },
          { name: 'Messages', width: 'minmax(0,1fr)', cell: (d) => <div className="queue-scale"><span aria-hidden><span className="meter bg-chart-1" style={{ width: d.jobs / largest * 100 + '%' }} /></span>{d.jobs.toLocaleString()}</div> },
          { name: 'Oldest has waited', width: 'minmax(0,1fr)', cell: (d) => <div className="queue-scale"><span aria-hidden><span className="meter bg-chart-3" style={{ width: d.oldest_age_seconds / (longest || 1) * 100 + '%' }} /></span>{formatDuration(d.oldest_age_seconds * 1000)}</div> },
        ]} />
      )}
    </section>
  )
}

function Waiting() {
  const { projectId, environment } = useScope()
  const jobs = usePaged<QueuedJob>('queue', '/queue/jobs', { project_id: projectId, environment }, projectId !== undefined)
  const columns: Column<QueuedJob>[] = [
    { name: 'State', width: '12rem', cell: (j) => <StateLabel state={j.paused ? 'paused' : j.state} /> },
    { name: 'Message', width: 'minmax(0,1fr)', cell: (j) => messageLink(j.message_id) },
    { name: 'Class', width: '8rem', cell: (j) => humanize(j.class) },
    { name: 'Next attempt', width: '9rem', cell: (j) => (j.next_attempt_at ? <time dateTime={j.next_attempt_at} title={formatDateTime(j.next_attempt_at)}>{new Date(j.next_attempt_at) <= new Date() ? 'Due now' : formatAge(j.next_attempt_at)}</time> : 'Not planned') },
    { name: 'Failed attempts', width: '7rem', align: 'end', cell: (j) => <span className="tabular-nums">{j.attempt_count}</span> },
    { name: 'Waiting for', width: '11rem', cell: (j) => (j.requested_order ? `${humanize(j.requested_order)} requested` : j.reason ? humanize(j.reason) : 'Its turn') },
  ]
  return (
    <>
      <Overview />
      {(jobs.data?.pages[0]?.items.length ?? 0) > 0 && <h2 className="mt-6 mb-3 text-[15px]">Messages</h2>}
      {jobs.data?.pages[0]?.items.length === 0 ? null : <PagedList query={jobs} label="Waiting messages" columns={columns} rowKey={(j) => j.id} empty={{ title: '', text: '' }} />}
    </>
  )
}

function Unknown() {
  const { projectId, environment } = useScope()
  const outcomes = usePaged<UnknownOutcome>('queue', '/unknown-outcomes', { project_id: projectId, environment }, projectId !== undefined)
  const columns: Column<UnknownOutcome>[] = [
    { name: 'Message', width: 'minmax(0,1fr)', cell: (o) => messageLink(o.message_id) },
    { name: 'Handed to', width: '11rem', cell: (o) => o.account_name },
    { name: 'Recipients', width: '7rem', align: 'end', cell: (o) => <span className="tabular-nums">{o.unknown_recipients}</span> },
    { name: 'Held since', width: '9rem', cell: (o) => <time dateTime={o.held_since} title={formatDateTime(o.held_since)}>{formatAge(o.held_since)}</time> },
    { name: 'Decision', width: '7rem', align: 'end', cell: (o) => (o.repeats_at ? `Repeats ${formatAge(o.repeats_at)}` : <ResolveDialog messageId={o.message_id} account={o.account_name} />) },
  ]
  return (
    <>
      <p className="max-w-3xl px-4 py-3 text-sm text-muted-foreground md:px-6">The connection failed after these messages were handed over. The provider may have accepted them, so they are not sent again until someone decides.</p>
      <PagedList query={outcomes} label="Unknown outcomes" columns={columns} rowKey={(o) => o.message_id} empty={{ title: 'No unknown outcomes', text: 'Every attempt has a clear result.' }} />
    </>
  )
}

// shortcut: the gateway has no list of its reasons. A rarer one can be chosen once a message with it is on the page.
const usualReasons = ['max_attempts', 'max_elapsed', 'expired', 'permanent_rejection', 'no_eligible_route', 'policy_denied']

/** `job` is there while the replay waits for its time. */
function Replayed({ id, job }: { id: string; job: QueuedJob | undefined }) {
  if (!job) return <>Replayed: {messageLink(id)}</>
  return (
    <>
      Planned{job.next_attempt_at && ` for ${formatDateTime(job.next_attempt_at)}`}: {messageLink(id)}{' '}
      <ActionDialog trigger="Cancel the replay" about={id} title="Cancel the planned replay" confirm="Cancel the replay" destructive description="It is not sent. To send it after all, open the replay and choose Send again there."
        run={() => api<OrderResult>(`/replays/${id}`, { method: 'DELETE' })} done={(result) => (result.may_have_been_sent ? 'Cancelled, but some recipients may have it already' : 'The replay is cancelled')} />
    </>
  )
}

function Dead() {
  const { projectId, environment } = useScope()
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const { view, reason, class: cls, from, to } = route.useSearch()
  const navigate = route.useNavigate()
  const found = { reason, class: cls, from: from && readLocalTime(from), to: to && readLocalTime(to) }
  const isFiltered = Object.values(found).some(Boolean)
  const filter = { project_id: projectId, environment, ...found }
  const letters = usePaged<DeadLetter>('queue', '/dead-letters', filter, projectId !== undefined)
  const rows = letters.data?.pages.flatMap((page) => page.items) ?? []
  const planned = useQuery({ queryKey: ['planned-replays', projectId, environment], enabled: rows.some((d) => d.replayed_by), queryFn: () => all<QueuedJob>('/queue/jobs', { project_id: projectId, environment, state: 'scheduled', limit: '200' }) }).data?.items
  const reasons = [...new Set([...usualReasons, ...rows.map((d) => d.reason), ...(reason ? [reason] : [])])]
  const change = (next: DeadFilters) => { setSelected(new Set()); void navigate({ search: { view, reason, class: cls, from, to, ...next } }) }
  const time = (name: 'from' | 'to', label: string, value: string | undefined) => (
    <div className="flex items-center gap-2 text-sm"><label htmlFor={name}>{label}</label><DateField id={name} key={value} type="datetime-local" defaultValue={value} onCommit={(v) => change({ [name]: v || undefined })} /></div>
  )
  const toggle = (id: string, on: boolean) => setSelected((old) => { const next = new Set(old); if (on) next.add(id); else next.delete(id); return next })
  const columns: Column<DeadLetter>[] = [
    { name: 'Select', width: '3.5rem', cell: (d) => <Checkbox aria-label={`Select ${d.message_id}`} disabled={d.replayed_by !== null || d.payload_deleted} checked={selected.has(d.message_id)} onCheckedChange={(on) => toggle(d.message_id, on)} /> },
    { name: 'Message', width: 'minmax(0,1fr)', cell: (d) => messageLink(d.message_id) },
    { name: 'Failed because', width: 'minmax(0,1fr)', cell: (d) => humanize(d.reason) },
    { name: 'Recipients', width: '7rem', align: 'end', cell: (d) => <span className="tabular-nums">{d.failed_recipients} of {d.recipient_count}</span> },
    { name: 'Failed', width: '8rem', cell: (d) => <time dateTime={d.ended_at} title={formatDateTime(d.ended_at)}>{formatAge(d.ended_at)}</time> },
    { name: 'Replay', width: '11rem', cell: (d) => (d.replayed_by ? <Replayed id={d.replayed_by} job={planned?.find((j) => j.message_id === d.replayed_by)} /> : d.payload_deleted ? 'Content deleted' : d.payload_kept_until ? `Possible until ${formatDateTime(d.payload_kept_until)}` : 'Possible') },
  ]
  return (
    <>
      <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2 md:px-6">
        <div className="w-full sm:w-52"><ChoiceField aria-label="Why it failed" value={reason ?? ''} onValueChange={(selected) => change({ reason: selected || undefined })}><option value="">Any reason</option>{reasons.map((r) => <option key={r} value={r}>{humanize(r)}</option>)}</ChoiceField></div>
        <div className="w-full sm:w-40"><ChoiceField aria-label="Class" value={cls ?? ''} onValueChange={(selected) => change({ class: selected || undefined })}><option value="">Any class</option>{classes.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</ChoiceField></div>
        {time('from', 'Failed from', from)}
        {time('to', 'until', to)}
        {isFiltered && <Button variant="ghost" onClick={() => change({ reason: undefined, class: undefined, from: undefined, to: undefined })}>Clear filters</Button>}
        {rows.length > 0 && selected.size === 0 && <ReplayDialog trigger={isFiltered ? 'Replay everything found' : 'Replay all'} what={{ filter }} />}
      </div>
      {selected.size > 0 && <div className="flex items-center gap-2 border-b px-4 py-2 md:px-6"><ReplayDialog trigger={`Replay ${selected.size} selected`} what={{ message_ids: [...selected] }} onDone={() => setSelected(new Set())} /><Button variant="ghost" onClick={() => setSelected(new Set())}>Clear selection</Button></div>}
      <PagedList query={letters} label="Dead letters" columns={columns} rowKey={(d) => d.message_id} empty={isFiltered ? { title: 'No dead letters match', text: 'Change or clear the filters to see more.' } : { title: 'No dead letters', text: 'No message has failed for good in this project and environment.' }} />
    </>
  )
}

export function Queue() {
  const { view = 'waiting' } = route.useSearch()
  const { projectId, environment } = useScope()
  const canControl = useCan('queue.control')
  return (
    <>
      <PageHeader title="Queue" actions={canControl && projectId && (
        <ActionDialog size="default" trigger="Pause sending" title="Pause sending" confirm="Pause" reason description="New messages are still accepted and stored. Attempts that are running now will finish."
          run={(form) => api<{ in_progress: number }>('/queue/pause', { method: 'POST', body: { project_id: projectId, environment, class: form.get('class') || null, reason: form.get('reason') } })}
          done={({ in_progress }) => (in_progress ? `Paused. ${in_progress} running attempts will finish.` : 'Paused')}>
          <Field id="class" label="Which mail"><ChoiceField id="class" name="class"><option value="">All classes</option>{classes.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</ChoiceField></Field>
        </ActionDialog>
      )} />
      <nav aria-label="Queue views" className="flex gap-1">
        {([['waiting', 'Waiting'], ['unknown', 'Unknown outcomes'], ['dead', 'Dead letters']] as const).map(([value, label]) => (
          <Link key={value} to="/queue" search={{ view: value }} aria-current={view === value ? 'page' : undefined}>{label}</Link>
        ))}
      </nav>
      {view === 'waiting' ? <Waiting /> : view === 'unknown' ? <Unknown /> : <Dead />}
    </>
  )
}
