import type { ReactNode } from 'react'
import { CircleHelp, MailCheck, TriangleAlert } from 'lucide-react'
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from '@/components/ui/popover'
import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { DataList } from '@/components/data-list'
import { ChoiceField } from '@/components/choice-field'
import { EmptyState, ErrorState, PageHeader, RowsSkeleton, StaleNotice } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Button } from '@/components/ui/button'
import { api, query } from '@/lib/api'
import { formatAge, formatBytes, formatDateTime, humanize } from '@/lib/format'
import { useAccounts } from '@/lib/names'
import { findPeriod, latest, periods } from '@/lib/period'
import { projectsQuery } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import type { Incident, MessageCounts, MessageSummary, Overview as OverviewData, Page, QuotaLimit } from '@/lib/types'

const route = getRouteApi('/overview')
const linkClass = 'text-[13px] font-medium text-info hover:underline underline-offset-4'
const failed = ['bounced', 'rejected', 'suppressed', 'expired', 'cancelled', 'dead', 'failed']
const reasons: Record<string, string> = {
  breaker_open: 'Paused for now after repeated failures',
  sender_not_verified: 'No sender address is verified',
  account_not_enabled: 'Not enabled',
}

const Age = ({ at }: { at: string }) => <time dateTime={at} title={formatDateTime(at)}>{formatAge(at)}</time>
const Count = ({ value }: { value: number }) => <span className="tabular-nums">{value.toLocaleString()}</span>

function Section({ title, link, children }: { title: string; link?: ReactNode; children: ReactNode }) {
  return (
    <section aria-label={title} className="panel">
      <div className="section-title"><h2>{title}</h2>{link}</div>
      {children}
    </section>
  )
}

function Limits({ limits }: { limits: QuotaLimit[] }) {
  const accounts = useAccounts()
  const projects = useQuery(projectsQuery).data?.items
  const amount = (limit: QuotaLimit, value: number) => (limit.unit === 'bytes' ? formatBytes(value) : value.toLocaleString())
  const owner = ({ owner: { kind, id } }: QuotaLimit) => (kind === 'account' ? accounts : kind === 'project' ? projects : undefined)?.find((o) => o.id === id)?.name
  return (
    <Section title="Quotas nearly used up" link={<Link to="/quotas" className={linkClass}>All quotas</Link>}>
      <DataList label="Quotas nearly used up" rows={limits} rowKey={(l) => l.id} columns={[
        { name: 'Applies to', width: 'minmax(0,1fr)', cell: (l) => <><span className="font-medium">{owner(l) ?? humanize(l.owner.kind)}</span>{owner(l) && <span className="block text-xs text-muted-foreground">{humanize(l.owner.kind)}</span>}</> },
        { name: 'Left', width: 'minmax(0,1fr)', cell: (l) => <><span className="tabular-nums">{amount(l, l.remaining)} of {amount(l, l.cap)}{l.unit !== 'bytes' && ` ${l.unit}`}</span>{l.cap > 0 && <div aria-hidden className="mt-1.5 h-2 overflow-hidden rounded-sm bg-muted"><div className="meter h-full bg-chart-3" style={{ width: `${100 * l.remaining / l.cap}%` }} /></div>}</> },
        { name: 'Resets', width: '9rem', cell: (l) => <Age at={l.next_reset_at} /> },
        { name: 'Runs out', width: 'minmax(0,1fr)', cell: (l) => (l.remaining === 0 ? <span className="text-destructive">Used up</span> : l.exhausted_at ? <span className="text-warning">Estimated <Age at={l.exhausted_at} /></span> : l.is_shared ? 'Not known: shared with others' : 'Not expected before the reset, or too little mail to tell') },
      ]} />
    </Section>
  )
}

function Counts({ now, before }: { now: MessageCounts; before: MessageCounts }) {
  const parts = failed.filter((state) => now.states[state]).map((state) => `${now.states[state]!.toLocaleString()} ${humanize(state).toLowerCase()}`)
  const outcomes: { key: keyof MessageCounts & ('delivered' | 'provider_accepted' | 'partial' | 'failed' | 'unknown' | 'waiting'); meaning: ReactNode }[] = [
    { key: 'delivered', meaning: 'The provider confirmed the delivery.' },
    { key: 'provider_accepted', meaning: 'The provider took them and has not said more. This is not delivery.' },
    { key: 'waiting', meaning: 'Queued, being sent, or waiting to retry.' },
    { key: 'unknown', meaning: 'Nobody knows whether the provider has them, so they are not sent again by themselves.' },
    { key: 'partial', meaning: 'Accepted for some recipients, failed for others.' },
    { key: 'failed', meaning: parts.length ? `${parts.join(', ')}.` : 'Bounced, rejected, suppressed, expired, cancelled or given up.' },
  ]
  const colors = ['var(--chart-2)', 'var(--chart-1)', 'var(--muted-foreground)', 'var(--chart-3)', 'var(--chart-5)', 'var(--chart-4)']
  return (
    <Section title="Messages accepted in this period">
      <div className="delivery-map" role="table" aria-label="Messages accepted in this period">
        <div role="row" className="origin">
          <div role="cell">
            <Popover>
              <PopoverTrigger className="flex items-center gap-1.5 text-left text-muted-foreground hover:text-foreground">
                <MailCheck size={17} aria-hidden /> This period <CircleHelp size={13} aria-hidden />
              </PopoverTrigger>
              <PopoverContent align="start"><PopoverTitle>Accepted by the gateway</PopoverTitle>All messages of the period. The rows below add up to this.</PopoverContent>
            </Popover>
            <strong><Count value={now.accepted} /></strong>
          </div>
          <div role="cell" className="previous">
            <span className="text-muted-foreground">Period before</span>
            <strong><Count value={before.accepted} /></strong>
          </div>
        </div>
        <div role="row" className="map-head">
          <span role="columnheader">State now</span><span role="columnheader">This period</span><span role="columnheader">Period before</span>
        </div>
        {outcomes.map(({ key, meaning }, i) => {
          // Each cell has a 60-unit viewBox. Bring its line back to the centre of all six rows.
          const start = (outcomes.length / 2 - i) * 60 + (i - (outcomes.length - 1) / 2) * 5
          return (
            <div role="row" key={key} className="branch" style={{ '--ink': colors[i], '--route': i } as React.CSSProperties}>
              <div role="cell">
                <svg aria-hidden viewBox="0 0 120 60" preserveAspectRatio="none">
                  <path d={`M0 ${start} C60 ${start} 60 30 120 30`} pathLength={1} fill="none" stroke="currentColor" />
                </svg>
                <Popover>
                  <PopoverTrigger className="flex min-h-8 items-center gap-1.5 text-left">
                    <StateLabel state={key} /><CircleHelp className="size-3 shrink-0 text-muted-foreground" />
                  </PopoverTrigger>
                  <PopoverContent align="start" className="w-64 gap-2 p-3 text-sm"><PopoverTitle><StateLabel state={key} /></PopoverTitle><p>{meaning}</p></PopoverContent>
                </Popover>
              </div>
              <span role="cell" className="font-semibold"><Count value={now[key]} /></span>
              <span role="cell" className="text-muted-foreground"><Count value={before[key]} /></span>
            </div>
          )
        })}
      </div>
      <p className="border-t px-5 py-3 text-xs leading-relaxed text-muted-foreground">{formatDateTime(now.from)} to {formatDateTime(now.to)}. The period before began {formatDateTime(before.from)}.</p>
    </Section>
  )
}

function Report({ data }: { data: OverviewData }) {
  const { projectId, environment } = useScope()
  const incidents = useQuery({ queryKey: ['incidents', 'open'], refetchInterval: 30_000, queryFn: () => api<Page<Incident>>('/incidents?state=open&limit=5') })
  const accounts = useAccounts()
  const isQuiet = data.messages.accepted === 0 && data.messages_before.accepted === 0
  const first = useQuery({
    queryKey: ['messages', 'any', projectId, environment],
    enabled: isQuiet,
    queryFn: () => api<Page<MessageSummary>>(`/messages${query({ project_id: projectId, environment, limit: 1 })}`),
  })
  const isNew = isQuiet && first.data?.items.length === 0
  const { problems, blocked_accounts, low_limits, account_troubles, waiting } = data
  const blocked = blocked_accounts?.filter((a) => a.state === 'enabled') ?? []
  // Whoever switched these off knows it, so they are named without alarm.
  const unused = blocked_accounts?.filter((a) => a.state !== 'enabled') ?? []
  const cannotSend = !isNew && accounts !== undefined && accounts.length > 0 && accounts.every((a) => a.state !== 'enabled')
  const { unknown } = data.messages
  const isFine = incidents.data?.items.length === 0 && !cannotSend && unknown === 0 && [problems, blocked, account_troubles, low_limits ?? []].every((list) => list.length === 0)
  const fine = ['there are no open incidents', 'no attempt failed in this period', 'no outcome is unknown', blocked_accounts && 'no account in use is blocked', low_limits && 'no quota is nearly used up'].filter(Boolean)
  const hidden = [!blocked_accounts && 'accounts', !low_limits && 'quotas'].filter(Boolean).join(' and ')
  return (
    <>
      {problems.map((problem) => (
        <div key={problem.name} className="notice">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warning" /><div><p><span className="font-medium">{humanize(problem.name)}</span> since {formatDateTime(problem.since)}</p>
          <p>{problem.detail} {problem.name === 'audit_chain_broken' && <Link to="/audit" className={linkClass}>Open the audit trail</Link>}</p></div>
        </div>
      ))}
      {cannotSend && <p className="rounded-lg border border-warning/20 bg-warning/5 p-4 text-sm">No sending account that you can see is enabled. Without one, accepted mail waits. <Link to="/accounts" className={linkClass}>Open sending accounts</Link></p>}
      {incidents.isError && <p role="alert" className="border-b px-4 py-2 text-sm md:px-6">Open incidents could not be loaded, so there may be some. <Button variant="outline" size="sm" onClick={() => void incidents.refetch()}>Try again</Button></p>}
      <div className="report-grid">
      {!isNew && <Counts now={data.messages} before={data.messages_before} />}
      <div className="issues empty:hidden">
      {incidents.data && incidents.data.items.length > 0 && (
        <Section title="Open incidents" link={<Link to="/incidents" className={linkClass}>{incidents.data.next_cursor ? 'More incidents' : 'All incidents'}</Link>}>
          <ol className="divide-y">
            {incidents.data.items.map((i) => <li key={i.id} className="px-4 pb-4 text-[13px] not-first:pt-4 md:px-5">
              <div className="mb-2 flex items-center justify-between text-xs text-muted-foreground"><StateLabel state={i.severity} /><Age at={i.opened_at} /></div>
              <div className="text-sm font-semibold">{i.title}</div>
              {i.detail && <p className="mt-1 text-muted-foreground">{i.detail}</p>}
            </li>)}
          </ol>
        </Section>
      )}
      {unknown > 0 && <p className="decision"><StateLabel state="unknown" className="font-medium" /> for <Count value={unknown} /> {unknown === 1 ? 'message' : 'messages'} of this period. Someone has to decide whether to send {unknown === 1 ? 'it' : 'them'} again. <Link to="/queue" search={{ view: 'unknown' }} className="decide">Decide</Link></p>}
      {blocked.length > 0 && (
        <Section title="Accounts that cannot send" link={<Link to="/accounts" className={linkClass}>All accounts</Link>}>
          <ul className="divide-y">
            {blocked.map((a) => <li key={a.id} className="px-5 pb-4 text-[13px] not-first:pt-4">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-1">
                <span className="text-sm font-semibold">{a.name}</span><span className="text-muted-foreground">{humanize(a.provider)}</span>
              </div>
              {a.blocked_reasons.map((r) => <p className="text-muted-foreground" key={r}>{reasons[r] ?? humanize(r)}</p>)}
            </li>)}
          </ul>
        </Section>
      )}
      </div>
      </div>
      {account_troubles.length > 0 && (
        <Section title="Attempts that did not work">
          <DataList label="Attempts that did not work" rows={account_troubles} rowKey={(t) => t.account_id + t.outcome} columns={[
            { name: 'Account', width: 'minmax(0,1fr)', cell: (t) => <span className="font-medium">{t.account_name}</span> },
            { name: 'Outcome', width: '12rem', cell: (t) => <StateLabel state={t.outcome} /> },
            { name: 'Attempts', width: '6rem', align: 'end', cell: (t) => <Count value={t.attempts} /> },
            { name: 'Messages', width: '6rem', align: 'end', cell: (t) => <Count value={t.messages} /> },
            { name: 'Latest', width: '8rem', cell: (t) => <Age at={t.last_at} /> },
            { name: 'Details', width: '9rem', cell: (t) => <Link to="/messages" search={{ account_id: t.account_id, outcome: t.outcome, attempt_from: data.messages.from, attempt_to: data.messages.to }} className={linkClass}>Show messages<span className="sr-only"> of {t.account_name}: {humanize(t.outcome)}</span></Link> },
          ]} />
        </Section>
      )}
      {isFine && !isNew && <p role="status" className="border-b px-4 py-3 text-sm md:px-6">Nothing needs attention: {fine.join(', ')}.</p>}
      {hidden && <p className="border-b px-4 py-2 text-sm text-muted-foreground md:px-6">Your role does not include {hidden}, so trouble with them is not shown here.</p>}
      <div className="report-grid resources empty:hidden">
      {waiting.length > 0 && (
        <Section title="Waiting mail" link={<Link to="/queue" className={linkClass}>Open the queue</Link>}>
          <DataList label="Waiting mail" rows={waiting} rowKey={(w) => w.class} columns={[
            { name: 'Class', width: 'minmax(0,1fr)', cell: (w) => <span className="font-medium">{humanize(w.class)}</span> },
            { name: 'Messages', width: '8rem', align: 'end', cell: (w) => <Count value={w.messages} /> },
            { name: 'Oldest accepted', width: 'minmax(0,1.5fr)', cell: (w) => <Age at={w.oldest_at} /> },
          ]} />
        </Section>
      )}
      {low_limits && low_limits.length > 0 && <Limits limits={low_limits} />}
      </div>
      {isNew && (
        <EmptyState title="No messages yet" action={<Button nativeButton={false} render={<Link to="/setup" />}>Set up sending</Button>}>
          Nothing was sent to this project and environment so far. The setup leads from a sending account to the first message.
        </EmptyState>
      )}
      {unused.length > 0 && <p className="px-4 py-3 text-sm text-muted-foreground md:px-6">Accounts not in use: {unused.map((a) => `${a.name} (${humanize(a.state).toLowerCase()})`).join(', ')}.</p>}
    </>
  )
}

export function Overview() {
  const search = route.useSearch()
  const navigate = route.useNavigate()
  const { projectId, environment } = useScope()
  const projects = useQuery(projectsQuery)
  const period = findPeriod(search.period)
  const overview = useQuery({
    queryKey: ['overview', projectId, environment, period.value],
    enabled: projectId !== undefined,
    refetchInterval: 30_000,
    queryFn: ({ signal }) => api<OverviewData>(`/overview${query({ project_id: projectId, environment, ...latest(period.length, '', 'UTC', false) })}`, { signal }),
  })
  return (
    <>
      <PageHeader title="Overview" actions={
        <ChoiceField aria-label="Period" value={period.value} onValueChange={(selected) => void navigate({ search: (old) => ({ ...old, period: selected }) })}>
          {periods.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
        </ChoiceField>
      } />
      {overview.data ? <div className="overview grid min-w-0 gap-4 pb-8"><StaleNotice query={overview} /><Report data={overview.data} /></div>
        : overview.isError ? <ErrorState error={overview.error} retry={() => void overview.refetch()} />
        : projects.isError ? <ErrorState error={projects.error} retry={() => void projects.refetch()} />
        : projects.data?.items.length === 0 ? <EmptyState title="No project">You see mail here as soon as you have access to a project.</EmptyState>
        : <RowsSkeleton />}
    </>
  )
}
