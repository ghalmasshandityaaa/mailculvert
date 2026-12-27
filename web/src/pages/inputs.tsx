import { useMutation, useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { CheckField, InputsDialog } from '@/components/change-dialog'
import { CopyValue } from '@/components/copy'
import { DataList, PagedList, type Column } from '@/components/data-list'
import { Facts } from '@/components/facts'
import { ChoiceField } from '@/components/choice-field'
import { EmptyState, ErrorState, FormError, PageHeader, RowsSkeleton, StaleNotice } from '@/components/page'
import { AddSource, EditSource } from '@/components/source-form'
import { StateLabel } from '@/components/state'
import { TestSteps } from '@/components/test-steps'
import { Button } from '@/components/ui/button'
import { ViewLinks } from '@/components/view-links'
import { api, ApiError } from '@/lib/api'
import { formatAge, formatBytes, formatDateTime, humanize } from '@/lib/format'
import { usePlaceName } from '@/lib/names'
import { projectsQuery, useCan, useMay, usePaged } from '@/lib/queries'
import { closedBecause, useScope } from '@/lib/scope'
import { SettingsSection } from '@/pages/settings'
import type { AccountTest, Inputs as InputSet, Page, QuarantinedMessage, Source, SourceKind } from '@/lib/types'

const route = getRouteApi('/sources')
const scopeOf = (s: Source) => ({ workspace_id: s.workspace_id, project_id: s.project_id, environment: s.environment })
const count = (n: number) => n.toLocaleString()
const When = ({ at }: { at: string }) => <time dateTime={at} title={formatDateTime(at)}>{formatAge(at)}</time>
const Status = ({ source }: { source: Source }) => <StateLabel state={source.status === 'running' ? 'receiving' : source.status === 'waiting' ? 'storage_wait' : source.status} />

/** Why there are no numbers. */
const silence = (source: Source) => (!source.enabled ? 'Not running' : source.paused ? 'Not known while it is paused' : 'Not known until it has started')
const lagOf = (source: Source) => (source.health ? (source.health.lag === null ? 'Not known: the source does not tell' : count(source.health.lag)) : silence(source))

const builtins = [
  { action: 'smtp', name: 'SMTP', text: 'Applications sign in with an SMTP credential' },
  { action: 'rest', name: 'REST', text: 'Applications post to /v1/messages with an API key' },
] as const

function Switches({ inputs }: { inputs: InputSet }) {
  const canSwitch = useMay('settings.manage')({})
  const manages = useMay('source.manage')
  const sources = inputs.sources.filter((s) => manages(scopeOf(s)))
  if (!canSwitch && sources.length === 0) return null
  return (
    <InputsDialog size="default" trigger="Turn on or off" title="Turn inputs on or off" confirm="Apply" version={inputs.version}
      description="All changes here are made in one step, within seconds. At least one input must stay on."
      changes={(form) => [
        ...builtins.filter((b) => canSwitch && form.has(b.action) !== inputs[b.action]).map((b) => ({ action: b.action, enabled: form.has(b.action) })),
        ...sources.filter((s) => form.has(s.id) !== s.enabled).map((s) => ({ action: 'enable', id: s.id, enabled: form.has(s.id) })),
      ]}
      done={() => 'Inputs changed'}>
      {canSwitch && <CheckField name="smtp" label="SMTP" defaultChecked={inputs.smtp} hint="When off, the gateway stops listening. A message that is being received may finish, for up to 20 seconds." />}
      {canSwitch && <CheckField name="rest" label="REST" defaultChecked={inputs.rest} hint="When off, new messages are refused with the code input_disabled. Reading the status of a message still works." />}
      {sources.map((s) => <CheckField key={s.id} name={s.id} label={s.name} defaultChecked={s.enabled} hint={s.enabled ? 'When off, it gives back what is not stored yet. What it delivered is still sent.' : undefined} />)}
    </InputsDialog>
  )
}

type Row = { key: string; name: string; text: string; enabled: boolean; source?: Source }

function SourceList({ inputs, kinds }: { inputs: InputSet; kinds: SourceKind[] }) {
  const place = usePlaceName()
  const rows: Row[] = [
    ...builtins.map((b) => ({ key: b.action, name: b.name, text: b.text, enabled: inputs[b.action] })),
    ...inputs.sources.map((s) => ({ key: s.id, name: s.name, text: `${kinds.find((k) => k.kind === s.kind)?.name ?? humanize(s.kind)}, ${place(scopeOf(s))}`, enabled: s.enabled, source: s })),
  ]
  const none = (text: string) => <span className="text-muted-foreground">{text}</span>
  const columns: Column<Row>[] = [
    { name: 'Input', width: 'minmax(0,1.2fr)', cell: ({ name, text, source }) => <>{source ? <Link to="/sources" search={{ source: source.id }} className="font-medium text-primary underline underline-offset-2">{name}</Link> : <span className="font-medium">{name}</span>}<span className="block text-xs text-muted-foreground">{text}</span></> },
    { name: 'State', width: 'minmax(0,1.4fr)', cell: ({ enabled, source }) => (source ? (
      <><Status source={source} />{source.health?.problem && <span className="block text-xs text-destructive">{source.health.problem}</span>}{source.loss_warning && <span className="block text-xs text-warning">{source.loss_warning}</span>}</>
    ) : <StateLabel state={enabled ? 'enabled' : 'disabled'} />) },
    { name: 'Waiting there', width: '8rem', cell: ({ source }) => (source?.health && source.health.lag !== null ? <span className="tabular-nums">{count(source.health.lag)}</span> : none(source ? lagOf(source) : 'Does not apply')) },
    { name: 'Since the start', width: 'minmax(0,1.1fr)', cell: ({ source }) => {
      if (!source) return none('Not counted separately')
      const h = source.health
      if (!h) return none(silence(source))
      const parts = [`${count(h.accepted)} accepted`, `${count(h.duplicates)} duplicates`, `${count(h.refused)} refused`, ...(h.lost === null ? [] : [`${count(h.lost)} lost`]), `${count(h.in_flight)} in flight`]
      return <span className="flex flex-wrap gap-x-3 tabular-nums">{parts.map((part) => <span key={part} className={h.lost && part.endsWith(' lost') ? 'text-destructive' : ''}>{part}</span>)}</span>
    } },
    { name: 'Last accepted', width: '9rem', cell: ({ source }) => (source?.health?.last_accepted_at ? <When at={source.health.last_accepted_at} /> : none(source ? (source.health ? 'None since the start' : silence(source)) : 'Not recorded here')) },
  ]
  return (
    <>
      <DataList layout="cards" label="Email sources" columns={columns} rows={rows} rowKey={(r) => r.key} />
      <p className="max-w-3xl px-4 py-3 text-xs text-muted-foreground md:px-6">Numbers count from the last start of the gateway that answered. With several gateways, each one counts what it handled itself.</p>
    </>
  )
}

function Detail({ inputs, source, kind }: { inputs: InputSet; source: Source; kind: SourceKind | undefined }) {
  const navigate = route.useNavigate()
  const place = usePlaceName()
  const project = useQuery(projectsQuery).data?.items.find((p) => p.id === source.project_id)
  const canManage = useMay('source.manage')(scopeOf(source))
  const test = useMutation({ mutationFn: () => api<AccountTest>(`/sources/${source.id}/test`, { method: 'POST' }) })
  const { version } = inputs
  const h = source.health
  const own = { version, size: 'default' } as const
  const actions = canManage && (
    <>
      <Button variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>{test.isPending ? 'Testing' : 'Test'}</Button>
      {kind && <EditSource source={source} kind={kind} version={version} />}
      {source.enabled && !project?.archived_at && (source.paused
        ? <InputsDialog {...own} trigger="Resume" title={`Resume ${source.name}`} confirm="Resume" description="It takes messages again within seconds." changes={() => [{ action: 'pause', id: source.id, paused: false }]} done={() => `${source.name} resumed`} />
        : <InputsDialog {...own} trigger="Pause" title={`Pause ${source.name}`} confirm="Pause" description={<>For maintenance. It takes no new messages until you resume it, and still counts as an enabled input. To stop using it, disable it instead.{source.loss_warning && <strong className="mt-2 block text-warning">{source.loss_warning}</strong>}</>} changes={() => [{ action: 'pause', id: source.id, paused: true }]} done={() => `${source.name} paused`} />)}
      {source.enabled
        ? <InputsDialog {...own} trigger="Disable" title={`Disable ${source.name}`} confirm="Disable" destructive description="It is no longer an input. It gives back what is not stored yet, and what it delivered is still sent. For a short maintenance, pause it instead." changes={() => [{ action: 'enable', id: source.id, enabled: false }]} done={() => `${source.name} disabled`} />
        : <InputsDialog {...own} trigger="Enable" title={`Enable ${source.name}`} confirm="Enable" description={source.paused ? 'It becomes an input again, but it is paused and takes no messages until you resume it.' : 'It takes messages within seconds.'} changes={() => [{ action: 'enable', id: source.id, enabled: true }]} done={() => `${source.name} enabled`} />}
      <InputsDialog {...own} trigger="Remove" title={`Remove ${source.name}`} confirm="Remove" destructive description="Messages from it that wait here are not sent any more. The gateway also forgets which messages it received, so a new source that reads the same place can accept them twice."
        changes={() => [{ action: 'remove', id: source.id }]} done={() => { void navigate({ search: {} }); return `${source.name} removed` }} />
    </>
  )
  return (
    <>
      <PageHeader title={source.name} description={<><Link to="/sources" search={{}} className="text-primary underline underline-offset-2">Email sources</Link>, {kind?.name ?? humanize(source.kind)}, {place(scopeOf(source))}</>} actions={actions} />
      {project?.archived_at && <p role="status" className="border-b bg-warning/10 px-4 py-1.5 text-sm md:px-6">Its project is archived, so it takes nothing until the project is brought back.</p>}
      {(test.data || test.error) && (
        <SettingsSection title={test.data ? (test.data.ok ? 'The test passed' : 'The test failed') : 'The test did not run'} text="It took no message.">
          {test.data ? <TestSteps steps={test.data.steps} /> : <FormError error={test.error} />}
        </SettingsSection>
      )}
      <SettingsSection title="Health" text={h ? `As this gateway sees it, since ${formatDateTime(h.since)}.` : undefined}>
        {source.loss_warning && <p className="mb-2 text-sm text-warning">{source.loss_warning}</p>}
        <Facts items={{
          State: <Status source={source} />,
          Problem: h?.problem && <span className="text-destructive">{h.problem}</span>,
          'Waiting at the source': lagOf(source),
          ...(h && {
            'In flight': count(h.in_flight),
            Accepted: count(h.accepted),
            'Duplicates, not stored again': count(h.duplicates),
            Refused: <>{count(h.refused)} <Link to="/sources" search={{ view: 'quarantine', source_id: source.id, project: source.project_id, env: source.environment }} className="text-primary underline underline-offset-2">See the quarantine</Link></>,
            'Given back to try later': count(h.retried),
            Lost: h.lost === null ? 'None: the source keeps each message until it is stored here' : `${count(h.lost)} that the gateway knows of`,
            'Last accepted': h.last_accepted_at ? formatDateTime(h.last_accepted_at) : 'None since the start',
          }),
        }} />
      </SettingsSection>
      {source.endpoint && (
        <SettingsSection title="Address for the sender" text="Enter it where the messages come from. If the sender reaches the gateway under another host name, change that part.">
          <CopyValue label="Address" value={window.location.origin + source.endpoint} />
        </SettingsSection>
      )}
      <SettingsSection title="Connection" text={kind?.advice}>
        <Facts items={Object.fromEntries(kind
          ? kind.fields.map((f) => {
            const value = source.settings[f.name] ?? f.default
            const isSet = f.secret ? source.secrets_set.includes(f.name) : value !== null
            return [f.label, !isSet ? 'Not set' : f.secret ? 'Set, and never shown' : f.kind === 'certificates' ? 'Set' : (f.options.find((o) => o.value === value)?.label ?? String(value))]
          })
          : Object.entries(source.settings).map(([name, value]) => [humanize(name), String(value)]))} />
        {source.allow_internal_destination && <p className="mt-2 text-sm text-muted-foreground">An instance administrator allowed a private address or a local file for it.</p>}
      </SettingsSection>
      <SettingsSection title="What it may send">
        <Facts items={{
          Senders: source.senders.join(', ') + (source.null_sender ? ', and an empty sender' : ''),
          Classes: source.classes.map(humanize).join(', '),
          'Largest message': formatBytes(source.max_size),
          'Recipients per message': count(source.max_recipients),
          'Stored at the same time': count(source.concurrency),
          'Taken in advance': count(source.prefetch),
          'Messages per second': source.rate_per_second === null ? 'No limit' : count(source.rate_per_second),
        }} />
      </SettingsSection>
    </>
  )
}

function Quarantine({ sources }: { sources: Source[] }) {
  const { source_id } = route.useSearch()
  const navigate = route.useNavigate()
  const { projectId, environment } = useScope()
  const list = usePaged<QuarantinedMessage>('inputs', '/quarantine', { project_id: projectId, environment, source_id }, projectId !== undefined)
  const here = sources.filter((s) => s.project_id === projectId && s.environment === environment)
  const columns: Column<QuarantinedMessage>[] = [
    { name: 'Reason', width: 'minmax(0,1.6fr)', cell: (m) => <><span className="font-medium">{m.reason}</span><span className="block text-xs text-muted-foreground">{humanize(m.code)}</span></> },
    { name: 'Source', width: 'minmax(0,1fr)', cell: (m) => (sources.some((s) => s.id === m.source_id) ? <Link to="/sources" search={{ source: m.source_id }} className="text-primary underline underline-offset-2">{m.source_name}</Link> : <>{m.source_name} <span className="text-muted-foreground">(removed)</span></>) },
    { name: 'Size', width: '7rem', align: 'end', cell: (m) => <span className="tabular-nums">{formatBytes(m.size_bytes)}</span> },
    { name: 'Refused', width: '8rem', cell: (m) => <When at={m.at} /> },
  ]
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-2 md:px-6">
        <p className="min-w-0 flex-1 basis-72 text-sm text-muted-foreground">Messages that a source delivered and the gateway refused for good. The reason is kept for as long as the settings of the gateway say, and nothing of the message. Correct the cause and submit the message again. A source with its own place for refused messages keeps them there.</p>
        <ChoiceField aria-label="Source" className="w-full sm:w-56" value={source_id ?? ''} onValueChange={(selected) => void navigate({ search: { view: 'quarantine', source_id: selected || undefined } })}>
          <option value="">Any source</option>
          {here.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          {source_id && !here.some((s) => s.id === source_id) && <option value={source_id}>Another source</option>}
        </ChoiceField>
      </div>
      <PagedList query={list} label="Quarantine" columns={columns} rowKey={(m) => m.id} empty={{ title: 'Nothing was refused', text: source_id ? 'No refused message of this source is kept.' : 'No refused message from a source is kept for this project and environment.' }} />
    </>
  )
}

export function Inputs() {
  const { view = 'sources', source: sourceId } = route.useSearch()
  const navigate = route.useNavigate()
  const { projectId, environment } = useScope()
  const projects = useQuery(projectsQuery)
  const place = usePlaceName()
  const manages = useMay('source.manage')
  const canReadMessages = useCan('message.read')
  // The numbers of a source change without an event.
  const inputs = useQuery({ queryKey: ['inputs'], queryFn: () => api<InputSet>('/inputs'), refetchInterval: 10_000 })
  const kinds = useQuery({ queryKey: ['source-kinds'], queryFn: () => api<Page<SourceKind>>('/source-kinds'), staleTime: Infinity })

  const isDenied = inputs.error instanceof ApiError && inputs.error.status === 403
  if (inputs.isPending) return <><PageHeader title="Email sources" /><RowsSkeleton /></>
  if (inputs.isLoadingError || isDenied) return <><PageHeader title="Email sources" /><ErrorState error={inputs.error} retry={() => void inputs.refetch()} /></>
  const set = inputs.data
  const forms = kinds.data?.items ?? []

  const source = set.sources.find((s) => s.id === sourceId)
  if (sourceId) {
    return source
      ? <><StaleNotice query={inputs} /><Detail key={source.id} inputs={set} source={source} kind={forms.find((k) => k.kind === source.kind)} /></>
      : <><PageHeader title="Email sources" /><EmptyState title="This source does not exist" action={<Button nativeButton={false} variant="outline" render={<Link to="/sources" search={{}} />}>See all sources</Button>}>It was removed, or you do not have access to it.</EmptyState></>
  }
  const project = projects.data?.items.find((p) => p.id === projectId)
  const scope = project && { workspace_id: project.workspace_id, project_id: project.id, environment }
  return (
    <>
      <PageHeader title="Email sources" description="The ways in which applications hand over mail to this gateway." actions={<>
        <Switches inputs={set} />
        {scope && manages(scope) && !closedBecause(project, environment) && forms.length > 0 && <AddSource inputs={set} kinds={forms} scope={scope} place={place(scope)} onAdded={(id) => void navigate({ search: { source: id } })} />}
      </>} />
      <ViewLinks label="Source views" to="/sources" current={view} views={[['sources', 'Sources'], ...(canReadMessages ? [['quarantine', 'Quarantine'] as const] : [])]} />
      <StaleNotice query={inputs} />
      {kinds.isError && <div className="border-b px-4 py-2 md:px-6"><FormError error={new Error('The forms for sources could not be loaded, so sources cannot be added or edited now. Reload the page to try again.')} /></div>}
      {view === 'quarantine' ? <Quarantine sources={set.sources} /> : <SourceList inputs={set} kinds={forms} />}
    </>
  )
}
