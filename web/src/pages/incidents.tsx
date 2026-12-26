import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { ActionDialog } from '@/components/action-dialog'
import { ChannelDialog, TestChannel } from '@/components/alert-channel-form'
import { RuleDialog, RuleSwitch } from '@/components/alert-rule-form'
import { AlertsDialog } from '@/components/change-dialog'
import { DataList, PagedList, type Column } from '@/components/data-list'
import { Facts } from '@/components/facts'
import { WindowDialog } from '@/components/maintenance-form'
import { ChoiceField } from '@/components/choice-field'
import { EmptyState, ErrorState, Field, PageHeader, RowsSkeleton, StaleNotice } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Input } from '@/components/ui/input'
import { ViewLinks } from '@/components/view-links'
import { describeCondition, describeSchedule, describeTarget, scopesOf } from '@/lib/alerting'
import { api, ApiError } from '@/lib/api'
import { formatAge, formatDateTime, formatDuration, humanize } from '@/lib/format'
import { usePlaceName } from '@/lib/names'
import { projectsQuery, sessionQuery, useCan, useMay, usePaged } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { SettingsSection } from '@/pages/settings'
import type { AlertChannel, AlertChannelKind, Alerting, AlertRule, Environment, InAppNotice, Incident, IncidentReport, IncidentStep, MaintenanceWindow, Page } from '@/lib/types'

const route = getRouteApi('/incidents')
const linked = 'text-primary underline underline-offset-2'
const When = ({ at }: { at: string }) => <time dateTime={at} title={formatDateTime(at)}>{formatAge(at)}</time>

const steps: Record<IncidentStep, string> = {
  opened: 'Opened',
  announced: 'Told after a maintenance window',
  suppressed: 'Nobody told: maintenance window',
  reminded: 'Reminder',
  escalated: 'Escalated: nobody had acknowledged it',
  acknowledged: 'Acknowledged',
  resolved: 'Resolved: the condition stayed clear',
  closed: 'Closed by hand',
  rule_ended: 'Ended: its rule was disabled or removed',
}

/** The page that explains the trouble, for whoever may open it. */
function SubjectLinks({ incident: { subject, condition } }: { incident: Incident }) {
  const can = { provider: useCan('provider.read'), message: useCan('message.read'), quota: useCan('quota.read'), route: useCan('route.read'), credential: useCan('credential.manage'), member: useCan('member.manage'), backup: useCan('backup.manage'), audit: useCan('audit.read'), metrics: useCan('metrics.read') }
  if (!subject) return null
  const { kind, id } = subject
  const at = { project: subject.scope.project_id, env: subject.scope.environment as Environment | undefined }
  const links = [
    kind === 'account' && can.provider && <Link to="/accounts" className={linked}>Sending accounts</Link>,
    kind === 'account' && id && can.message && <Link to="/messages" search={{ account_id: id }} className={linked}>Messages this account handled</Link>,
    kind === 'queue' && can.message && <Link to="/queue" search={{ ...at, view: condition === 'unknown_outcomes' ? 'unknown' : condition === 'dead_letters_growing' ? 'dead' : 'waiting' }} className={linked}>The queue</Link>,
    kind === 'environment' && can.message && condition === 'unknown_outcomes' && <Link to="/queue" search={{ ...at, view: 'unknown' }} className={linked}>Unknown outcomes</Link>,
    kind === 'environment' && can.message && condition === 'dead_letters_growing' && <Link to="/queue" search={{ ...at, view: 'dead' }} className={linked}>Dead letters</Link>,
    kind === 'environment' && can.route && condition === 'no_eligible_route' && <Link to="/routing" search={at} className={linked}>Routing</Link>,
    kind === 'environment' && can.message && condition === 'failure_rate' && <Link to="/messages" search={at} className={linked}>Messages</Link>,
    kind === 'limit' && can.quota && <Link to="/quotas" className={linked}>Quotas</Link>,
    kind === 'source' && id && can.provider && <Link to="/sources" search={{ source: id }} className={linked}>The email source</Link>,
    kind === 'credential' && can.credential && <Link to="/credentials" className={linked}>Credentials</Link>,
    kind === 'service_token' && can.member && <Link to="/members" search={{ view: 'programs' }} className={linked}>Service accounts</Link>,
    (kind === 'disk' || kind === 'storage' || kind === 'backup') && can.backup && <Link to="/data" className={linked}>Data and recovery</Link>,
    kind === 'audit_chain' && can.audit && <Link to="/audit" className={linked}>Audit trail</Link>,
    kind === 'metrics' && can.metrics && <Link to="/analytics" className={linked}>Analytics</Link>,
  ].filter(Boolean)
  return links.length > 0 && <span className="flex flex-wrap gap-x-4 gap-y-1">{links.map((link, i) => <span key={i}>{link}</span>)}</span>
}

function Acknowledge({ incident, size }: { incident: Incident; size?: 'default' }) {
  return (
    <ActionDialog trigger="Acknowledge" about={incident.name} size={size} title="Acknowledge this incident" confirm="Acknowledge" description="Tells the others that you look after it. Reminders and escalation stop. It stays open until the condition clears."
      run={(form) => api(`/incidents/${incident.id}/acknowledge`, { method: 'POST', body: form.get('note') ? { reason: form.get('note') } : {} })} done={() => 'Incident acknowledged'}>
      <Field id="note" label="Note (optional)" hint="Kept in the history and the audit trail. Do not include an email address."><Input id="note" name="note" maxLength={190} autoComplete="off" aria-describedby="note-hint" /></Field>
    </ActionDialog>
  )
}

const states = ['open', 'acknowledged', 'resolved'] as const
const severities = ['warning', 'critical'] as const

function IncidentList() {
  const search = route.useSearch()
  const state = states.find((s) => s === search.state)
  const severity = severities.find((s) => s === search.severity)
  const navigate = route.useNavigate()
  const canAcknowledge = useCan('incident.acknowledge')
  const list = usePaged<Incident>('incidents', '/incidents', { state, severity })
  const columns: Column<Incident>[] = [
    { name: 'Incident', width: 'minmax(0,1.6fr)', cell: (i) => <><Link to="/incidents" search={{ incident: i.id }} className={`font-medium ${linked}`}>{i.title}</Link><span className="block text-xs text-muted-foreground">{i.name}{i.detail && `: ${i.detail}`}</span></> },
    { name: 'Severity', width: '7rem', cell: (i) => <StateLabel state={i.severity} /> },
    { name: 'State', width: '9rem', cell: (i) => <StateLabel state={i.state} /> },
    { name: 'Opened', width: '8rem', cell: (i) => <When at={i.opened_at} /> },
    { name: 'Resolved', width: '8rem', cell: (i) => (i.resolved_at ? <When at={i.resolved_at} /> : 'Not yet') },
    { name: 'Actions', width: '8rem', align: 'end', cell: (i) => canAcknowledge && i.state === 'open' && <Acknowledge incident={i} /> },
  ]
  return (
    <>
      <div className="flex flex-wrap gap-2 border-b px-4 py-2 md:px-6">
        <ChoiceField aria-label="State" className="w-full sm:w-44" value={state ?? ''} onValueChange={(selected) => void navigate({ search: { severity, state: selected || undefined } })}>
          <option value="">Any state</option>
          {states.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
        </ChoiceField>
        <ChoiceField aria-label="Severity" className="w-full sm:w-44" value={severity ?? ''} onValueChange={(selected) => void navigate({ search: { state, severity: selected || undefined } })}>
          <option value="">Any severity</option>
          {severities.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
        </ChoiceField>
      </div>
      <PagedList layout="stream" query={list} label="Incidents" columns={columns} rowKey={(i) => i.id} empty={state || severity ? { title: `No ${[state, severity].filter(Boolean).join(' ')} incidents`, text: 'Choose another state or severity to see more.' } : { title: 'No incidents', text: 'When an alert rule finds something wrong, it appears here.' }} />
    </>
  )
}

function IncidentDetail({ id }: { id: string }) {
  const canAcknowledge = useCan('incident.acknowledge')
  const canManage = useCan('alert.manage')
  const { data: session } = useQuery(sessionQuery)
  const report = useQuery({ queryKey: ['incidents', id], queryFn: () => api<IncidentReport>(`/incidents/${encodeURIComponent(id)}`) })
  const alerting = useQuery({ queryKey: ['alerts'], enabled: canManage, queryFn: () => api<Alerting>('/alerts') })
  const back = <Link to="/incidents" search={{}} className={linked}>All incidents</Link>
  if (report.isPending) return <><PageHeader title="Incident" description={back} /><RowsSkeleton /></>
  if (!report.data || (report.error instanceof ApiError && report.error.status === 404)) return <><PageHeader title="Incident" description={back} /><ErrorState error={report.error} retry={() => void report.refetch()} /></>
  const { incident: i, history, deliveries } = report.data
  const who = (actor: string | null) => (actor === null ? 'the gateway' : actor === session?.user.id ? 'you' : actor === 'console' ? 'the console of the server' : <span className="font-mono text-xs break-all">{actor}</span>)
  return (
    <>
      <PageHeader title={i.title} description={back} actions={canAcknowledge && i.state !== 'resolved' && (
        <>
          {i.state === 'open' && <Acknowledge incident={i} size="default" />}
          <ActionDialog size="default" trigger="Close" about="this incident" title="Close this incident" confirm="Close it" reason description="It counts as resolved at once. If the condition still holds, a new incident opens after the usual time."
            run={(form) => api(`/incidents/${i.id}/close`, { method: 'POST', body: { reason: form.get('reason') } })} done={() => 'Incident closed'} />
        </>
      )} />
      <StaleNotice query={report} />
      <SettingsSection title={i.name} text={i.subject ? undefined : 'It is about something that the whole installation shares, so its name and numbers are not shown here. An instance administrator can see them.'}>
        <Facts items={{
          State: <StateLabel state={i.state} />,
          Severity: <StateLabel state={i.severity} />,
          'What was found': i.detail,
          Class: i.subject?.class && humanize(i.subject.class),
          Rule: i.rule,
          Opened: formatDateTime(i.opened_at),
          Acknowledged: i.acknowledged_at && formatDateTime(i.acknowledged_at),
          Escalated: i.escalated_at && formatDateTime(i.escalated_at),
          Resolved: i.resolved_at && `${formatDateTime(i.resolved_at)}, after ${formatDuration(new Date(i.resolved_at).getTime() - new Date(i.opened_at).getTime())}`,
          'Look here': i.subject && <SubjectLinks incident={i} />,
        }} />
      </SettingsSection>
      {history.length > 0 && (
        <SettingsSection title="History">
          <ol className="divide-y text-sm">
            {history.map((step) => <li key={step.id} className="gap-4 py-1.5 sm:flex"><time dateTime={step.at} className="block w-56 shrink-0 text-muted-foreground tabular-nums">{formatDateTime(step.at)}</time><span className="min-w-0 flex-1">{steps[step.kind]}, by {who(step.actor)}{step.reason && <span className="block text-muted-foreground">{step.reason}</span>}</span></li>)}
          </ol>
        </SettingsSection>
      )}
      {canManage && i.subject && (
        <SettingsSection title="Notices" text={deliveries.length > 0 ? 'A service that accepted a notice may still not have shown it to anybody.' : 'No notice about it was sent outside the dashboard, or its rule belongs to a place that you do not manage.'}>
          {deliveries.length > 0 && (
            <ul className="divide-y text-sm">
              {deliveries.map((d) => (
                <li key={d.id} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-0.5 py-1.5">
                  <span className="min-w-0">{alerting.data?.channels.find((c) => c.id === d.channel_id)?.name ?? 'A channel that was removed or is not yours'}{d.address && ` to ${d.address}`}<span className="block text-xs text-muted-foreground">{formatDateTime(d.created_at)}, {d.attempts === 1 ? '1 attempt' : `${d.attempts} attempts`}{d.trouble && `. ${d.trouble}`}</span></span>
                  <StateLabel state={`notice_${d.state}`} />
                </li>
              ))}
            </ul>
          )}
        </SettingsSection>
      )}
    </>
  )
}

function Notices() {
  const list = usePaged<InAppNotice>('incidents', '/notices', {})
  const columns: Column<InAppNotice>[] = [
    { name: 'Notice', width: 'minmax(0,1fr)', cell: (n) => <span className="font-medium">{steps[n.kind]}</span> },
    { name: 'Incident', width: 'minmax(0,1.6fr)', cell: (n) => <><Link to="/incidents" search={{ incident: n.incident.id }} className={linked}>{n.incident.title}</Link><span className="block text-xs text-muted-foreground">{n.incident.name}{n.count > 1 && ` and ${n.count - 1} more`}</span></> },
    { name: 'Severity', width: '7rem', cell: (n) => <StateLabel state={n.incident.severity} /> },
    { name: 'When', width: '8rem', cell: (n) => <When at={n.at} /> },
  ]
  return <PagedList layout="stream" query={list} label="Notices" columns={columns} rowKey={(n) => n.id} empty={{ title: 'No notices', text: 'Rules that tell people in the dashboard list their notices here.' }} />
}

type Configured = { alerting: Alerting; kinds: AlertChannelKind[]; scopes: Record<string, string>[]; place: (scope: Record<string, string>) => string }

function Concerns({ alerting }: { alerting: Alerting }) {
  if (alerting.concerns.length === 0) return null
  return (
    <section aria-label="Concerns" className="border-b border-warning/50 bg-warning/10 px-4 py-3 text-sm md:px-6">
      <h2 className="font-semibold">You may not hear of trouble</h2>
      <ul className="mt-1 space-y-1">
        {alerting.concerns.map((c) => (c.kind === 'only_through_gateway'
          ? <li key={c.rule_id}><strong className="font-medium">{alerting.rules.find((r) => r.id === c.rule_id)?.name ?? 'A rule'}</strong> is about delivery, but outside the dashboard only mail through the gateway tells of it. When delivery stops, so does the notice. Add a channel that does not use the gateway.</li>
          : <li key={c.channel_id}><strong className="font-medium">{alerting.channels.find((ch) => ch.id === c.channel_id)?.name ?? 'A channel'}</strong> uses the mail server of a sending account or of the gateway, so both can fail together. Use a server and a sign-in of its own.</li>))}
      </ul>
    </section>
  )
}

function Rules({ alerting, kinds, scopes, place }: Configured) {
  const { version, rules, channels } = alerting
  const add = <RuleDialog alerting={alerting} kinds={kinds} scopes={scopes} />
  const columns: Column<AlertRule>[] = [
    { name: 'Rule', width: 'minmax(0,1.5fr)', cell: (r) => <><span className="font-medium">{r.name}</span><span className="block text-xs text-muted-foreground">{describeCondition(r.condition)}, in {place(r.scope)}</span></> },
    { name: 'Severity', width: '6rem', cell: (r) => <StateLabel state={r.severity} /> },
    { name: 'Tells', width: 'minmax(0,1.3fr)', cell: (r) => <>{humanize(r.notify.map((t) => describeTarget(t, channels)).join(', '))}{r.escalate_after_seconds !== null && <span className="block text-xs text-muted-foreground">If nobody acknowledges it within {(r.escalate_after_seconds / 60).toLocaleString()} minutes: {r.escalate_to.map((t) => describeTarget(t, channels)).join(', ')}</span>}</> },
    { name: 'State', width: '6rem', cell: (r) => <StateLabel state={r.enabled ? 'enabled' : 'disabled'} /> },
    { name: 'Actions', width: '13rem', cell: (r) => (
      <span className="flex flex-wrap gap-1">
        <RuleDialog rule={r} alerting={alerting} kinds={kinds} scopes={scopes} />
        <RuleSwitch rule={r} version={version} />
        <AlertsDialog trigger="Remove" about={r.name} title={`Remove ${r.name}`} confirm="Remove" destructive version={version} description="Its open incidents end without a notice, and no new ones open. To stop it for a while, disable it instead." changes={() => [{ action: 'remove_rule', id: r.id }]} done={() => `${r.name} removed`} />
      </span>) },
  ]
  return (
    <>
      <div className="flex justify-end border-b px-4 py-2 md:px-6">{add}</div>
      {rules.length === 0 ? <EmptyState title="No alert rules" action={add}>Without a rule no incident opens, whatever happens.</EmptyState> : <DataList layout="cards" label="Alert rules" columns={columns} rows={rules} rowKey={(r) => r.id} />}
    </>
  )
}

function Channels({ alerting, kinds, scopes, place }: Configured) {
  const { version, rules, channels } = alerting
  const add = <ChannelDialog alerting={alerting} kinds={kinds} scopes={scopes} />
  const users = (channel: AlertChannel) => rules.filter((r) => [...r.notify, ...r.escalate_to].some((t) => t.kind !== 'in_app' && t.channel === channel.id))
  const kindOf = (channel: AlertChannel) => kinds.find((k) => k.kind === channel.kind)
  const columns: Column<AlertChannel>[] = [
    { name: 'Channel', width: 'minmax(0,1fr)', cell: (c) => <><span className="font-medium">{c.name}</span><span className="block text-xs text-muted-foreground">{kindOf(c)?.name ?? humanize(c.kind)}, in {place(c.scope)}</span></> },
    { name: 'Used by', width: 'minmax(0,1.4fr)', cell: (c) => users(c).map((r) => r.name).join(', ') || <span className="text-warning">No rule, so it tells nothing yet</span> },
    { name: 'Actions', width: '13rem', cell: (c) => (
      <span className="flex flex-wrap items-center gap-1">
        <TestChannel channel={c} isEmail={kindOf(c)?.is_email ?? false} />
        <ChannelDialog channel={c} alerting={alerting} kinds={kinds} scopes={scopes} />
        {users(c).length === 0 && <AlertsDialog trigger="Remove" about={c.name} title={`Remove ${c.name}`} confirm="Remove" destructive version={version} description="Its settings and secrets are deleted." changes={() => [{ action: 'remove_channel', id: c.id }]} done={() => `${c.name} removed`} />}
      </span>) },
  ]
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2 md:px-6"><p className="text-sm text-muted-foreground">A channel can be removed when no rule uses it.</p>{add}</div>
      {channels.length === 0 ? <EmptyState title="No channels" action={add}>Without a channel, incidents show only in this dashboard and nobody is told who is not looking.</EmptyState> : <DataList layout="cards" label="Channels" columns={columns} rows={channels} rowKey={(c) => c.id} />}
    </>
  )
}

function Windows({ alerting: { version, windows }, scopes, place }: Configured) {
  const add = <WindowDialog version={version} scopes={scopes} />
  const columns: Column<MaintenanceWindow>[] = [
    { name: 'Window', width: 'minmax(0,1fr)', cell: (w) => <><span className="font-medium">{w.name}</span><span className="block text-xs text-muted-foreground">In {place(w.scope)}</span></> },
    { name: 'When', width: 'minmax(0,1.5fr)', cell: (w) => describeSchedule(w) },
    { name: 'Actions', width: '10rem', cell: (w) => (
      <span className="flex flex-wrap gap-1">
        <WindowDialog window={w} version={version} scopes={scopes} />
        <AlertsDialog trigger="Remove" about={w.name} title={`Remove ${w.name}`} confirm="Remove" destructive version={version} description="People are told of incidents at these times again." changes={() => [{ action: 'remove_window', id: w.id }]} done={() => `${w.name} removed`} />
      </span>) },
  ]
  return (
    <>
      <div className="flex justify-end border-b px-4 py-2 md:px-6">{add}</div>
      {windows.length === 0 ? <EmptyState title="No maintenance windows" action={add}>Add one for planned work, so that nobody is woken for it.</EmptyState> : <DataList layout="cards" label="Maintenance windows" columns={columns} rows={windows} rowKey={(w) => w.id} />}
    </>
  )
}

function Configuration({ view }: { view: string }) {
  const { projectId, environment } = useScope()
  const projects = useQuery(projectsQuery)
  const place = usePlaceName()
  const manages = useMay('alert.manage')
  const alerting = useQuery({ queryKey: ['alerts'], queryFn: () => api<Alerting>('/alerts') })
  const kinds = useQuery({ queryKey: ['alert-channel-kinds'], queryFn: () => api<Page<AlertChannelKind>>('/alert-channel-kinds'), staleTime: Infinity })
  if (alerting.isPending || kinds.isPending) return <RowsSkeleton />
  if (kinds.isError) return <ErrorState error={kinds.error} retry={() => void kinds.refetch()} />
  if (alerting.isLoadingError || (alerting.error instanceof ApiError && alerting.error.status === 403)) return <ErrorState error={alerting.error} retry={() => void alerting.refetch()} />
  const project = projects.data?.items.find((p) => p.id === projectId)
  const scopes = scopesOf(project && { workspace_id: project.workspace_id, project_id: project.id, environment }).filter(manages)
  const Part = view === 'rules' ? Rules : view === 'channels' ? Channels : Windows
  return (
    <>
      <StaleNotice query={alerting} />
      <Concerns alerting={alerting.data} />
      <Part alerting={alerting.data} kinds={kinds.data.items} scopes={scopes} place={place} />
    </>
  )
}

const managed = [['rules', 'Alert rules'], ['channels', 'Channels'], ['windows', 'Maintenance windows']] as const

export function Incidents() {
  const { view = 'incidents', incident } = route.useSearch()
  const canManage = useCan('alert.manage')
  if (incident) return <IncidentDetail key={incident} id={incident} />
  return (
    <>
      <PageHeader title="Incidents" />
      <ViewLinks label="Incident views" to="/incidents" current={view} views={[['incidents', 'Incidents'], ['notices', 'Notices'], ...(canManage ? managed : [])]} />
      {view === 'notices' ? <Notices /> : managed.some(([name]) => name === view) ? <Configuration view={view} /> : <IncidentList />}
    </>
  )
}
