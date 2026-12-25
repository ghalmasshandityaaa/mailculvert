import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { PagedList, type Column } from '@/components/data-list'
import { NativeSelect } from '@/components/native-select'
import { Field, PageHeader } from '@/components/page'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatAge, formatBytes, formatDateTime, humanize } from '@/lib/format'
import { accountsQuery, projectsQuery, useCan, usePaged } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import type { Period, QuotaLimit } from '@/lib/types'

const zone = Intl.DateTimeFormat().resolvedOptions().timeZone
const periodNames: Record<Period['kind'], string> = {
  second: 'per second', minute: 'per minute', hour: 'per hour', rolling_24_hours: 'in any 24 hours',
  day: 'per day', week: 'per week', month: 'per month', custom: 'per custom period', sliding: 'in a sliding window',
}
const amount = (limit: QuotaLimit, value: number) => (limit.unit === 'bytes' ? formatBytes(value) : value.toLocaleString())

function describe(period: Period): string {
  if (period.kind === 'sliding') return `in any ${period.length / 60} minutes`
  return 'zone' in period ? `${periodNames[period.kind]}, ${period.zone} time` : periodNames[period.kind]
}

function PeriodFields({ initial }: { initial?: Period }) {
  const [kind, setKind] = useState<Period['kind']>(initial?.kind ?? 'day')
  return (
    <>
      <Field id="period" label="Period">
        <NativeSelect id="period" name="period" value={kind} onChange={(e) => setKind(e.target.value as Period['kind'])}>
          {(['second', 'minute', 'hour', 'day', 'week', 'month', 'rolling_24_hours', 'sliding'] as const).map((k) => <option key={k} value={k}>{humanize(periodNames[k])}</option>)}
        </NativeSelect>
      </Field>
      {(kind === 'day' || kind === 'week' || kind === 'month') && (
        <div className="grid grid-cols-2 gap-3">
          <Field id="zone" label="Time zone"><Input id="zone" name="zone" required defaultValue={initial && 'zone' in initial ? initial.zone : zone} /></Field>
          <Field id="at" label="Resets at"><Input id="at" name="at" type="time" required defaultValue={initial && 'at' in initial ? initial.at.slice(0, 5) : '00:00'} /></Field>
        </div>
      )}
      {kind === 'month' && <Field id="day" label="Day of the month" hint="In shorter months the last day is used."><Input id="day" name="day" type="number" min={1} max={31} required defaultValue={initial?.kind === 'month' ? initial.day : 1} /></Field>}
      {kind === 'sliding' && <Field id="minutes" label="Length in minutes"><Input id="minutes" name="minutes" type="number" min={1} max={44640} required defaultValue={initial?.kind === 'sliding' ? initial.length / 60 : 60} /></Field>}
    </>
  )
}

function readPeriod(form: FormData): Period {
  const kind = String(form.get('period')) as Period['kind']
  const at = `${form.get('at')}:00`
  const where = String(form.get('zone'))
  if (kind === 'day') return { kind, zone: where, at }
  if (kind === 'week') return { kind, zone: where, at, starts_on: 'monday' }
  if (kind === 'month') return { kind, zone: where, at, day: Number(form.get('day')) }
  if (kind === 'sliding') return { kind, length: Number(form.get('minutes')) * 60 }
  return { kind } as Period
}

function Use({ limit }: { limit: QuotaLimit }) {
  const used = limit.cap === 0 ? 100 : Math.min(100, Math.round(((limit.cap - limit.remaining) / limit.cap) * 100))
  const tone = used >= 95 ? 'bg-destructive' : used >= 80 ? 'bg-warning' : 'bg-primary'
  return (
    <div>
      <div className="flex justify-between gap-2 text-xs"><span>{amount(limit, limit.remaining)} left of {amount(limit, limit.cap)}</span><span className="text-muted-foreground tabular-nums">{used}% used</span></div>
      <div aria-hidden className="mt-1 h-1.5 rounded-full bg-muted"><div className={`h-full rounded-full ${tone}`} style={{ width: `${used}%` }} /></div>
    </div>
  )
}

export function Limits() {
  const { projectId, environment } = useScope()
  const accounts = useQuery(accountsQuery)
  const projects = useQuery(projectsQuery)
  const project = projects.data?.items.find((p) => p.id === projectId)
  const canManage = useCan('quota.manage')
  const list = usePaged<QuotaLimit>('limits', '/limits', { project_id: projectId, environment }, projectId !== undefined)
  const ownerName = ({ owner }: QuotaLimit) =>
    (owner.kind === 'account' ? accounts.data?.items.find((a) => a.id === owner.id)?.name : owner.kind === 'project' ? projects.data?.items.find((p) => p.id === owner.id)?.name : undefined) ?? (owner.kind === 'workspace' ? 'Whole workspace' : owner.id)

  const add = canManage && project && (
    <ActionDialog size="default" trigger="Add limit" title="Add a limit" confirm="Add" description="A message is sent only when every limit that applies to it has room. The amount is reserved before sending, so a limit is never exceeded."
      run={(form) => {
        const [kind, id] = String(form.get('owner')).split(' ')
        return api('/limits', { method: 'POST', body: { owner: { kind, id }, purpose: 'cap', unit: form.get('unit'), cap: Number(form.get('cap')), period: readPeriod(form) } })
      }}
      done={() => 'Limit added'}>
      <Field id="owner" label="Applies to">
        <NativeSelect id="owner" name="owner">
          <option value={`project ${project.id}`}>Project {project.name}</option>
          <option value={`workspace ${project.workspace_id}`}>The whole workspace</option>
          {accounts.data?.items.map((a) => <option key={a.id} value={`account ${a.id}`}>Account {a.name}</option>)}
        </NativeSelect>
      </Field>
      <div className="grid grid-cols-2 gap-3">
        <Field id="cap" label="Amount"><Input id="cap" name="cap" type="number" min={0} required /></Field>
        <Field id="unit" label="Of"><NativeSelect id="unit" name="unit"><option value="recipients">Recipients</option><option value="messages">Messages</option><option value="bytes">Bytes</option></NativeSelect></Field>
      </div>
      <PeriodFields />
    </ActionDialog>
  )
  const columns: Column<QuotaLimit>[] = [
    { name: 'Applies to', width: 'minmax(0,1fr)', cell: (l) => <><span className="font-medium">{ownerName(l)}</span><span className="block text-xs text-muted-foreground">{humanize(l.owner.kind)}{l.purpose === 'free_allowance' && ', free allowance only'}</span></> },
    { name: 'Limit', width: 'minmax(0,1fr)', cell: (l) => <>{amount(l, l.cap)} {l.unit === 'bytes' ? '' : l.unit} {describe(l.period)}</> },
    { name: 'Use', width: 'minmax(0,1.3fr)', cell: (l) => <Use limit={l} /> },
    { name: 'Resets', width: '8rem', cell: (l) => <time dateTime={l.next_reset_at} title={formatDateTime(l.next_reset_at)}>{formatAge(l.next_reset_at)}</time> },
    { name: 'Runs out', width: '9rem', cell: (l) => (l.exhausted_at ? <span className="text-warning">Estimated {formatAge(l.exhausted_at)}</span> : l.is_shared ? 'Shared with others' : 'Not expected') },
    { name: 'Actions', width: '10rem', align: 'end', cell: (l) => canManage && !l.is_shared && (
      <span className="inline-flex gap-1">
        <ActionDialog trigger="Edit" about={ownerName(l)} title="Change this limit" confirm="Save" description="A lower limit applies at once. What has been used stays counted."
          run={(form) => api(`/limits/${l.id}`, { method: 'PUT', ifMatch: l.version, body: { cap: Number(form.get('cap')), period: readPeriod(form) } })} done={() => 'Limit changed'}>
          <Field id="cap" label={`Amount (${l.unit})`}><Input id="cap" name="cap" type="number" min={0} required defaultValue={l.cap} /></Field>
          <PeriodFields initial={l.period} />
        </ActionDialog>
        <ActionDialog trigger="Delete" about={ownerName(l)} title="Delete this limit" confirm="Delete" destructive description="Nothing holds back mail on this limit any more, and its history is removed."
          run={() => api(`/limits/${l.id}`, { method: 'DELETE', ifMatch: l.version })} done={() => 'Limit deleted'} />
      </span>) },
  ]
  return (
    <>
      <PageHeader title="Quotas" actions={add} />
      <PagedList query={list} label="Quotas" columns={columns} rowKey={(l) => l.id} empty={{ title: 'No limits', text: 'Add the daily or monthly allowance of your providers, so that the gateway changes to another account before one is refused.', action: add }} />
    </>
  )
}
