import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getRouteApi } from '@tanstack/react-router'
import { ActionDialog } from '@/components/action-dialog'
import { CheckField, FormDialog, FormField, FormGroup } from '@/components/change-dialog'
import { DataList, PagedList, type Column } from '@/components/data-list'
import { LimitUse } from '@/components/limit-use'
import { NativeSelect } from '@/components/native-select'
import { EmptyState, ErrorState, Field, PageHeader, RowsSkeleton, StaleNotice } from '@/components/page'
import { EnterUsage, ProviderFields, ProviderUsage } from '@/components/provider-usage'
import { Input } from '@/components/ui/input'
import { ViewLinks } from '@/components/view-links'
import { all, api } from '@/lib/api'
import { formatAge, formatDateTime, humanize } from '@/lib/format'
import { askableProvider, describeLimit, isCountedByProvider, periodNames, readProviderFields } from '@/lib/limits'
import { accountsQuery, projectsQuery, providersQuery, quotaGroupsQuery, useMay, usePaged, workspacesQuery } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { AddBudget, Budgets } from '@/pages/budgets'
import type { Account, Period, ProviderManifest, QuotaGroup, QuotaLimit } from '@/lib/types'

const route = getRouteApi('/quotas')
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone
const placeOf = (account: Account): Record<string, string> => (account.workspace_id ? { workspace_id: account.workspace_id } : {})

function PeriodFields({ initial }: { initial?: Period }) {
  const [kind, setKind] = useState<Period['kind']>(initial?.kind ?? 'day')
  return (
    <>
      <FormField name="period" label="Period">
        {(c) => <NativeSelect {...c} value={kind} onChange={(e) => setKind(e.target.value as Period['kind'])}>
          {(['second', 'minute', 'hour', 'day', 'week', 'month', 'rolling_24_hours', 'sliding'] as const).map((k) => <option key={k} value={k}>{humanize(periodNames[k])}</option>)}
        </NativeSelect>}
      </FormField>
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

/** `owners` are pairs of kind and identifier, with a name for each. */
function AddLimit({ owners, about }: { owners: [string, string][]; about?: string }) {
  return (
    <ActionDialog size={about ? 'sm' : 'default'} trigger="Add limit" about={about && `for ${about}`} title={about ? `Add a limit for ${about}` : 'Add a limit'} confirm="Add" description="A message is sent only when every limit that applies to it has room. The amount is reserved before sending, so a limit is never exceeded. What was sent before does not count."
      run={(form) => {
        const [kind, id] = String(form.get('owner')).split(' ')
        return api('/limits', { method: 'POST', body: { owner: { kind, id }, purpose: 'cap', unit: form.get('unit'), cap: Number(form.get('cap')), period: readPeriod(form) } })
      }}
      done={() => 'Limit added'}>
      {about
        ? <input type="hidden" name="owner" value={owners[0]?.[0]} />
        : <Field id="owner" label="Applies to"><NativeSelect id="owner" name="owner">{owners.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</NativeSelect></Field>}
      <div className="grid grid-cols-2 gap-3">
        <Field id="cap" label="Amount"><Input id="cap" name="cap" type="number" min={0} required /></Field>
        <Field id="unit" label="Of"><NativeSelect id="unit" name="unit"><option value="recipients">Recipients</option><option value="messages">Messages</option><option value="bytes">Bytes</option></NativeSelect></Field>
      </div>
      <PeriodFields />
    </ActionDialog>
  )
}

function LimitActions({ limit: l, about, provider }: { limit: QuotaLimit; about: string; provider?: ProviderManifest }) {
  return (
    <span className="inline-flex flex-wrap gap-1 @4xl:justify-end">
      {isCountedByProvider(l) && <EnterUsage limit={l} about={`of the ${about}`} />}
      <FormDialog trigger="Edit" about={about} title="Change this limit" confirm="Save" version={l.version} description="A lower limit applies at once. What has been used stays counted."
        run={(form) => api(`/limits/${l.id}`, { method: 'PUT', ifMatch: l.version, body: { cap: Number(form.get('cap')), period: readPeriod(form), ...readProviderFields(form, l, provider) } })} done={() => 'Limit changed'}>
        <FormField name="cap" label={`Amount (${l.unit})`}>{(c) => <Input {...c} type="number" min={1} required defaultValue={l.cap} />}</FormField>
        <PeriodFields initial={l.period} />
        <ProviderFields limit={l} provider={provider} />
      </FormDialog>
      <ActionDialog trigger="Delete" about={about} title="Delete this limit" confirm="Delete" destructive description="Nothing holds back mail on this limit any more, and its history is removed."
        run={() => api(`/limits/${l.id}`, { method: 'DELETE', ifMatch: l.version })} done={() => 'Limit deleted'} />
    </span>
  )
}

function GroupFields({ group, groups, accounts }: { group?: QuotaGroup; groups: QuotaGroup[]; accounts: Account[] }) {
  const providers = useQuery(providersQuery).data?.items ?? []
  const kinds = [...new Set(accounts.map((a) => a.provider))]
  const [provider, setProvider] = useState(group?.provider ?? kinds[0])
  const other = (account: Account) => groups.find((g) => g.id !== group?.id && g.account_ids.includes(account.id))
  return (
    <>
      <FormField name="name" label="Name">{(c) => <Input {...c} required maxLength={100} autoComplete="off" defaultValue={group?.name} />}</FormField>
      {!group && <FormField name="provider" label="Provider" hint="This cannot change later.">{(c) => <NativeSelect {...c} value={provider} onChange={(e) => setProvider(e.target.value)}>{kinds.map((k) => <option key={k} value={k}>{providers.find((p) => p.kind === k)?.name ?? humanize(k)}</option>)}</NativeSelect>}</FormField>}
      <FormGroup name="account_ids" label="Accounts of the same organization at the provider">
        {accounts.filter((a) => a.provider === provider).map((a) => {
          const taken = other(a)
          return <CheckField key={a.id} name="account_ids" value={a.id} label={a.name} disabled={taken !== undefined} hint={taken && `Already in ${taken.name}`} defaultChecked={group?.account_ids.includes(a.id)} />
        })}
      </FormGroup>
    </>
  )
}

function GroupDialog({ group, groups, accounts }: { group?: QuotaGroup; groups: QuotaGroup[]; accounts: Account[] }) {
  return (
    <FormDialog size={group ? 'sm' : 'default'} trigger={group ? 'Edit' : 'Add group'} about={group?.name} title={group ? `Change ${group.name}` : 'Add a quota group'} confirm="Save" version={group?.version}
      description="Mail of all its accounts counts in the limits of the group, on top of the limits that each account has. What they sent before does not count."
      run={(form) => {
        const body = { name: form.get('name'), account_ids: form.getAll('account_ids') }
        return group ? api(`/quota-groups/${group.id}`, { method: 'PUT', ifMatch: group.version, body }) : api('/quota-groups', { method: 'POST', body: { provider: form.get('provider'), ...body } })
      }}
      done={() => (group ? 'Group saved' : 'Group added. It holds nothing back until you add its limit.')}>
      <GroupFields group={group} groups={groups} accounts={accounts} />
    </FormDialog>
  )
}

function Groups({ accounts }: { accounts: Account[] }) {
  const canManage = useMay('quota.manage')({})
  const groups = useQuery(quotaGroupsQuery)
  const providers = useQuery(providersQuery).data?.items ?? []
  // The list above has only the limits of one project.
  const limits = useQuery({ queryKey: ['limits', 'all'], queryFn: () => all<QuotaLimit>('/limits') })
  if (groups.isPending || limits.isPending) return <RowsSkeleton rows={3} />
  const failed = [groups, limits].find((q) => q.isLoadingError)
  if (failed || !groups.data || !limits.data) return <ErrorState error={failed?.error} retry={() => { void groups.refetch(); void limits.refetch() }} />
  const items = groups.data.items
  const add = canManage && accounts.length > 0 && <GroupDialog groups={items} accounts={accounts} />
  const columns: Column<QuotaGroup>[] = [
    { name: 'Group', width: '12rem', cell: (g) => <><span className="font-medium">{g.name}</span><span className="block text-xs text-muted-foreground">{humanize(g.provider)}</span></> },
    { name: 'Accounts', width: 'minmax(0,1fr)', cell: (g) => g.account_ids.map((id) => accounts.find((a) => a.id === id)?.name ?? id).join(', ') || <span className="text-warning">None, so its limits count nothing</span> },
    { name: 'Shared limits', width: 'minmax(0,1.8fr)', cell: (g) => {
      const own = limits.data.items.filter((l) => l.owner.kind === 'quota_group' && l.owner.id === g.id)
      if (own.length === 0) return <span className="text-warning">No limit yet, so it holds nothing back</span>
      return <ul className="space-y-2">{own.map((l) => {
        const provider = askableProvider(l, accounts, items, providers)
        return <li key={l.id} className="flex flex-wrap items-center gap-x-4 gap-y-1"><div className="min-w-48 flex-1"><span className="text-xs text-muted-foreground">{describeLimit(l)}</span><LimitUse limit={l} /><ProviderUsage limit={l} provider={provider} canChange={canManage} /></div>{canManage && <LimitActions limit={l} about={`limit of ${g.name}`} provider={provider} />}</li>
      })}</ul>
    } },
    { name: 'Actions', width: '14rem', align: 'end', cell: (g) => canManage && (
      <span className="inline-flex flex-wrap gap-1">
        <AddLimit owners={[[`quota_group ${g.id}`, g.name]]} about={g.name} />
        <GroupDialog group={g} groups={items} accounts={accounts} />
        <FormDialog trigger="Delete" about={g.name} title={`Delete ${g.name}`} confirm="Delete" destructive version={g.version} description="Its limits are deleted with it, so nothing holds back the mail of these accounts together any more. The accounts and their own limits stay."
          run={() => api(`/quota-groups/${g.id}`, { method: 'DELETE', ifMatch: g.version })} done={() => `${g.name} deleted`} />
      </span>) },
  ]
  return (
    <section aria-labelledby="groups" className="mt-6">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b px-4 pb-2 md:px-6">
        <div className="min-w-0 flex-1 basis-72"><h2 id="groups" className="text-sm font-semibold">Quota groups</h2><p className="text-sm text-muted-foreground">When several accounts belong to one organization at a provider, the provider counts their mail together. A group does the same here.</p></div>
        {add}
      </div>
      <StaleNotice query={groups} />
      {items.length === 0 ? <EmptyState title="No quota groups">You need one only when two or more accounts share an allowance at their provider.</EmptyState> : <DataList label="Quota groups" columns={columns} rows={items} rowKey={(g) => g.id} />}
    </section>
  )
}

const Views = ({ current }: { current: string }) => <ViewLinks label="Quota views" to="/quotas" current={current} views={[['limits', 'Limits'], ['budgets', 'Budgets']]} />

function LimitList() {
  const { projectId, environment } = useScope()
  const accounts = useQuery(accountsQuery).data?.items ?? []
  const projects = useQuery(projectsQuery).data?.items ?? []
  const workspaces = useQuery(workspacesQuery).data?.items ?? []
  const manages = useMay('quota.manage')
  const seesGroups = useMay('quota.read')({})
  const groups = useQuery({ ...quotaGroupsQuery, enabled: seesGroups }).data?.items ?? []
  const providers = useQuery({ ...providersQuery, enabled: accounts.length > 0 }).data?.items ?? []
  const project = projects.find((p) => p.id === projectId)
  const list = usePaged<QuotaLimit>('limits', '/limits', { project_id: projectId, environment }, projectId !== undefined)
  const workspaceName = (id: string) => (workspaces.length > 1 ? workspaces.find((w) => w.id === id)?.name : undefined)
  const ownerName = ({ owner: { kind, id }, is_shared }: QuotaLimit): string => {
    if (kind === 'account') return accounts.find((a) => a.id === id)?.name ?? (is_shared ? 'A shared account' : id)
    if (kind === 'project') return projects.find((p) => p.id === id)?.name ?? id
    if (kind === 'quota_group') return groups.find((g) => g.id === id)?.name ?? 'A group of accounts'
    return kind === 'workspace' ? (workspaceName(id) ?? 'Whole workspace') : id
  }

  const owners: [string, string][] = [
    ...(project && manages({ workspace_id: project.workspace_id, project_id: project.id }) ? [[`project ${project.id}`, `Project ${project.name}`] as [string, string]] : []),
    ...(project && manages({ workspace_id: project.workspace_id }) ? [[`workspace ${project.workspace_id}`, `The whole workspace ${workspaceName(project.workspace_id) ?? ''}`.trim()] as [string, string]] : []),
    ...accounts.filter((a) => !a.details_hidden && manages(placeOf(a))).map((a): [string, string] => [`account ${a.id}`, `Account ${a.name}`]),
    ...groups.filter(() => manages({})).map((g): [string, string] => [`quota_group ${g.id}`, `Quota group ${g.name}`]),
  ]
  const add = owners.length > 0 && <AddLimit owners={owners} />
  const mayChange = ({ owner: { kind, id }, is_shared }: QuotaLimit) => {
    if (is_shared) return false
    if (kind === 'account') return manages(accounts.filter((a) => a.id === id).map(placeOf)[0] ?? {})
    if (kind === 'provider' || kind === 'quota_group') return manages({})
    const workspace = { workspace_id: project?.workspace_id ?? '' }
    return manages(kind === 'workspace' ? workspace : { ...workspace, project_id: project?.id ?? '' })
  }
  const columns: Column<QuotaLimit>[] = [
    { name: 'Applies to', width: 'minmax(0,1fr)', cell: (l) => <><span className="font-medium">{ownerName(l)}</span><span className="block text-xs text-muted-foreground">{humanize(l.owner.kind)}{l.purpose === 'free_allowance' && ', free allowance only'}</span></> },
    { name: 'Limit', width: 'minmax(0,1fr)', cell: (l) => describeLimit(l) },
    { name: 'Use', width: 'minmax(0,1.3fr)', cell: (l) => <><LimitUse limit={l} /><ProviderUsage limit={l} provider={askableProvider(l, accounts, groups, providers)} canChange={mayChange(l)} /></> },
    { name: 'Resets', width: '8rem', cell: (l) => <time dateTime={l.next_reset_at} title={formatDateTime(l.next_reset_at)}>{formatAge(l.next_reset_at)}</time> },
    { name: 'Runs out', width: '9rem', cell: (l) => (l.exhausted_at ? <span className="text-warning">Estimated {formatAge(l.exhausted_at)}</span> : l.is_shared ? 'Shared with others' : 'Not expected') },
    { name: 'Actions', width: '15rem', align: 'end', cell: (l) => mayChange(l) && <LimitActions limit={l} about={`limit of ${ownerName(l)}`} provider={askableProvider(l, accounts, groups, providers)} /> },
  ]
  return (
    <>
      <PageHeader title="Quotas" actions={add} />
      <Views current="limits" />
      <PagedList query={list} label="Quotas" columns={columns} rowKey={(l) => l.id} empty={{ title: 'No limits', text: 'Add the daily or monthly allowance of your providers, so that the gateway changes to another account before one is refused.', action: add }} />
      {seesGroups && <Groups accounts={accounts} />}
    </>
  )
}

export function Limits() {
  const { view } = route.useSearch()
  if (view !== 'budgets') return <LimitList />
  return (
    <>
      <PageHeader title="Quotas" actions={<AddBudget />} />
      <Views current="budgets" />
      <Budgets />
    </>
  )
}
