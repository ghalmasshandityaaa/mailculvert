import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { CheckField, FormDialog, FormField, FormGroup } from '@/components/change-dialog'
import { DataList, type Column } from '@/components/data-list'
import { ChoiceField } from '@/components/choice-field'
import { ErrorState, RowsSkeleton, StaleNotice } from '@/components/page'
import { Input } from '@/components/ui/input'
import { all, api } from '@/lib/api'
import { humanize } from '@/lib/format'
import { newPoolId } from '@/lib/policy'
import { projectsQuery, useMay } from '@/lib/queries'
import type { Account, Environment, PolicyDocument, Project, RoutingPolicy } from '@/lib/types'

type Place = { project: Project; environment: Environment; policy?: RoutingPolicy }
const isAt = (project: Project, environment: Environment) => (b: RoutingPolicy['bindings'][number]) => b.project_id === project.id && b.environment === environment

function CreatePolicy({ workspaceId, accounts }: { workspaceId: string; accounts: Account[] }) {
  const usable = accounts.filter((a) => a.workspace_id === null || a.workspace_id === workspaceId)
  return (
    <FormDialog<RoutingPolicy> trigger="Create policy" title="Create a routing policy" confirm="Create"
      description="It begins with one pool for all mail and routes nothing yet. After this, choose it for a project and environment. Rules, more pools and another strategy come under Edit there."
      run={(form) => {
        const pool = newPoolId()
        const document: PolicyDocument = {
          rules: [], default: { use_pool: pool }, limits: { cooldown_seconds: 60 },
          pools: [{ id: pool, name: 'Default', strategy: 'priority', members: form.getAll('accounts').map((id, priority) => ({ target: String(id), priority })) }],
        }
        return api<RoutingPolicy>('/policies', { method: 'POST', body: { workspace_id: workspaceId, name: form.get('name'), document } })
      }}
      done={(policy) => `${policy.name} created. It routes nothing until you choose it for a project.`}>
      <FormField name="name" label="Name">{(c) => <Input {...c} required maxLength={80} autoComplete="off" />}</FormField>
      <FormGroup name="pools" label="Send through" hint="In this order. The next one is used only when those before it cannot send.">
        {usable.map((a) => <CheckField key={a.id} name="accounts" value={a.id} label={a.name} defaultChecked={a.state === 'enabled'} hint={a.state === 'enabled' ? undefined : `${humanize(a.state)}, so it does not send yet`} />)}
      </FormGroup>
    </FormDialog>
  )
}

function PolicyChoice({ place: { project, environment, policy: current }, policies, nameOf }: { place: Place; policies: RoutingPolicy[]; nameOf: (binding: RoutingPolicy['bindings'][number]) => string }) {
  const [id, setId] = useState(current?.id ?? '')
  const others = policies.find((p) => p.id === id)?.bindings.filter((b) => !isAt(project, environment)(b)) ?? []
  return (
    <>
      <FormField name="policy" label="Policy">
        {(c) => <ChoiceField {...c} required value={id} onValueChange={(selected) => setId(selected)}>{!current && <option value="" disabled>Choose one</option>}{policies.map((p) => <option key={p.id} value={p.id}>{p.name}{p.id === current?.id && ' (in use)'}</option>)}</ChoiceField>}
      </FormField>
      <p role="status" className="text-sm empty:hidden">{id && (others.length > 0 ? `It is also used by ${others.map(nameOf).join('; ')}. When somebody edits it, the change applies to all of them.` : 'It is used nowhere else, so editing it changes nothing for other mail.')}</p>
    </>
  )
}

/** Which policy routes the mail of each project and environment of the workspace. */
export function PolicyPlaces({ workspaceId, accounts }: { workspaceId: string; accounts: Account[] }) {
  const canManage = useMay('route.manage')({ workspace_id: workspaceId })
  const projects = useQuery(projectsQuery).data?.items.filter((p) => p.workspace_id === workspaceId && !p.archived_at) ?? []
  const policies = useQuery({ queryKey: ['policies', 'workspace', workspaceId], queryFn: () => all<RoutingPolicy>('/policies', { workspace_id: workspaceId }) })
  if (policies.isPending) return <RowsSkeleton rows={3} />
  if (policies.isLoadingError) return <ErrorState error={policies.error} retry={() => void policies.refetch()} />
  const items = policies.data.items
  const places: Place[] = projects.flatMap((project) => project.environments.map((environment) => ({ project, environment, policy: items.find((p) => p.bindings.some(isAt(project, environment))) })))
  const unused = items.filter((p) => p.bindings.length === 0)
  const nameOf = (b: RoutingPolicy['bindings'][number]) => `${projects.find((p) => p.id === b.project_id)?.name ?? 'an archived project'}, ${b.environment}`
  const columns: Column<Place>[] = [
    { name: 'Project', width: 'minmax(0,1fr)', cell: (p) => <span className="font-medium">{p.project.name}</span> },
    { name: 'Environment', width: '9rem', cell: (p) => humanize(p.environment) },
    { name: 'Policy', width: 'minmax(0,1.4fr)', cell: (p) => p.policy?.name ?? <span className="text-warning">None, so its mail waits and is not sent</span> },
    { name: 'Actions', width: '9rem', align: 'end', cell: (p) => canManage && items.length > 0 && (
      <FormDialog<RoutingPolicy> trigger="Choose policy" about={`for ${p.project.name}, ${p.environment}`} title={`Policy for ${p.project.name}, ${p.environment}`} confirm="Use this policy"
        description="It decides about every message that is routed here from now on, including those that are waiting. An attempt that is running ends as it began. The policy used before is kept, so you can go back."
        run={(form) => api<RoutingPolicy>(`/policies/${String(form.get('policy'))}/bind`, { method: 'POST', body: { project_id: p.project.id, environment: p.environment } })}
        done={(policy) => `${policy.name} routes the mail of ${p.project.name}, ${p.environment}`}>
        <PolicyChoice place={p} policies={items} nameOf={nameOf} />
      </FormDialog>
    ) },
  ]
  return (
    <section aria-labelledby="places" className="border-t pt-5">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b px-4 pb-2 md:px-6">
        <div className="min-w-0 flex-1 basis-72">
          <h2 id="places" className="text-sm font-semibold">Which policy applies where</h2>
          <p className="text-sm text-muted-foreground">Each project and environment has one policy. Several can share one.{unused.length > 0 && ` Not used anywhere: ${unused.map((p) => p.name).join(', ')}.`}</p>
        </div>
        {canManage && <CreatePolicy workspaceId={workspaceId} accounts={accounts} />}
      </div>
      <StaleNotice query={policies} />
      <DataList label="Which policy applies where" columns={columns} rows={places} rowKey={(p) => p.project.id + p.environment} />
    </section>
  )
}
