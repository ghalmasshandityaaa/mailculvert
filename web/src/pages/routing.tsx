import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { toast } from 'sonner'
import { ActionDialog } from '@/components/action-dialog'
import { EmptyState, ErrorState, PageHeader, RowsSkeleton } from '@/components/page'
import { PolicyEditor } from '@/components/policy-editor'
import { PolicyPlaces } from '@/components/policy-places'
import { Simulator } from '@/components/simulator'
import { Button } from '@/components/ui/button'
import { api, ApiError, query } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { describeAction, describeCondition, strategies } from '@/lib/policy'
import { accountsQuery, projectsQuery, useCan } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import type { Page, PolicyDifference, PolicyDocument, PolicyVersion, RoutingPolicy, StoredPolicy } from '@/lib/types'

function Summary({ document, nameOf }: { document: PolicyDocument; nameOf: (id: string) => string }) {
  return (
    <div className="grid gap-5 text-[13px]">
      <section className="panel p-5">
        <h2 className="text-[15px]">Rules</h2>
        <ol className="rules">
          {document.rules.map((rule, i) => <li key={i}>
            <span className="font-medium">{i + 1}. {rule.name}</span>
            <p className="mt-1 text-muted-foreground">{describeAction(rule.action, document)} when {describeCondition(rule.when)}</p>
          </li>)}
          <li><span className="font-medium">All other messages</span><p className="mt-1 text-muted-foreground">{describeAction(document.default, document)}</p></li>
        </ol>
      </section>
      <section>
        <h2 className="mb-3 text-[15px]">Pools</h2>
        <ul className="account-grid">
          {document.pools.map((pool) => (
            <li key={pool.id} className="panel p-5">
              <div className="font-medium">{pool.name}</div>
              <div className="text-muted-foreground">{strategies.find((s) => s.value === pool.strategy)?.label}</div>
              <div className="mt-4 flex flex-wrap gap-2">
                {pool.members.length ? pool.members.map((m, i) => <span key={i} className="rounded-md border bg-muted px-2 py-1">{nameOf(m.target)}{pool.strategy.startsWith('weighted') && ` (${m.weight ?? 1})`}</span>) : 'No members'}
              </div>
              {pool.fallback?.map((f) => <p key={f.pool} className="mt-2 text-muted-foreground">Then {nameOf(f.pool)}</p>)}
            </li>
          ))}
        </ul>
      </section>
    </div>
  )
}

const short = (value: unknown) => (value === null || value === undefined ? 'nothing' : typeof value === 'object' ? JSON.stringify(value) : String(value))

function Versions({ policy }: { policy: RoutingPolicy }) {
  const [from, setFrom] = useState<number>()
  const canManage = useCan('route.manage')
  const versions = useQuery({ queryKey: ['policies', policy.id, 'versions'], queryFn: () => api<Page<PolicyVersion>>(`/policies/${policy.id}/versions`) })
  const difference = useQuery({ queryKey: ['policies', policy.id, 'difference', from, policy.active_version], enabled: from !== undefined, queryFn: () => api<Page<PolicyDifference>>(`/policies/${policy.id}/difference${query({ from: policy.active_version, to: from })}`) })
  return (
    <details className="mt-8 max-w-2xl text-sm">
      <summary className="cursor-pointer font-semibold">Earlier versions</summary>
      <ul className="mt-2 divide-y">
        {versions.data?.items.map((v) => (
          <li key={v.version} className="flex flex-wrap items-center justify-between gap-2 py-2">
            <span>Version {v.version} <span className="text-muted-foreground">{formatDateTime(v.created_at)}</span></span>
            {v.version === policy.active_version ? <span className="text-success">Active</span> : (
              <span className="flex gap-1.5">
                <Button variant="ghost" size="sm" onClick={() => setFrom(v.version)}>Compare<span className="sr-only"> version {v.version} with the active one</span></Button>
                {canManage && <ActionDialog trigger="Use" about={`version ${v.version}`} title={`Go back to version ${v.version}`} confirm="Use this version" description="It applies to every message that is routed from now on, including those that are waiting."
                  run={() => api(`/policies/${policy.id}/activate`, { method: 'POST', ifMatch: policy.version, body: { version: v.version } })} done={() => `Version ${v.version} is active`} />}
              </span>
            )}
          </li>
        ))}
      </ul>
      {difference.data && (
        <div role="status" className="mt-3 border-t pt-3">
          <p className="font-medium">What changes with version {from}</p>
          <ul className="mt-1 space-y-1">{difference.data.items.map((d) => <li key={d.path} className="break-words"><code className="text-xs">{d.path}</code>: {short(d.before)} becomes {short(d.after)}</li>)}</ul>
        </div>
      )}
    </details>
  )
}

export function Routing() {
  const { projectId, environment } = useScope()
  const client = useQueryClient()
  const canManage = useCan('route.manage')
  const accounts = useQuery(accountsQuery)
  const workspaceId = useQuery(projectsQuery).data?.items.find((p) => p.id === projectId)?.workspace_id
  const [draft, setDraft] = useState<{ policy: string; document: PolicyDocument }>()
  const policies = useQuery({ queryKey: ['policies', projectId, environment], enabled: projectId !== undefined, queryFn: () => api<Page<RoutingPolicy>>(`/policies${query({ project_id: projectId, environment })}`) })
  const policy = policies.data?.items.find((p) => p.bindings.some((b) => b.project_id === projectId && b.environment === environment))
  const stored = useQuery({ queryKey: ['policies', policy?.id, 'document', policy?.active_version], enabled: policy !== undefined, queryFn: () => api<StoredPolicy>(`/policies/${policy?.id}/versions/${policy?.active_version}`) })
  const save = useMutation({
    mutationFn: (document: PolicyDocument) => api<RoutingPolicy>(`/policies/${policy?.id}`, { method: 'PUT', ifMatch: policy?.version, body: { name: policy?.name, document } }),
    onSuccess: async (saved) => {
      setDraft(undefined)
      toast.success(`Version ${saved.active_version} is active`)
      await client.invalidateQueries({ queryKey: ['policies'] })
    },
  })

  if (policies.isPending || accounts.isPending) return <RowsSkeleton />
  if (policies.isError) return <ErrorState error={policies.error} retry={() => void policies.refetch()} />
  const places = workspaceId && <PolicyPlaces workspaceId={workspaceId} accounts={accounts.data?.items ?? []} />
  if (!policy) return <><PageHeader title="Routing" /><EmptyState title="No routing policy" action={<Button nativeButton={false} render={<Link to="/accounts" />}>Go to sending accounts</Button>}>Mail of this project and environment waits. Enable a sending account, and a policy that uses it is created here. Or choose a policy below.</EmptyState>{places}</>
  if (stored.isPending) return <RowsSkeleton />
  if (stored.isError) return <ErrorState error={stored.error} retry={() => void stored.refetch()} />

  const editing = draft?.policy === policy.id ? draft.document : undefined
  const document = editing ?? stored.data.document
  const nameOf = (id: string) => accounts.data?.items.find((a) => a.id === id)?.name ?? document.pools.find((p) => p.id === id)?.name ?? id
  const shared = policy.bindings.length
  const problem = save.error instanceof ApiError ? save.error : undefined
  return (
    <>
      <PageHeader title="Routing" description={`${policy.name}, version ${policy.active_version}${shared > 1 ? `. Used in ${shared} environments, and a change applies to all of them` : ''}`}
        actions={canManage && (editing ? (
          <><Button variant="ghost" onClick={() => { setDraft(undefined); save.reset() }}>Discard</Button><Button disabled={save.isPending} onClick={() => save.mutate(editing)}>Save and activate</Button></>
        ) : <Button onClick={() => setDraft({ policy: policy.id, document: stored.data.document })}>Edit</Button>)} />
      {problem && (
        <div role="alert" className="border-b bg-destructive/10 px-4 py-3 text-sm md:px-6">
          <p className="font-medium">{problem.status === 412 ? 'Someone else saved this policy while you were editing. Copy your changes, discard them and start from the new version.' : problem.message}</p>
          <ul className="mt-1">{problem.errors.map((e) => <li key={e.path + e.code}><code className="text-xs">{e.path}</code>: {e.message}</li>)}</ul>
        </div>
      )}
      <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(20rem,32%)]">
        <div className="min-w-0">
          {editing ? <PolicyEditor document={editing} accounts={accounts.data?.items ?? []} onChange={(next) => setDraft({ policy: policy.id, document: next })} /> : <><Summary document={document} nameOf={nameOf} /><Versions policy={policy} /></>}
        </div>
        {projectId && <Simulator projectId={projectId} environment={environment} draft={editing ?? null} policyId={policy.id} nameOf={nameOf} />}
      </div>
      {places}
    </>
  )
}
