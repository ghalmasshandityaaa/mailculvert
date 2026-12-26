import { useEffect } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { AnalyticsFilters } from '@/components/analytics-filters'
import { Cost } from '@/components/cost'
import { EmptyState, ErrorState, PageHeader, RowsSkeleton } from '@/components/page'
import { Runtime } from '@/components/runtime'
import { Trend } from '@/components/trend'
import { isZone, latest, lengthOf, localZone, usualStep, type Search } from '@/lib/period'
import { projectsQuery, sessionQuery } from '@/lib/queries'
import { useScope } from '@/lib/scope'

const route = getRouteApi('/analytics')

function Numbers({ view }: { view: 'mail' | 'cost' }) {
  const search: Search = route.useSearch()
  const navigate = route.useNavigate()
  const { projectId, environment } = useScope()
  const projects = useQuery(projectsQuery)
  const change = (next: Search) => void navigate({ search: (old) => ({ ...old, ...next }) })

  // Defaults that differ between people go into the address, so that a copied one shows others the same.
  const isPinned = Boolean(search.zone && search.project && search.env)
  useEffect(() => {
    if (projectId && !isPinned) void navigate({ replace: true, search: (old) => ({ ...old, zone: old.zone ?? localZone, project: projectId, env: environment }) })
  }, [projectId, environment, isPinned, navigate])

  if (projects.isError && !projects.data) return <ErrorState error={projects.error} retry={() => void projects.refetch()} />
  if (projects.isPending) return <RowsSkeleton />
  if (!projectId) return <EmptyState title="No project">You see numbers here as soon as you have access to a project.</EmptyState>

  const zone = search.zone ?? localZone
  const { from, to } = search
  const length = lengthOf(search)
  const step = search.step ?? usualStep(length)
  const isFinished = search.finished === 'yes'
  const range = {
    key: from && to ? `${from} ${to}` : `${length} ${step} ${isFinished}`,
    get: () => (from && to ? { from, to } : latest(length, step, isZone(zone) ? zone : 'UTC', isFinished)),
    isRelative: !(from && to),
  }
  const filter = { project_id: projectId, environment, time_zone: zone, class: search.class, ingress: search.ingress, provider: search.provider, account_id: search.account }
  return (
    <>
      <AnalyticsFilters search={search} change={change} view={view} />
      {view === 'mail' ? (
        <Trend measure={search.measure ?? 'accepted_messages'} step={step} filter={{ ...filter, outcome: search.outcome }} range={range} group={search.group} compare={search.compare} lowest={search.order === 'lowest'}
          finish={range.isRelative && !isFinished ? () => change({ finished: 'yes' }) : undefined} />
      ) : <Cost filter={filter} range={range} reference={search.reference} setReference={(reference) => change({ reference })} />}
    </>
  )
}

export function Analytics() {
  const search: Search = route.useSearch()
  const { data: session } = useQuery(sessionQuery)
  // Readings belong to the installation, so a role in one workspace does not include them.
  const seesInstance = session?.grants.some((g) => Object.keys(g.scope).length === 0 && g.permissions.includes('metrics.read'))
  const view = search.view === 'cost' || search.view === 'gateway' ? search.view : 'mail'
  const tabs = [['mail', 'Mail'], ['cost', 'Cost'], ...(seesInstance ? [['gateway', 'Gateway load']] : [])] as const
  return (
    <>
      <PageHeader title="Analytics" />
      <nav aria-label="Analytics views" className="flex gap-1 border-b px-3 md:px-5">
        {tabs.map(([value, label]) => (
          <Link key={value} to="/analytics" search={(old) => ({ ...old, view: value })} aria-current={view === value ? 'page' : undefined} className="border-b-2 border-transparent px-2 py-2 text-sm text-muted-foreground hover:text-foreground aria-[current=page]:border-primary aria-[current=page]:font-medium aria-[current=page]:text-foreground">{label}</Link>
        ))}
      </nav>
      {view === 'gateway' ? <Runtime /> : <Numbers view={view} />}
    </>
  )
}
