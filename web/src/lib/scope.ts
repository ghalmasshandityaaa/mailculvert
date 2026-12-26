import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { projectsQuery } from './queries'
import type { Environment, Project } from './types'

export type ScopeSearch = { project?: string; env?: Environment }

export const messageFilters = ['state', 'q', 'class', 'account_id', 'outcome', 'attempt_from', 'attempt_to', 'domain', 'from', 'to'] as const
export type MessageFilters = { [name in (typeof messageFilters)[number]]?: string }
/** Of dead letters. The times are local, as a `datetime-local` control holds them. */
export type DeadFilters = { reason?: string; class?: string; from?: string; to?: string }

const environments: readonly string[] = ['development', 'staging', 'production']

export function parseScope(search: Record<string, unknown>): ScopeSearch {
  return {
    project: typeof search.project === 'string' ? search.project : undefined,
    env: environments.includes(String(search.env)) ? (search.env as Environment) : undefined,
  }
}

/** The scope is in the URL, so a copied link opens the same view. */
export function useScope(): { projectId: string | undefined; environment: Environment } {
  const { project, env } = useSearch({ strict: false }) as ScopeSearch
  const { data } = useQuery(projectsQuery)
  const chosen = data?.items.find((p) => (project ? p.id === project : !p.archived_at)) ?? (project ? undefined : data?.items[0])
  const used = chosen?.environments
  return { projectId: project ?? chosen?.id, environment: env ?? (used?.includes('production') ? 'production' : used?.[0]) ?? 'production' }
}

/** Why nothing new is accepted here, or undefined when it is. */
export function closedBecause(project: Project | undefined, environment: Environment): 'archived' | 'unused' | undefined {
  if (!project) return undefined
  return project.archived_at ? 'archived' : project.environments.includes(environment) ? undefined : 'unused'
}
