import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { projectsQuery } from './queries'
import type { Environment } from './types'

export type ScopeSearch = { project?: string; env?: Environment }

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
  return { projectId: project ?? data?.items[0]?.id, environment: env ?? 'production' }
}
