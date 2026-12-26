import { useEffect, useState } from 'react'
import { queryOptions, useInfiniteQuery, useQuery, useQueryClient } from '@tanstack/react-query'
import { all, api, query, setCsrfToken } from './api'
import { showTimesIn } from './format'
import type { Account, Page, Project, ProviderManifest, QuotaGroup, Session, SetupState, Workspace } from './types'

export const sessionQuery = queryOptions({
  queryKey: ['session'],
  queryFn: async () => {
    const session = await api<Session>('/session')
    setCsrfToken(session.csrf_token)
    showTimesIn(session.time_zone)
    return session
  },
  retry: false,
  staleTime: 60_000,
})
export const setupQuery = queryOptions({ queryKey: ['setup'], queryFn: () => api<{ state: SetupState }>('/setup') })
export const projectsQuery = queryOptions({ queryKey: ['projects'], queryFn: () => all<Project>('/projects') })
export const workspacesQuery = queryOptions({ queryKey: ['workspaces'], queryFn: () => all<Workspace>('/workspaces') })
export const quotaGroupsQuery = queryOptions({ queryKey: ['quota-groups'], queryFn: () => all<QuotaGroup>('/quota-groups') })
export const providersQuery = queryOptions({
  queryKey: ['providers'],
  queryFn: () => api<Page<ProviderManifest>>('/providers'),
  staleTime: Infinity,
})
export const accountsQuery = queryOptions({ queryKey: ['accounts'], queryFn: () => all<Account>('/accounts') })

/** Hides controls the server would refuse. The server still decides. */
export function useCan(permission: string): boolean {
  const { data } = useQuery(sessionQuery)
  return data?.grants.some((grant) => grant.permissions.includes(permission)) ?? false
}

/** Like useCan, for one place: `{}` is the whole installation. */
export function useMay(permission: string): (scope: Record<string, string>) => boolean {
  const { data } = useQuery(sessionQuery)
  return (scope) => data?.grants.some((grant) => grant.permissions.includes(permission) && Object.entries(grant.scope).every(([key, value]) => scope[key] === value)) ?? false
}

/** A cursor-paged list. The first part of the key is what event stream messages refresh. */
export function usePaged<T>(key: string, path: string, params: Record<string, string | undefined>, enabled = true) {
  return useInfiniteQuery({
    queryKey: [key, path, params],
    enabled,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => api<Page<T>>(`${path}${query({ ...params, cursor: pageParam })}`, { signal }),
    getNextPageParam: (page) => page.next_cursor,
  })
}

export type StreamState = 'connecting' | 'live' | 'reconnecting'

/** Server events say what changed; the data itself is fetched again under the caller's permissions. */
export function useEventStream(): StreamState {
  const client = useQueryClient()
  const [state, setState] = useState<StreamState>('connecting')
  useEffect(() => {
    const source = new EventSource('/api/v1/events')
    const refresh = (key: string) => () => void client.invalidateQueries({ queryKey: [key] })
    source.onopen = () => setState('live')
    source.onerror = () => setState('reconnecting')
    source.addEventListener('message.changed', refresh('messages'))
    source.addEventListener('queue.changed', refresh('queue'))
    source.addEventListener('account.changed', refresh('accounts'))
    source.addEventListener('log.changed', refresh('logs'))
    source.addEventListener('inputs.changed', refresh('inputs'))
    source.addEventListener('incident.changed', refresh('incidents'))
    source.addEventListener('limit.changed', refresh('limits'))
    source.addEventListener('resync', () => void client.invalidateQueries())
    return () => source.close()
  }, [client])
  return state
}
