import { useEffect, useState } from 'react'
import { queryOptions, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, setCsrfToken } from './api'
import type { Account, Page, Project, ProviderManifest, Session, SetupState } from './types'

export const sessionQuery = queryOptions({
  queryKey: ['session'],
  queryFn: async () => {
    const session = await api<Session>('/session')
    setCsrfToken(session.csrf_token)
    return session
  },
  retry: false,
  staleTime: 60_000,
})
export const setupQuery = queryOptions({ queryKey: ['setup'], queryFn: () => api<{ state: SetupState }>('/setup') })
export const projectsQuery = queryOptions({ queryKey: ['projects'], queryFn: () => api<Page<Project>>('/projects') })
export const providersQuery = queryOptions({
  queryKey: ['providers'],
  queryFn: () => api<Page<ProviderManifest>>('/providers'),
  staleTime: Infinity,
})
export const accountsQuery = queryOptions({ queryKey: ['accounts'], queryFn: () => api<Page<Account>>('/accounts') })

/** Hides controls the server would refuse. The server still decides. */
export function useCan(permission: string): boolean {
  const { data } = useQuery(sessionQuery)
  return data?.grants.some((grant) => grant.permissions.includes(permission)) ?? false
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
    source.addEventListener('account.changed', refresh('accounts'))
    source.addEventListener('resync', () => void client.invalidateQueries())
    return () => source.close()
  }, [client])
  return state
}
