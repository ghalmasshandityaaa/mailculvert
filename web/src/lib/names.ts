import { useQuery } from '@tanstack/react-query'
import { placeName } from './alerting'
import { humanize } from './format'
import { accountsQuery, projectsQuery, providersQuery, useCan, workspacesQuery } from './queries'

/** How messages come in, as the metrics count it. */
export const ingresses: Record<string, string> = { smtp: 'SMTP', rest: 'REST', connector: 'Email source', test: 'Test message', alert: 'Alert of the gateway' }

/** Undefined for those who may not see accounts. */
export function useAccounts() {
  const canRead = useCan('provider.read')
  return useQuery({ ...accountsQuery, enabled: canRead }).data?.items
}

export function usePlaceName(): (scope: Record<string, string>) => string {
  const projects = useQuery(projectsQuery).data?.items ?? []
  const workspaces = useQuery(workspacesQuery).data?.items ?? []
  return (scope) => placeName(scope, projects, workspaces)
}

/** Names for the values of a dimension. */
export function useNames() {
  const accounts = useAccounts()
  const providers = useQuery({ ...providersQuery, enabled: accounts !== undefined }).data?.items
  return (dimension: string, value: string) => {
    if (value === 'none') return 'Does not apply'
    if (value === 'other') return 'Other'
    if (dimension === 'account') return accounts?.find((a) => a.id === value)?.name ?? value
    if (dimension === 'provider') return providers?.find((p) => p.kind === value)?.name ?? humanize(value)
    return (dimension === 'ingress' && ingresses[value]) || humanize(value)
  }
}
