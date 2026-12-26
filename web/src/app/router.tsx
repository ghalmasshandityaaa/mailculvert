import { createRootRoute, createRoute, createRouter, redirect, retainSearchParams } from '@tanstack/react-router'
import { Gate } from '@/app/gate'
import { EmptyState } from '@/components/page'
import { messageFilters, parseScope, type DeadFilters, type MessageFilters, type ScopeSearch } from '@/lib/scope'
import { OwnAccount } from '@/pages/account'
import { Accounts } from '@/pages/accounts'
import { Analytics } from '@/pages/analytics'
import { Audit } from '@/pages/audit'
import { Credentials } from '@/pages/credentials'
import { Limits } from '@/pages/limits'
import { Members } from '@/pages/members'
import { Data } from '@/pages/data'
import { Developers } from '@/pages/developers'
import { Domains } from '@/pages/domains'
import { Incidents } from '@/pages/incidents'
import { Inputs } from '@/pages/inputs'
import { Logs } from '@/pages/logs'
import { MessageDetail } from '@/pages/message'
import { Messages } from '@/pages/messages'
import { Overview } from '@/pages/overview'
import { PersonalData } from '@/pages/personal-data'
import { Queue } from '@/pages/queue'
import { Routing } from '@/pages/routing'
import { Settings } from '@/pages/gateway-settings'
import { Setup } from '@/pages/setup'
import { Invited, ProviderReturn, Recovery } from '@/pages/sign-in'
import { Suppressions } from '@/pages/suppressions'
import { Workspaces } from '@/pages/workspaces'

const root = createRootRoute({
  component: Gate,
  notFoundComponent: () => <EmptyState title="Page not found">The address may be mistyped, or the page may have moved.</EmptyState>,
  validateSearch: (search: Record<string, unknown>): ScopeSearch => parseScope(search),
  search: { middlewares: [retainSearchParams(['project', 'env'])] },
})
const queueViews = ['waiting', 'unknown', 'dead'] as const
const text = (value: unknown) => (typeof value === 'string' && value ? value : undefined)
/** What a `datetime-local` control holds. */
const localTime = (value: unknown) => (Number.isNaN(Date.parse(`${text(value)}Z`)) ? undefined : text(value))

// Each route needs its own constant: written inline, their types are inferred as any.
const index = createRoute({ getParentRoute: () => root, path: '/', beforeLoad: () => { throw redirect({ to: '/overview' }) } })
const setup = createRoute({ getParentRoute: () => root, path: '/setup', component: Setup })
const messages = createRoute({
  getParentRoute: () => root,
  path: '/messages',
  component: Messages,
  validateSearch: (search: Record<string, unknown>): MessageFilters => Object.fromEntries(messageFilters.map((name) => [name, text(search[name])])),
})
const message = createRoute({ getParentRoute: () => root, path: '/messages/$messageId', component: MessageDetail })
const accounts = createRoute({ getParentRoute: () => root, path: '/accounts', component: Accounts })
const queue = createRoute({
  getParentRoute: () => root,
  path: '/queue',
  component: Queue,
  validateSearch: (search: Record<string, unknown>): { view?: (typeof queueViews)[number] } & DeadFilters => ({ view: queueViews.find((v) => v === search.view), reason: text(search.reason), class: text(search.class), from: localTime(search.from), to: localTime(search.to) }),
})
const routing = createRoute({ getParentRoute: () => root, path: '/routing', component: Routing })
const limits = createRoute({ getParentRoute: () => root, path: '/quotas', component: Limits, validateSearch: (search: Record<string, unknown>): { view?: string } => ({ view: text(search.view) }) })
const personalData = createRoute({ getParentRoute: () => root, path: '/personal-data', component: PersonalData })
const suppressions = createRoute({ getParentRoute: () => root, path: '/suppressions', component: Suppressions })
const credentials = createRoute({ getParentRoute: () => root, path: '/credentials', component: Credentials })
const invitation = createRoute({ getParentRoute: () => root, path: '/invitation', component: Invited })
const recovery = createRoute({ getParentRoute: () => root, path: '/recovery', component: Recovery })
const providerReturn = createRoute({ getParentRoute: () => root, path: '/sign-in/oidc/$providerId', component: ProviderReturn })
const account = createRoute({ getParentRoute: () => root, path: '/account', component: OwnAccount })
const members = createRoute({
  getParentRoute: () => root,
  path: '/members',
  component: Members,
  validateSearch: (search: Record<string, unknown>): { view?: string } => ({ view: text(search.view) }),
})
const settings = createRoute({
  getParentRoute: () => root,
  path: '/settings',
  component: Settings,
  validateSearch: (search: Record<string, unknown>): { view?: string } => ({ view: text(search.view) }),
})
const data = createRoute({ getParentRoute: () => root, path: '/data', component: Data })
// These pages keep their own filters in the address, so a copied link opens the same view.
const anyText = (search: Record<string, unknown>): Record<string, string | undefined> => Object.fromEntries(Object.entries(search).map(([key, value]) => [key, value === undefined ? undefined : String(value)]))
const overview = createRoute({ getParentRoute: () => root, path: '/overview', component: Overview, validateSearch: anyText })
const analytics = createRoute({ getParentRoute: () => root, path: '/analytics', component: Analytics, validateSearch: anyText })
const inputs = createRoute({ getParentRoute: () => root, path: '/sources', component: Inputs, validateSearch: anyText })
const incidents = createRoute({ getParentRoute: () => root, path: '/incidents', component: Incidents, validateSearch: anyText })
const audit = createRoute({ getParentRoute: () => root, path: '/audit', component: Audit, validateSearch: anyText })
const logs = createRoute({ getParentRoute: () => root, path: '/logs', component: Logs, validateSearch: anyText })
const domains = createRoute({ getParentRoute: () => root, path: '/domains', component: Domains })
const developers = createRoute({ getParentRoute: () => root, path: '/developers', component: Developers })
const workspaces = createRoute({ getParentRoute: () => root, path: '/workspaces', component: Workspaces })
const routes = root.addChildren([personalData, workspaces, developers, overview, analytics, inputs, incidents, audit, logs, domains, data, settings, invitation, recovery, providerReturn, account, members, index, setup, messages, message, queue, accounts, routing, limits, suppressions, credentials])

export const router = createRouter({ routeTree: routes })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
