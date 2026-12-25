import { createRootRoute, createRoute, createRouter, redirect, retainSearchParams } from '@tanstack/react-router'
import { Gate } from '@/app/gate'
import { EmptyState } from '@/components/page'
import { parseScope, type ScopeSearch } from '@/lib/scope'
import { Accounts } from '@/pages/accounts'
import { Credentials } from '@/pages/credentials'
import { Limits } from '@/pages/limits'
import { MessageDetail } from '@/pages/message'
import { Messages } from '@/pages/messages'
import { Queue } from '@/pages/queue'
import { Routing } from '@/pages/routing'
import { Setup } from '@/pages/setup'
import { Suppressions } from '@/pages/suppressions'

const root = createRootRoute({
  component: Gate,
  notFoundComponent: () => <EmptyState title="Page not found">The address may be mistyped, or the page may have moved.</EmptyState>,
  validateSearch: (search: Record<string, unknown>): ScopeSearch => parseScope(search),
  search: { middlewares: [retainSearchParams(['project', 'env'])] },
})
const queueViews = ['waiting', 'unknown', 'dead'] as const
const text = (value: unknown) => (typeof value === 'string' && value ? value : undefined)

// Each route needs its own constant: written inline, their types are inferred as any.
const index = createRoute({ getParentRoute: () => root, path: '/', beforeLoad: () => { throw redirect({ to: '/messages' }) } })
const setup = createRoute({ getParentRoute: () => root, path: '/setup', component: Setup })
const messages = createRoute({
  getParentRoute: () => root,
  path: '/messages',
  component: Messages,
  validateSearch: (search: Record<string, unknown>): { state?: string; q?: string } => ({ state: text(search.state), q: text(search.q) }),
})
const message = createRoute({ getParentRoute: () => root, path: '/messages/$messageId', component: MessageDetail })
const accounts = createRoute({ getParentRoute: () => root, path: '/accounts', component: Accounts })
const queue = createRoute({
  getParentRoute: () => root,
  path: '/queue',
  component: Queue,
  validateSearch: (search: Record<string, unknown>): { view?: (typeof queueViews)[number] } => ({ view: queueViews.find((v) => v === search.view) }),
})
const routing = createRoute({ getParentRoute: () => root, path: '/routing', component: Routing })
const limits = createRoute({ getParentRoute: () => root, path: '/quotas', component: Limits })
const suppressions = createRoute({ getParentRoute: () => root, path: '/suppressions', component: Suppressions })
const credentials = createRoute({ getParentRoute: () => root, path: '/credentials', component: Credentials })
const routes = root.addChildren([index, setup, messages, message, queue, accounts, routing, limits, suppressions, credentials])

export const router = createRouter({ routeTree: routes })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
