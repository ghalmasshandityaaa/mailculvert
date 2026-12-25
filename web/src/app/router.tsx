import { createRootRoute, createRoute, createRouter, redirect, retainSearchParams } from '@tanstack/react-router'
import { Gate } from '@/app/gate'
import { EmptyState } from '@/components/page'
import { parseScope, type ScopeSearch } from '@/lib/scope'
import { Accounts } from '@/pages/accounts'
import { MessageDetail } from '@/pages/message'
import { Messages } from '@/pages/messages'
import { Setup } from '@/pages/setup'

const root = createRootRoute({
  component: Gate,
  notFoundComponent: () => <EmptyState title="Page not found">The address may be mistyped, or the page may have moved.</EmptyState>,
  validateSearch: (search: Record<string, unknown>): ScopeSearch => parseScope(search),
  search: { middlewares: [retainSearchParams(['project', 'env'])] },
})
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
const routes = root.addChildren([index, setup, messages, message, accounts])

export const router = createRouter({ routeTree: routes })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
