import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, Navigate, Outlet, useLocation, useNavigate } from '@tanstack/react-router'
import { Ban, Building2, ChartLine, Code, Database, Gauge, Globe, Inbox, KeyRound, LayoutDashboard, Logs, LogOut, Mail, Menu, Monitor, Moon, Plug, Route, ScrollText, Search, Server, Settings, Siren, Sun, UserRound, UserSearch, Users } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command'
import { Sheet, SheetContent, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { Toaster } from '@/components/ui/sonner'
import { VerifyPrompt } from '@/components/verify'
import { api } from '@/lib/api'
import { humanize } from '@/lib/format'
import { projectsQuery, sessionQuery, setupQuery, useEventStream, useMay, workspacesQuery } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { setTheme } from '@/lib/theme'
import type { Environment, Project } from '@/lib/types'

const pages = [
  { to: '/overview', label: 'Overview', icon: LayoutDashboard, needs: 'message.read', group: 'Mail' },
  { to: '/messages', label: 'Messages', icon: Mail, needs: 'message.read', group: 'Mail' },
  { to: '/queue', label: 'Queue', icon: Inbox, needs: 'message.read', group: 'Mail' },
  { to: '/analytics', label: 'Analytics', icon: ChartLine, needs: 'metrics.read', group: 'Mail' },
  { to: '/sources', label: 'Email sources', icon: Plug, needs: 'provider.read', group: 'Receiving' },
  { to: '/credentials', label: 'Credentials', icon: KeyRound, needs: 'credential.manage', group: 'Receiving' },
  { to: '/developers', label: 'Developer tools', icon: Code, needs: 'message.read', group: 'Receiving' },
  { to: '/accounts', label: 'Sending accounts', icon: Server, needs: 'provider.read', group: 'Sending' },
  { to: '/routing', label: 'Routing', icon: Route, needs: 'route.read', group: 'Sending' },
  { to: '/quotas', label: 'Quotas', icon: Gauge, needs: 'quota.read', group: 'Sending' },
  { to: '/domains', label: 'Sending domains', icon: Globe, needs: 'provider.read', group: 'Sending' },
  { to: '/suppressions', label: 'Suppressions', icon: Ban, needs: 'message.read', group: 'Sending' },
  { to: '/incidents', label: 'Incidents', icon: Siren, needs: 'message.read', group: 'Operating' },
  { to: '/audit', label: 'Audit trail', icon: ScrollText, needs: 'audit.read', group: 'Operating' },
  { to: '/logs', label: 'Gateway log', icon: Logs, needs: 'settings.manage', group: 'Operating' },
  { to: '/members', label: 'Members', icon: Users, needs: 'member.manage', group: 'Operating' },
  { to: '/personal-data', label: 'Personal data', icon: UserSearch, needs: 'personal_data.manage', group: 'Operating' },
  { to: '/workspaces', label: 'Workspaces', icon: Building2, needs: 'project.manage', group: 'Operating' },
  { to: '/data', label: 'Data and recovery', icon: Database, needs: 'backup.manage', group: 'Operating' },
  { to: '/settings', label: 'Settings', icon: Settings, needs: 'settings.manage', group: 'Operating' },
] as const

/** Pages this person can use. The server refuses the others whatever the menu shows. */
function useMenu() {
  const { data: session } = useQuery(sessionQuery)
  return pages.filter((page) => session?.grants.some((grant) => grant.permissions.includes(page.needs)))
}

const selectClass = 'h-8 w-full rounded-md border border-input bg-background px-2 text-sm text-foreground'

const environments: Environment[] = ['development', 'staging', 'production']
const option = (p: Project) => <option key={p.id} value={p.id}>{p.name}{p.archived_at && ' (archived)'}</option>

function ScopePicker() {
  const projects = useQuery(projectsQuery).data?.items ?? []
  const workspaces = useQuery(workspacesQuery).data?.items ?? []
  const reads = useMay('message.read')
  const { projectId, environment } = useScope()
  const navigate = useNavigate()
  const project = projects.find((p) => p.id === projectId)
  const workspace = workspaces.length > 1 && workspaces.find((w) => w.id === project?.workspace_id)
  // Its history stays readable, for those whose access is not limited to some environments.
  const unused = project && reads({ workspace_id: project.workspace_id, project_id: project.id }) ? environments.filter((env) => !project.environments.includes(env)) : []
  // Filters and open records belong to the old scope, so a scope change returns to the list.
  const change = (scope: { project?: string; env: Environment }) => void navigate({ to: '/messages', search: scope })
  return (
    <div className="space-y-2 p-3">
      <select aria-label="Project" className={selectClass} value={projectId ?? ''} onChange={(e) => {
        const used = projects.find((p) => p.id === e.target.value)?.environments ?? []
        change({ project: e.target.value, env: used.includes(environment) ? environment : used.at(-1) ?? environment })
      }}>
        {workspaces.length > 1
          ? workspaces.map((w) => <optgroup key={w.id} label={w.archived_at ? `${w.name} (archived)` : w.name}>{projects.filter((p) => p.workspace_id === w.id).map(option)}</optgroup>)
          : projects.map(option)}
      </select>
      {workspace && <p className="truncate px-2 text-xs text-muted-foreground" title={workspace.name}>in {workspace.name}</p>}
      <select aria-label="Environment" className={selectClass} value={environment} onChange={(e) => change({ project: projectId, env: e.target.value as Environment })}>
        {(project?.environments ?? [environment]).map((env) => <option key={env} value={env}>{humanize(env)}</option>)}
        {unused.map((env) => <option key={env} value={env}>{humanize(env)} (not in use)</option>)}
      </select>
    </div>
  )
}

function Navigation({ onNavigate, onSearch }: { onNavigate?: () => void; onSearch: () => void }) {
  const { data: session } = useQuery(sessionQuery)
  const client = useQueryClient()
  const menu = useMenu()
  const signOut = useMutation({ mutationFn: () => api('/session', { method: 'DELETE' }), onSuccess: () => client.resetQueries() })
  return (
    <div className="flex h-full flex-col bg-sidebar text-sidebar-foreground">
      <div className="px-4 pt-3 text-sm font-semibold">Mailculvert</div>
      <ScopePicker />
      <nav aria-label="Main" className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
        {['Mail', 'Receiving', 'Sending', 'Operating'].map((group) => {
          const items = menu.filter((page) => page.group === group)
          return items.length > 0 && (
            <div key={group} role="group" aria-label={group} className="mt-3 space-y-0.5 first:mt-0">
              <div aria-hidden className="px-2 text-xs text-muted-foreground">{group}</div>
              {items.map(({ to, label, icon: Icon }) => (
                <Link key={to} to={to} search={{}} onClick={onNavigate} className="flex h-7 items-center gap-2 rounded-md px-2 text-sm hover:bg-sidebar-accent aria-[current=page]:bg-sidebar-accent aria-[current=page]:font-medium aria-[current=page]:text-sidebar-accent-foreground">
                  <Icon aria-hidden className="size-4" /> {label}
                </Link>
              ))}
            </div>
          )
        })}
      </nav>
      <div className="space-y-0.5 border-t p-2">
        <Button variant="ghost" className="w-full justify-start" onClick={onSearch}><Search aria-hidden /> Search <kbd className="ml-auto text-xs text-muted-foreground">Ctrl K</kbd></Button>
        <Button variant="ghost" className="w-full justify-start" nativeButton={false} render={<Link to="/account" onClick={onNavigate} />}><UserRound aria-hidden /> <span className="truncate">{session?.user.display_name}</span></Button>
        <Button variant="ghost" className="w-full justify-start" onClick={() => signOut.mutate()}><LogOut aria-hidden /> Sign out</Button>
      </div>
    </div>
  )
}

/** On pages about one project, says that it takes no mail. */
function ArchivedNotice({ pathname }: { pathname: string }) {
  const { projectId } = useScope()
  const project = useQuery(projectsQuery).data?.items.find((p) => p.id === projectId)
  // The credentials page says more about it itself.
  if (!project?.archived_at || pathname === '/credentials' || pages.find((page) => pathname.startsWith(page.to))?.group === 'Operating') return null
  return <p role="status" className="border-b bg-warning/10 px-4 py-1.5 text-sm md:px-6">{project.name} is archived and takes no new mail. What it has can still be read. <Link to="/workspaces" search={{}} className="font-medium text-primary underline underline-offset-2">Workspaces</Link></p>
}

export function Shell() {
  const stream = useEventStream()
  const setup = useQuery(setupQuery)
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const [menu, setMenu] = useState(false)
  const available = useMenu()
  const { data: session } = useQuery(sessionQuery)
  const [palette, setPalette] = useState(false)

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPalette((open) => !open)
      } else if (event.key === '/' && !(event.target as HTMLElement).closest('input, textarea, select, [contenteditable]')) {
        const field = document.querySelector<HTMLInputElement>('[data-page-search]')
        if (field) {
          event.preventDefault()
          field.focus()
        }
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const run = (action: () => void) => () => {
    setPalette(false)
    action()
  }
  const search = () => { setMenu(false); setPalette(true) }
  return (
    <div className="flex h-dvh flex-col md:flex-row">
      <a href="#content" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-background focus:px-3 focus:py-2 focus:outline-2 focus:outline-ring">Skip to content</a>
      <aside className="hidden w-56 shrink-0 border-r md:block"><Navigation onSearch={search} /></aside>
      <div className="flex items-center gap-2 border-b bg-sidebar px-2 py-1.5 md:hidden">
        <Button variant="ghost" size="icon" aria-label="Open navigation" onClick={() => setMenu(true)}><Menu aria-hidden /></Button>
        <span className="text-sm font-semibold">Mailculvert</span>
      </div>
      <Sheet open={menu} onOpenChange={setMenu}>
        <SheetContent side="left" className="w-64 gap-0 p-0">
          <SheetHeader className="sr-only"><SheetTitle>Navigation</SheetTitle></SheetHeader>
          <Navigation onNavigate={() => setMenu(false)} onSearch={search} />
        </SheetContent>
      </Sheet>
      <main id="content" tabIndex={-1} className="flex min-h-0 min-w-0 flex-1 flex-col outline-none">
        {stream === 'reconnecting' && <p role="status" className="border-b bg-warning/10 px-4 py-1.5 text-sm md:px-6">Live updates are disconnected. What you see may be out of date. Reconnecting.</p>}
        <ArchivedNotice pathname={pathname} />
        {setup.data && setup.data.state !== 'complete' && pathname !== '/setup' && session?.second_factor !== 'enroll' && (
          <p className="border-b px-4 py-1.5 text-sm md:px-6">Sending is not set up yet. <Link to="/setup" className="font-medium text-primary underline underline-offset-2">Continue setup</Link></p>
        )}
        {/* The key draws every time on the page again when the zone changes. */}
        <div className="min-h-0 flex-1 overflow-auto">{session?.second_factor === 'enroll' && pathname !== '/account' ? <Navigate to="/account" /> : <Outlet key={session?.time_zone} />}</div>
      </main>
      <CommandDialog open={palette} onOpenChange={setPalette} title="Search" description="Go to a page or change the theme">
        <Command>
          <CommandInput placeholder="Go to a page or change the theme" />
          <CommandList>
            <CommandEmpty>Nothing matches.</CommandEmpty>
            <CommandGroup heading="Go to">
              {available.map(({ to, label, icon: Icon }) => <CommandItem key={to} onSelect={run(() => void navigate({ to }))}><Icon aria-hidden /> {label}</CommandItem>)}
            </CommandGroup>
            <CommandGroup heading="Theme">
              <CommandItem onSelect={run(() => setTheme('light'))}><Sun aria-hidden /> Light</CommandItem>
              <CommandItem onSelect={run(() => setTheme('dark'))}><Moon aria-hidden /> Dark</CommandItem>
              <CommandItem onSelect={run(() => setTheme('system'))}><Monitor aria-hidden /> Match system</CommandItem>
            </CommandGroup>
          </CommandList>
        </Command>
      </CommandDialog>
      <VerifyPrompt />
      <Toaster />
    </div>
  )
}
