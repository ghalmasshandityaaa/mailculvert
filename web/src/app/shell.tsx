import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, Navigate, Outlet, useLocation, useNavigate } from '@tanstack/react-router'
import { Ban, ChevronDown, PanelLeft, Building2, ChartLine, Code, Database, Gauge, Globe, Inbox, KeyRound, LayoutDashboard, Logs, LogOut, Mail, Menu, Monitor, Moon, Plug, Route, ScrollText, Search, Server, Settings, Siren, Sun, UserSearch, Users } from 'lucide-react'
import { Brand } from '@/components/brand'
import { ChoiceField } from '@/components/choice-field'
import { Button } from '@/components/ui/button'
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command'
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from '@/components/ui/popover'
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from '@/components/ui/sheet'
import { Toaster } from '@/components/ui/sonner'
import { VerifyPrompt } from '@/components/verify'
import { api } from '@/lib/api'
import { humanize } from '@/lib/format'
import { projectsQuery, sessionQuery, setupQuery, useEventStream, useMay, workspacesQuery } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import { setTheme, useTheme } from '@/lib/theme'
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
    <div className="scope flex min-w-0 items-center gap-2">
      <ChoiceField aria-label="Project" value={projectId ?? ''} onValueChange={(id) => {
        const used = projects.find((p) => p.id === id)?.environments ?? []
        change({ project: id, env: used.includes(environment) ? environment : used.at(-1) ?? environment })
      }}>
        {workspaces.length > 1
          ? workspaces.map((w) => <optgroup key={w.id} label={w.archived_at ? `${w.name} (archived)` : w.name}>{projects.filter((p) => p.workspace_id === w.id).map(option)}</optgroup>)
          : projects.map(option)}
      </ChoiceField>
      {workspace && <p className="max-w-32 truncate text-xs text-muted-foreground" title={workspace.name}>in {workspace.name}</p>}
      <span aria-hidden className="text-muted-foreground">/</span>
      <ChoiceField aria-label="Environment" value={environment} onValueChange={(env) => change({ project: projectId, env: env as Environment })}>
        {(project?.environments ?? [environment]).map((env) => <option key={env} value={env}>{humanize(env)}</option>)}
        {unused.map((env) => <option key={env} value={env}>{humanize(env)} (not in use)</option>)}
      </ChoiceField>
    </div>
  )
}

const sections = ['Mail', 'Receiving', 'Sending', 'Operating']

function Navigation({ onNavigate }: { onNavigate?: () => void }) {
  const menu = useMenu()
  return (
    <nav aria-label="Main" className="rail-links">
      {sections.map((group) => {
        const items = menu.filter((page) => page.group === group)
        if (!items.length) return null
        const links = items.map(({ to, label, icon: Icon }) => (
          <Link key={to} to={to} search={{}} onClick={onNavigate} className="menu-link">
            <Icon aria-hidden size={16} strokeWidth={1.7} />{label}
          </Link>
        ))
        return group === 'Mail' ? <div key={group} role="group" aria-label={group}>{links}</div> : (
          <details key={group} open>
            <summary>{group}<ChevronDown size={13} aria-hidden /></summary>
            {links}
          </details>
        )
      })}
    </nav>
  )
}

function MobileMenu() {
  const [open, setOpen] = useState(false)
  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger aria-label="Open navigation" className="compact-menu"><Menu aria-hidden size={19} /></SheetTrigger>
      <SheetContent side="left" className="w-72 gap-0">
        <SheetTitle className="px-5 py-4"><Brand /></SheetTitle>
        <Navigation onNavigate={() => setOpen(false)} />
      </SheetContent>
    </Sheet>
  )
}

function Profile() {
  const [open, setOpen] = useState(false)
  const { data: session } = useQuery(sessionQuery)
  const client = useQueryClient()
  const signOut = useMutation({ mutationFn: () => api('/session', { method: 'DELETE' }), onSuccess: () => client.resetQueries() })
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger aria-label={session?.user.display_name || 'Your account'} className="profile">
        <span aria-hidden>{session?.user.display_name.trim().slice(0, 1)}</span>
        <span className="hidden max-w-36 truncate lg:block">{session?.user.display_name}</span>
        <ChevronDown size={13} aria-hidden className="hidden lg:block" />
      </PopoverTrigger>
      <PopoverContent align="end" className="w-56 gap-1 p-1.5">
        <PopoverTitle className="px-2.5 py-2 text-[13px] wrap-anywhere">{session?.user.display_name}</PopoverTitle>
        <Link to="/account" className="menu-link" onClick={() => setOpen(false)}><Settings aria-hidden size={16} />Your account</Link>
        <button type="button" className="menu-link" onClick={() => signOut.mutate()}><LogOut aria-hidden size={16} />Sign out</button>
      </PopoverContent>
    </Popover>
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
  const available = useMenu()
  const { data: session } = useQuery(sessionQuery)
  const [palette, setPalette] = useState(false)
  const [compact, setCompact] = useState(false)
  const { theme } = useTheme()
  const dark = theme === 'dark' || (theme === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches)

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPalette((open) => !open)
      } else if (event.key === '/' && !(event.target as HTMLElement).closest('input, textarea, [role=combobox], [role=listbox], [contenteditable]')) {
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
  return (
    <div className="studio" data-compact={compact}>
      <a href="#content" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-background focus:px-3 focus:py-2 focus:outline-2 focus:outline-ring">Skip to content</a>
      <aside className="rail">
        <div className="rail-brand"><Brand /></div>
        <Navigation />
      </aside>
      <header className="masthead">
        <div className="topline">
          <MobileMenu />
          <button type="button" className="rail-toggle" aria-expanded={!compact} aria-label="Toggle navigation" onClick={() => setCompact(!compact)}><PanelLeft aria-hidden size={17} /></button>
          <ScopePicker />
          <div className="tools">
            <button type="button" className="launcher" aria-label="Command menu" onClick={() => setPalette(true)}>
              <Search aria-hidden size={15} /><span className="hidden sm:inline">Search</span><kbd className="hidden sm:block">Ctrl K</kbd>
            </button>
            <Button variant="ghost" size="icon" aria-label={dark ? 'Use light theme' : 'Use dark theme'} onClick={() => setTheme(dark ? 'light' : 'dark')}>
              {dark ? <Sun aria-hidden /> : <Moon aria-hidden />}
            </Button>
            <Profile />
          </div>
        </div>
      </header>
      <main id="content" tabIndex={-1} className="flex min-h-0 min-w-0 flex-1 flex-col outline-none">
        {stream === 'reconnecting' && <p role="status" className="border-b bg-warning/10 px-4 py-1.5 text-sm md:px-6">Live updates are disconnected. What you see may be out of date. Reconnecting.</p>}
        <ArchivedNotice pathname={pathname} />
        {setup.data && setup.data.state !== 'complete' && pathname !== '/setup' && session?.second_factor !== 'enroll' && (
          <p className="border-b px-4 py-1.5 text-sm md:px-6">Sending is not set up yet. <Link to="/setup" className="font-medium text-primary underline underline-offset-2">Continue setup</Link></p>
        )}
        {/* The key draws every time on the page again when the zone changes. */}
        <div className="min-h-0 flex-1 overflow-auto"><div className="workspace" data-view={pathname.split('/')[1]}>{session?.second_factor === 'enroll' && pathname !== '/account' ? <Navigate to="/account" /> : <Outlet key={session?.time_zone} />}</div></div>
      </main>
      <CommandDialog open={palette} onOpenChange={setPalette} title="Search" description="Go to a page or change the theme">
        <Command>
          <CommandInput placeholder="Go to a page or change the theme" />
          <CommandList>
            <CommandEmpty>Nothing matches.</CommandEmpty>
            {sections.map((group) => (
              <CommandGroup heading={group} key={group}>
                {available.filter((p) => p.group === group).map(({ to, label, icon: Icon }) => <CommandItem key={to} onSelect={run(() => void navigate({ to }))}><Icon aria-hidden /> {label}</CommandItem>)}
              </CommandGroup>
            ))}
            <CommandGroup heading="Theme">
              <CommandItem onSelect={run(() => setTheme('light'))}><Sun aria-hidden /> Light</CommandItem>
              <CommandItem onSelect={run(() => setTheme('dark'))}><Moon aria-hidden /> Dark</CommandItem>
              <CommandItem onSelect={run(() => setTheme('system'))}><Monitor aria-hidden /> Match system</CommandItem>
            </CommandGroup>
          </CommandList>
          <div className="command-keys" aria-hidden="true"><kbd>↑</kbd><kbd>↓</kbd> Navigate <kbd>Enter</kbd> Select <kbd>Esc</kbd> Close</div>
        </Command>
      </CommandDialog>
      <VerifyPrompt />
      <Toaster />
    </div>
  )
}
