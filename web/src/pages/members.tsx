import { useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { ActionDialog } from '@/components/action-dialog'
import { CopyValue } from '@/components/copy'
import { PagedList, type Column } from '@/components/data-list'
import { NativeSelect } from '@/components/native-select'
import { Field, PageHeader } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { api, query } from '@/lib/api'
import { formatAge, formatDateTime } from '@/lib/format'
import { projectsQuery, sessionQuery, useCan, usePaged } from '@/lib/queries'
import { builtinRoles, permissionGroups, scopeBody } from '@/lib/roles'
import { useScope } from '@/lib/scope'
import type { CustomRole, EffectivePermission, Grant, Invitation, IssuedInvitation, IssuedServiceToken, Member, Page, Project, ServiceAccount } from '@/lib/types'

const route = getRouteApi('/members')

function useHere() {
  const { projectId, environment } = useScope()
  const projects = useQuery(projectsQuery)
  const project = projects.data?.items.find((p) => p.id === projectId)
  return { project, projects: projects.data?.items ?? [], here: project && { workspace_id: project.workspace_id, project_id: project.id, environment } }
}

function placeOf(scope: Record<string, string>, projects: Project[]): string {
  const project = projects.find((p) => p.id === scope.project_id)?.name ?? 'one project'
  if (scope.environment) return `${project}, ${scope.environment}`
  if (scope.project_id) return project
  return scope.workspace_id ? 'the workspace' : 'the whole installation'
}

function RoleAndPlace({ roles, project, environment }: { roles: CustomRole[]; project: Project; environment: string }) {
  const [role, setRole] = useState('viewer')
  return (
    <>
      <Field id="role" label="Role" hint={builtinRoles.find((r) => r.value === role)?.hint ?? 'Your own role.'}>
        <NativeSelect id="role" name="role" value={role} onChange={(e) => setRole(e.target.value)} aria-describedby="role-hint">
          {builtinRoles.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
          {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
        </NativeSelect>
      </Field>
      <Field id="place" label="Applies to">
        <NativeSelect id="place" name="place" defaultValue="project">
          <option value="environment">{project.name}, {environment} only</option>
          <option value="project">{project.name}</option>
          <option value="workspace">Every project in this workspace</option>
          <option value="instance">The whole installation</option>
        </NativeSelect>
      </Field>
      <Field id="until" label="Until (optional)" hint="The access ends by itself at this time."><Input id="until" name="until" type="datetime-local" aria-describedby="until-hint" /></Field>
    </>
  )
}
const until = (form: FormData) => (form.get('until') ? new Date(String(form.get('until'))).toISOString() : null)

function Grants({ grants, projects, owner }: { grants: Grant[]; projects: Project[]; owner: string }) {
  return (
    <ul className="space-y-1">
      {grants.map((g) => (
        <li key={g.id} className="flex flex-wrap items-center gap-x-2">
          <span>{builtinRoles.find((r) => r.value === g.role)?.label ?? g.role_name} for {placeOf(g.scope, projects)}{g.expires_at && `, until ${formatDateTime(g.expires_at)}`}</span>
          {g.identity_provider_id ? <span className="text-xs text-muted-foreground">from the identity provider</span> : (
            <ActionDialog trigger="Take away" about={`${g.role_name} from ${owner}`} title="Take this access away" confirm="Take away" destructive description={`${owner} loses it at once, also in open dashboards.`} run={() => api(`/grants/${g.id}`, { method: 'DELETE' })} done={() => 'Access taken away'} />
          )}
        </li>
      ))}
    </ul>
  )
}

function Preview({ path, name }: { path: string; name: string }) {
  const { here } = useHere()
  const [open, setOpen] = useState(false)
  const allowed = useQuery({ queryKey: ['permissions', path, here], enabled: open && here !== undefined, queryFn: () => api<Page<EffectivePermission>>(`${path}/permissions${query(here ?? {})}`) })
  const has = new Set(allowed.data?.items.map((p) => p.permission))
  return (
    <>
      <Button variant="outline" size="sm" onClick={() => setOpen(true)}>Preview<span className="sr-only"> access of {name}</span></Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-h-[85dvh] overflow-y-auto">
          <DialogHeader><DialogTitle>What {name} can do</DialogTitle><DialogDescription>In the project and environment that you have open now.</DialogDescription></DialogHeader>
          {allowed.data && permissionGroups.map((group) => (
            <div key={group.name} className="text-sm"><h3 className="font-medium">{group.name}</h3>
              <ul>{Object.entries(group.permissions).map(([code, text]) => <li key={code} className={has.has(code) ? '' : 'text-muted-foreground'}>{has.has(code) ? 'Yes' : 'No'}: {text}</li>)}</ul></div>
          ))}
        </DialogContent>
      </Dialog>
    </>
  )
}

function GiveAccess({ principal, name }: { principal: string; name: string }) {
  const { project, here } = useHere()
  const roles = useQuery({ queryKey: ['roles', here?.workspace_id], enabled: here !== undefined, queryFn: () => api<Page<CustomRole>>(`/roles${query({ workspace_id: here?.workspace_id })}`) })
  if (!project || !here) return null
  return (
    <ActionDialog trigger="Give access" about={`to ${name}`} title={`Give ${name} access`} confirm="Give access" description="You can only give what you hold yourself."
      run={(form) => api('/grants', { method: 'POST', body: { principal_id: principal, role: form.get('role'), ...scopeBody(String(form.get('place')), here), expires_at: until(form) } })} done={() => 'Access given'}>
      <RoleAndPlace roles={roles.data?.items ?? []} project={project} environment={here.environment} />
    </ActionDialog>
  )
}

function People() {
  const { here, projects } = useHere()
  const { data: session } = useQuery(sessionQuery)
  const list = usePaged<Member>('members', '/members', {}, here !== undefined)
  const columns: Column<Member>[] = [
    { name: 'Name', width: 'minmax(0,1fr)', cell: (m) => <><span className="font-medium">{m.display_name}</span><span className="block truncate text-xs text-muted-foreground">{m.email}</span></> },
    { name: 'Access', width: 'minmax(0,1.6fr)', cell: (m) => <Grants grants={m.grants} projects={projects} owner={m.display_name} /> },
    { name: 'Second factor', width: '7rem', cell: (m) => (m.second_factor ? <span className="text-success">On</span> : <span className="text-warning">None</span>) },
    { name: 'Last sign-in', width: '8rem', cell: (m) => (m.disabled ? <StateLabel state="disabled" /> : m.last_sign_in_at ? formatAge(m.last_sign_in_at) : 'Never') },
    { name: 'Actions', width: '13rem', cell: (m) => (
      <span className="flex flex-wrap gap-1">
        <GiveAccess principal={m.id} name={m.display_name} />
        {m.id !== session?.user.id && <ActionDialog trigger={m.disabled ? 'Enable' : 'Disable'} about={m.display_name} title={`${m.disabled ? 'Enable' : 'Disable'} ${m.display_name}`} confirm={m.disabled ? 'Enable' : 'Disable'} destructive={!m.disabled}
          description={m.disabled ? 'The account can sign in again with the access it had.' : 'All sessions end at once. The account and its access are kept.'} run={() => api(`/members/${m.id}/state`, { method: 'POST', body: { disabled: !m.disabled } })} done={() => `${m.display_name} ${m.disabled ? 'enabled' : 'disabled'}`} />}
        {m.id !== session?.user.id && <ActionDialog trigger="Remove" about={m.display_name} title={`Remove ${m.display_name}`} confirm="Remove" destructive description="All access that you manage is taken away. Without any access left, the account is deleted." run={() => api(`/members/${m.id}`, { method: 'DELETE' })} done={() => `${m.display_name} removed`} />}
        <Preview path={`/members/${m.id}`} name={m.display_name} />
      </span>) },
  ]
  return <PagedList query={list} label="Members" columns={columns} rowKey={(m) => m.id} empty={{ title: 'No members here', text: 'Invite the people who work with this project.' }} />
}

function Invitations() {
  const { projects } = useHere()
  const list = usePaged<Invitation>('invitations', '/invitations', {})
  const columns: Column<Invitation>[] = [
    { name: 'For', width: 'minmax(0,1fr)', cell: (i) => <span className="font-medium">{i.email}</span> },
    { name: 'Access', width: 'minmax(0,1.4fr)', cell: (i) => `${builtinRoles.find((r) => r.value === i.role)?.label ?? 'Own role'} for ${placeOf(i.scope, projects)}` },
    { name: 'Works until', width: '13rem', cell: (i) => formatDateTime(i.expires_at) },
    { name: 'Actions', width: '7rem', cell: (i) => <ActionDialog trigger="Withdraw" about={i.email} title="Withdraw this invitation" confirm="Withdraw" destructive description="The link stops working at once." run={() => api(`/invitations/${i.id}`, { method: 'DELETE' })} done={() => 'Invitation withdrawn'} /> },
  ]
  return <PagedList query={list} label="Open invitations" columns={columns} rowKey={(i) => i.id} empty={{ title: 'No open invitations', text: 'Invitations that were not used yet appear here.' }} />
}

function PermissionBoxes({ initial }: { initial: string[] }) {
  return (
    <div className="space-y-3">
      {permissionGroups.map((group) => (
        <fieldset key={group.name}><legend className="mb-1 text-sm font-medium">{group.name}</legend>
          {Object.entries(group.permissions).map(([code, text]) => <label key={code} className="flex items-center gap-2 py-0.5 text-sm"><input type="checkbox" name="permission" value={code} defaultChecked={initial.includes(code)} className="accent-primary" />{text}</label>)}
        </fieldset>
      ))}
    </div>
  )
}

function RoleDialog({ role, workspaceId }: { role?: CustomRole; workspaceId: string }) {
  return (
    <ActionDialog size={role ? 'sm' : 'default'} trigger={role ? 'Edit' : 'Create role'} about={role?.name} title={role ? `Change ${role.name}` : 'Create a role'} confirm="Save" description="You can only put in what you hold yourself. A change applies at once to everyone who has the role."
      run={(form) => {
        const body = { name: form.get('name'), permissions: form.getAll('permission') }
        return role ? api(`/roles/${role.id}`, { method: 'PUT', ifMatch: role.version, body }) : api('/roles', { method: 'POST', body: { workspace_id: workspaceId, ...body } })
      }} done={() => 'Role saved'}>
      <Field id="name" label="Name"><Input id="name" name="name" required maxLength={80} defaultValue={role?.name} /></Field>
      <PermissionBoxes initial={role?.permissions ?? ['message.read']} />
    </ActionDialog>
  )
}

function Roles() {
  const { here } = useHere()
  const canManage = useCan('role.manage')
  const list = usePaged<CustomRole>('roles', '/roles', { workspace_id: here?.workspace_id }, here !== undefined)
  const add = canManage && here && <RoleDialog workspaceId={here.workspace_id} />
  const names = Object.fromEntries(permissionGroups.flatMap((g) => Object.entries(g.permissions)))
  return (
    <>
      <dl className="max-w-3xl px-4 py-4 text-sm md:px-6">{builtinRoles.map((r) => <div key={r.value} className="py-1 sm:flex sm:gap-4"><dt className="w-28 shrink-0 font-medium">{r.label}</dt><dd className="text-muted-foreground">{r.hint}</dd></div>)}</dl>
      <div className="flex items-center justify-between border-b px-4 pb-2 md:px-6"><h2 className="text-sm font-semibold">Your own roles</h2>{add}</div>
      <PagedList query={list} label="Your own roles" rowKey={(r) => r.id} empty={{ title: 'No roles of your own', text: 'Create one when none of the five above fits.' }} columns={[
        { name: 'Name', width: '14rem', cell: (r) => <span className="font-medium">{r.name}</span> },
        { name: 'Allows', width: 'minmax(0,1fr)', cell: (r) => r.permissions.map((p) => names[p] ?? p).join(', ') },
        { name: 'Actions', width: '10rem', cell: (r) => canManage && here && <span className="flex gap-1"><RoleDialog role={r} workspaceId={here.workspace_id} /><ActionDialog trigger="Delete" about={r.name} title={`Delete ${r.name}`} confirm="Delete" destructive description="A role that somebody has cannot be deleted." run={() => api(`/roles/${r.id}`, { method: 'DELETE' })} done={() => `${r.name} deleted`} /></span> },
      ]} />
    </>
  )
}

function ShownOnce({ title, text, label, value, onClose }: { title: string; text: string; label: string; value: string | undefined; onClose: () => void }) {
  return (
    <Dialog open={value !== undefined} onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader><DialogTitle>{title}</DialogTitle><DialogDescription>{text}</DialogDescription></DialogHeader>
        {value && <CopyValue label={label} value={value} />}
        <Button onClick={onClose}>Done</Button>
      </DialogContent>
    </Dialog>
  )
}

function ServiceAccounts() {
  const { here, projects } = useHere()
  const [secret, setSecret] = useState<string>()
  const list = usePaged<ServiceAccount>('service-accounts', '/service-accounts', { workspace_id: here?.workspace_id }, here !== undefined)
  const add = here && (
    <ActionDialog size="default" trigger="Create service account" title="Create a service account" confirm="Create" description="For programs that use the management API. It has no access until you give it some."
      run={(form) => api('/service-accounts', { method: 'POST', body: { workspace_id: here.workspace_id, name: form.get('name') } })} done={() => 'Service account created'}>
      <Field id="name" label="Name"><Input id="name" name="name" required maxLength={80} placeholder="Deployment" /></Field>
    </ActionDialog>
  )
  const columns: Column<ServiceAccount>[] = [
    { name: 'Name', width: '12rem', cell: (s) => <><span className="font-medium">{s.name}</span>{s.disabled && <StateLabel state="disabled" className="text-xs" />}</> },
    { name: 'Access', width: 'minmax(0,1.2fr)', cell: (s) => (s.grants.length ? <Grants grants={s.grants} projects={projects} owner={s.name} /> : 'None yet') },
    { name: 'Tokens', width: 'minmax(0,1.2fr)', cell: (s) => (
      <ul className="space-y-1">
        {s.tokens.filter((t) => !t.revoked_at).map((t) => <li key={t.id} className="flex flex-wrap items-center gap-x-2">{t.name}<span className="text-xs text-muted-foreground">until {formatDateTime(t.expires_at)}, {t.last_used_at ? `used ${formatAge(t.last_used_at)}` : 'never used'}</span>
          <ActionDialog trigger="Revoke" about={t.name} title={`Revoke ${t.name}`} confirm="Revoke" destructive description="Programs that use it are refused at once." run={() => api(`/service-accounts/${s.id}/tokens/${t.id}`, { method: 'DELETE' })} done={() => 'Token revoked'} /></li>)}
      </ul>) },
    { name: 'Actions', width: '13rem', cell: (s) => (
      <span className="flex flex-wrap gap-1">
        <GiveAccess principal={s.id} name={s.name} />
        <ActionDialog<IssuedServiceToken> trigger="New token" about={`for ${s.name}`} title={`New token for ${s.name}`} confirm="Create" description="It is shown once."
          run={(form) => api('/service-accounts/' + s.id + '/tokens', { method: 'POST', body: { name: form.get('name'), allowed_networks: String(form.get('networks')).split(/[\s,]+/).filter(Boolean), expires_at: new Date(Date.now() + Number(form.get('days')) * 86_400_000).toISOString() } })}
          done={(result) => { setSecret(result.secret); return 'Token created' }}>
          <Field id="name" label="Name"><Input id="name" name="name" required maxLength={80} /></Field>
          <Field id="days" label="Works for"><NativeSelect id="days" name="days" defaultValue="90"><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option></NativeSelect></Field>
          <Field id="networks" label="Only from these networks (optional)" hint="For example 203.0.113.0/24."><Input id="networks" name="networks" autoComplete="off" aria-describedby="networks-hint" /></Field>
        </ActionDialog>
        <ActionDialog trigger="Delete" about={s.name} title={`Delete ${s.name}`} confirm="Delete" destructive description="All its tokens stop working." run={() => api(`/service-accounts/${s.id}`, { method: 'DELETE' })} done={() => `${s.name} deleted`} />
      </span>) },
  ]
  return (
    <>
      <div className="flex justify-end border-b px-4 py-2 md:px-6">{add}</div>
      <PagedList query={list} label="Service accounts" columns={columns} rowKey={(s) => s.id} empty={{ title: 'No service accounts', text: 'To send mail, a program needs a credential of a project instead.' }} />
      <ShownOnce title="Copy the token now" text="It is stored only as a verifier and cannot be shown again." label="Token" value={secret} onClose={() => setSecret(undefined)} />
    </>
  )
}

const views: Record<string, { label: string; page: () => ReactNode }> = {
  people: { label: 'People', page: () => <People /> },
  invitations: { label: 'Invitations', page: () => <Invitations /> },
  roles: { label: 'Roles', page: () => <Roles /> },
  programs: { label: 'Service accounts', page: () => <ServiceAccounts /> },
}

export function Members() {
  const { view = 'people' } = route.useSearch()
  const { project, here } = useHere()
  const [link, setLink] = useState<string>()
  const roles = useQuery({ queryKey: ['roles', here?.workspace_id], enabled: here !== undefined, queryFn: () => api<Page<CustomRole>>(`/roles${query({ workspace_id: here?.workspace_id })}`) })
  return (
    <>
      <PageHeader title="Members" actions={project && here && (
        <ActionDialog<IssuedInvitation> size="default" trigger="Invite" title="Invite someone" confirm="Create invitation" description="You get a link to pass on. Mailculvert does not send it."
          run={(form) => api('/invitations', { method: 'POST', body: { email: form.get('email'), role: form.get('role'), ...scopeBody(String(form.get('place')), here), grant_expires_at: until(form) } })}
          done={(result) => { setLink(result.link); return `Invitation for ${result.invitation.email} created` }}>
          <Field id="email" label="Email"><Input id="email" name="email" type="email" required autoComplete="off" /></Field>
          <RoleAndPlace roles={roles.data?.items ?? []} project={project} environment={here.environment} />
        </ActionDialog>
      )} />
      <nav aria-label="Member views" className="flex gap-1 overflow-x-auto border-b px-3 md:px-5">
        {Object.entries(views).map(([value, { label }]) => <Link key={value} to="/members" search={{ view: value }} aria-current={view === value ? 'page' : undefined} className="shrink-0 border-b-2 border-transparent px-2 py-2 text-sm text-muted-foreground hover:text-foreground aria-[current=page]:border-primary aria-[current=page]:font-medium aria-[current=page]:text-foreground">{label}</Link>)}
      </nav>
      {(views[view] ?? views.people)?.page()}
      <ShownOnce title="Pass this link on" text="It works once, for seven days, and is not shown again. Send it only to the person it is for." label="Link" value={link} onClose={() => setLink(undefined)} />
    </>
  )
}
