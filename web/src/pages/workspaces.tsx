import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ActionDialog } from '@/components/action-dialog'
import { Choices, FormDialog, FormField, FormGroup } from '@/components/change-dialog'
import { DataList, type Column } from '@/components/data-list'
import { EmptyState, ErrorState, PageHeader, RowsSkeleton, StaleNotice } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Input } from '@/components/ui/input'
import { useAcknowledged } from '@/lib/acknowledge'
import { api } from '@/lib/api'
import { formatDateTime, humanize } from '@/lib/format'
import { projectsQuery, useMay, workspacesQuery } from '@/lib/queries'
import type { Environment, Project, Security, Workspace } from '@/lib/types'

const environments: Environment[] = ['production', 'staging', 'development']

function NameField({ value }: { value?: string }) {
  return <FormField name="name" label="Name">{(c) => <Input {...c} required maxLength={100} autoComplete="off" defaultValue={value} />}</FormField>
}

function WorkspaceDialog({ workspace: w }: { workspace?: Workspace }) {
  return (
    <FormDialog<Workspace> size={w ? 'sm' : 'default'} trigger={w ? 'Rename' : 'Create workspace'} about={w?.name} title={w ? `Rename ${w.name}` : 'Create a workspace'} confirm={w ? 'Rename' : 'Create'} version={w?.version}
      description={w ? 'Only the name changes. Credentials and links go on working.' : 'For a customer, a team or a company whose mail is kept apart. It can send when it has a project, and a sender on an account that it may use.'}
      run={(form) => api<Workspace>(w ? `/workspaces/${w.id}` : '/workspaces', { method: w ? 'PUT' : 'POST', ifMatch: w?.version, body: { name: form.get('name') } })} done={(saved) => (w ? `Renamed to ${saved.name}` : `${saved.name} created`)}>
      <NameField value={w?.name} />
    </FormDialog>
  )
}

function ProjectDialog({ workspace, project: p }: { workspace: Workspace; project?: Project }) {
  return (
    <FormDialog<Project> trigger={p ? 'Edit' : 'Add project'} about={p ? p.name : `to ${workspace.name}`} title={p ? `Change ${p.name}` : `Add a project to ${workspace.name}`} confirm="Save" version={p?.version}
      description={p ? 'Credentials and messages stay with the project when its name changes.' : 'Usually one for each application. Its credentials, messages and quotas are kept apart from those of other projects.'}
      run={(form) => {
        const body = { name: form.get('name'), environments: form.getAll('environments') }
        return api<Project>(p ? `/projects/${p.id}` : '/projects', { method: p ? 'PUT' : 'POST', ifMatch: p?.version, body: p ? body : { workspace_id: workspace.id, ...body } })
      }}
      done={(saved) => `${saved.name} saved`}>
      <NameField value={p?.name} />
      <FormGroup name="environments" label="Environments in use" hint={p ? 'You can leave one out when it has no working credential, no enabled source and no waiting mail.' : 'Mail is accepted only in these. You can add others later.'}>
        {environments.map((e) => <label key={e} className="flex items-center gap-2 text-sm"><input type="checkbox" name="environments" value={e} defaultChecked={p ? p.environments.includes(e) : e === 'production'} className="accent-primary" /> {humanize(e)}</label>)}
      </FormGroup>
    </FormDialog>
  )
}

function Archive({ path, name, workspace }: { path: string; name: string; /** Of the project; without it, this is a workspace. */ workspace?: string }) {
  const [isLast, ask] = useAcknowledged('last_project')
  return (
    <FormDialog trigger="Archive" about={name} title={`Archive ${name}`} confirm={isLast ? 'Archive the last one in use' : 'Archive'} destructive
      description={`From now on ${workspace ? 'it takes' : 'its projects take'} no new mail. Credentials are refused, sources stop, and messages cannot be replayed. History, quotas and the audit trail stay readable. When you bring it back, the same credentials and sources work again.`}
      run={(form) => ask((acknowledged) => api(`${path}/archive`, { method: 'POST', body: { waiting_mail: form.get('waiting_mail'), acknowledge_last_project: acknowledged } }))} done={() => `${name} archived`}>
      <Choices name="waiting_mail" label="Mail that is still waiting" options={[
        { value: 'send', label: 'Send it', hint: 'It is still sent, with the usual retries.' },
        { value: 'cancel', label: 'Cancel it', hint: 'What no provider has yet is never sent. A message with an unknown outcome still waits for a decision.' },
      ]} />
      {isLast && <p className="rounded border border-warning/50 bg-warning/10 p-3 text-sm">{workspace ? `This is the last project in use in ${workspace}. After this, the workspace takes no mail at all` : 'This workspace has the last projects in use. After this, the whole installation takes no mail at all'}, until you bring a project back or create one.</p>}
    </FormDialog>
  )
}

function BringBack({ path, name, text }: { path: string; name: string; text: string }) {
  return <ActionDialog trigger="Bring back" about={name} title={`Bring ${name} back`} confirm="Bring back" description={text} run={() => api(`${path}/unarchive`, { method: 'POST' })} done={() => `${name} is in use again`} />
}

const State = ({ archivedAt }: { archivedAt: string | null }) => (
  <span className="inline-flex flex-wrap items-center gap-x-2">{archivedAt ? <><StateLabel state="archived" /><span className="text-xs text-muted-foreground">since {formatDateTime(archivedAt)}</span></> : <StateLabel state="active" />}</span>
)

function SecondFactor({ workspace: w }: { workspace: Workspace }) {
  const security = useQuery({ queryKey: ['workspace-security', w.id], queryFn: () => api<Pick<Security, 'require_second_factor'>>(`/workspaces/${w.id}/security`) })
  if (!security.data) return security.isError && <p className="text-xs text-warning">Whether a second factor is required could not be loaded.</p>
  const isRequired = security.data.require_second_factor
  const save = (require_second_factor: boolean) => () => api(`/workspaces/${w.id}/security`, { method: 'PUT', body: { require_second_factor } })
  return (
    <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
      {isRequired ? 'Everybody with access needs a second factor.' : 'This workspace does not require a second factor.'}
      {isRequired
        ? <ActionDialog trigger="Stop requiring it" about={`in ${w.name}`} title={`Stop requiring a second factor in ${w.name}`} confirm="Stop requiring" destructive description="Members keep the one they have, but can remove it. If the whole installation requires one, that still counts." run={save(false)} done={() => `${w.name} no longer requires a second factor`} />
        : <ActionDialog trigger="Require it" about={`in ${w.name}`} title={`Require a second factor in ${w.name}`} confirm="Require it" description="Whoever has none loses access to this workspace at once, until they set one up. This also counts for administrators of the whole installation, so set up your own first." run={save(true)} done={() => `${w.name} now requires a second factor`} />}
    </div>
  )
}

function WorkspaceSection({ workspace: w, projects }: { workspace: Workspace; projects: Project[] }) {
  const canRename = useMay('project.manage')
  const canArchive = useMay('settings.manage')({})
  const canSecure = useMay('member.manage')({ workspace_id: w.id })
  const path = `/workspaces/${w.id}`
  const columns: Column<Project>[] = [
    { name: 'Project', width: 'minmax(0,1fr)', cell: (p) => <Link to="/messages" search={{ project: p.id, env: p.environments.at(-1) }} className="font-medium text-primary underline underline-offset-2">{p.name}<span className="sr-only"> in {w.name}, messages</span></Link> },
    { name: 'Environments', width: 'minmax(0,1fr)', cell: (p) => p.environments.map(humanize).join(', ') },
    { name: 'State', width: 'minmax(0,1fr)', cell: (p) => <State archivedAt={p.archived_at} /> },
    { name: 'Actions', width: '12rem', align: 'end', cell: (p) => canRename({ workspace_id: w.id, project_id: p.id }) && (
      <span className="inline-flex flex-wrap gap-1">
        <ProjectDialog workspace={w} project={p} />
        {!p.archived_at ? <Archive path={`/projects/${p.id}`} name={p.name} workspace={w.name} /> : !w.archived_at && <BringBack path={`/projects/${p.id}`} name={p.name} text="It takes new mail again, and the same credentials and sources work as before. Mail that was cancelled stays cancelled." />}
      </span>) },
  ]
  return (
    <section aria-labelledby={w.id} className="panel mb-5 pt-4">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 pb-4 md:px-5">
        <div className="min-w-0"><h2 id={w.id} className="text-sm font-semibold break-words">{w.name}</h2>{w.archived_at && <div className="text-sm"><State archivedAt={w.archived_at} /></div>}{canSecure && <SecondFactor workspace={w} />}</div>
        <div className="flex flex-wrap gap-1">
          {canRename({ workspace_id: w.id }) && <WorkspaceDialog workspace={w} />}
          {canArchive && (w.archived_at
            ? <BringBack path={path} name={w.name} text="Its projects take new mail again. Those that were archived by themselves stay archived." />
            : <Archive path={path} name={w.name} />)}
          {!w.archived_at && canRename({ workspace_id: w.id }) && <ProjectDialog workspace={w} />}
        </div>
      </div>
      {projects.length === 0 ? <p className="border-b px-4 py-3 text-sm text-muted-foreground md:px-6">No project here. Without one, the workspace takes no mail.</p> : <DataList label={`Projects in ${w.name}`} columns={columns} rows={projects} rowKey={(p) => p.id} />}
    </section>
  )
}

export function Workspaces() {
  const workspaces = useQuery(workspacesQuery)
  const projects = useQuery(projectsQuery)
  const canCreate = useMay('settings.manage')({})
  const add = canCreate && <WorkspaceDialog />
  const failed = [workspaces, projects].find((q) => q.isLoadingError)
  const header = <PageHeader title="Workspaces" description="Each workspace keeps the mail of its projects apart from the others." actions={add} />
  if (failed) return <>{header}<ErrorState error={failed.error} retry={() => { void workspaces.refetch(); void projects.refetch() }} /></>
  if (!workspaces.data || !projects.data) return <>{header}<RowsSkeleton /></>
  const items = projects.data.items
  return (
    <>
      {header}
      <StaleNotice query={workspaces.isRefetchError ? workspaces : projects} />
      {workspaces.data.items.length === 0
        ? <EmptyState title="No workspaces">You see a workspace here when somebody gives you access to it.</EmptyState>
        : workspaces.data.items.map((w) => <WorkspaceSection key={w.id} workspace={w} projects={items.filter((p) => p.workspace_id === w.id)} />)}
    </>
  )
}
