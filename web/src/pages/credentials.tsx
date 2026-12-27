import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ActionDialog } from '@/components/action-dialog'
import { CredentialForm, IssuedSecret } from '@/components/credential-form'
import { PagedList, type Column } from '@/components/data-list'
import { Expiring } from '@/components/expiring'
import { ChoiceField } from '@/components/choice-field'
import { Field, PageHeader } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { api } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { projectsQuery, useCan, usePaged } from '@/lib/queries'
import { closedBecause, useScope } from '@/lib/scope'
import type { Credential, IssuedCredential } from '@/lib/types'

export function Credentials() {
  const { projectId, environment } = useScope()
  const canManage = useCan('credential.manage')
  const project = useQuery(projectsQuery).data?.items.find((p) => p.id === projectId)
  const closed = closedBecause(project, environment)
  const [open, setOpen] = useState(false)
  const [rotated, setRotated] = useState<IssuedCredential>()
  const list = usePaged<Credential>('credentials', '/credentials', { project_id: projectId, environment }, projectId !== undefined)
  const add = canManage && !closed && <Button onClick={() => setOpen(true)}>Create credential</Button>
  const columns: Column<Credential>[] = [
    { name: 'Name', width: 'minmax(0,1fr)', cell: (c) => <span className="font-medium">{c.name}</span> },
    { name: 'Used for', width: '9rem', cell: (c) => <>{c.kind === 'smtp' ? 'SMTP' : 'REST'}{c.null_sender && <span className="block text-xs text-muted-foreground">Also an empty sender</span>}</> },
    { name: 'State', width: '9rem', cell: (c) => <StateLabel state={closed && !c.revoked_at ? 'refused_while_closed' : c.revoked_at ? 'revoked' : c.expires_at && new Date(c.expires_at) < new Date() ? 'expired' : 'enabled'} /> },
    { name: 'Created', width: '13rem', cell: (c) => formatDateTime(c.created_at) },
    { name: 'Expires', width: '13rem', cell: (c) => (c.expires_at ? formatDateTime(c.expires_at) : 'Never') },
    { name: 'Actions', width: '11rem', align: 'end', cell: (c) => canManage && !c.revoked_at && (<span className="inline-flex gap-1.5">
      <ActionDialog trigger="New secret" about={`for ${c.name}`} title={`New secret for ${c.name}`} confirm="Create new secret" description="The rules and limits stay. The old secret goes on working for the time you choose, so that you can change it in your application."
        run={async (form) => setRotated(await api<IssuedCredential>(`/credentials/${c.id}/rotate`, { method: 'POST', body: { overlap_seconds: Number(form.get('overlap')) } }))} done={() => 'New secret created'}>
        <Field id="overlap" label="Old secret works for"><ChoiceField id="overlap" name="overlap" defaultValue="86400"><option value="0">No time, stop it now</option><option value="3600">1 hour</option><option value="86400">1 day</option><option value="604800">7 days</option></ChoiceField></Field>
      </ActionDialog>
      <ActionDialog trigger="Revoke" about={c.name} title={`Revoke ${c.name}`} confirm="Revoke" destructive description="Applications that use it are refused at once. This cannot be undone. Messages it submitted that are still waiting will not be sent."
        run={() => api(`/credentials/${c.id}`, { method: 'DELETE' })} done={() => `${c.name} revoked`} /></span>) },
  ]
  return (
    <>
      <PageHeader title="Credentials" description="What your applications use to submit mail to this project and environment." actions={add} />
      {closed && (
        <p role="status" className="border-b bg-warning/10 px-4 py-2 text-sm md:px-6">
          {closed === 'archived' ? `${project?.name} is archived, so every credential here is refused. They work again when the project is brought back.` : `${project?.name} does not use ${environment}, so nothing is accepted here and no credential can be created.`}{' '}
          <Link to="/workspaces" search={{}} className="font-medium text-primary underline underline-offset-2">Go to workspaces</Link>
        </p>
      )}
      <Expiring kinds={['api', 'smtp', 'previous_secret']} />
      <PagedList layout="cards" query={list} label="Credentials" columns={columns} rowKey={(c) => c.id} empty={{ title: 'No credentials', text: closed ? 'None was created in this project and environment.' : 'Create one for each application, so that you can revoke it without stopping the others.', action: add }} />
      <Dialog open={rotated !== undefined} onOpenChange={() => setRotated(undefined)}><DialogContent><DialogHeader><DialogTitle>New secret for {rotated?.credential.name}</DialogTitle><DialogDescription>{rotated?.credential.previous_expires_at ? `The old one works until ${formatDateTime(rotated.credential.previous_expires_at)}.` : 'The old one has stopped working.'}</DialogDescription></DialogHeader>{rotated && <IssuedSecret issued={rotated} onDone={() => setRotated(undefined)} />}</DialogContent></Dialog>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent className="overflow-y-auto sm:max-w-md">
          <SheetHeader><SheetTitle>Create a credential</SheetTitle><SheetDescription>It works only in this project and environment.</SheetDescription></SheetHeader>
          <div className="px-4 pb-6">{projectId && <CredentialForm projectId={projectId} environment={environment} onDone={() => setOpen(false)} />}</div>
        </SheetContent>
      </Sheet>
    </>
  )
}
