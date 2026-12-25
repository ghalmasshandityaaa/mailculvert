import { useState } from 'react'
import { ActionDialog } from '@/components/action-dialog'
import { CredentialForm } from '@/components/credential-form'
import { PagedList, type Column } from '@/components/data-list'
import { PageHeader } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { api } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { useCan, usePaged } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import type { Credential } from '@/lib/types'

export function Credentials() {
  const { projectId, environment } = useScope()
  const canManage = useCan('credential.manage')
  const [open, setOpen] = useState(false)
  const list = usePaged<Credential>('credentials', '/credentials', { project_id: projectId, environment }, projectId !== undefined)
  const add = canManage && <Button onClick={() => setOpen(true)}>Create credential</Button>
  const columns: Column<Credential>[] = [
    { name: 'Name', width: 'minmax(0,1fr)', cell: (c) => <span className="font-medium">{c.name}</span> },
    { name: 'Used for', width: '9rem', cell: (c) => (c.kind === 'smtp' ? 'SMTP' : 'REST') },
    { name: 'State', width: '9rem', cell: (c) => <StateLabel state={c.revoked_at ? 'revoked' : c.expires_at && new Date(c.expires_at) < new Date() ? 'expired' : 'enabled'} /> },
    { name: 'Created', width: '13rem', cell: (c) => formatDateTime(c.created_at) },
    { name: 'Expires', width: '13rem', cell: (c) => (c.expires_at ? formatDateTime(c.expires_at) : 'Never') },
    { name: 'Actions', width: '6rem', align: 'end', cell: (c) => canManage && !c.revoked_at && (
      <ActionDialog trigger="Revoke" about={c.name} title={`Revoke ${c.name}`} confirm="Revoke" destructive description="Applications that use it are refused at once. This cannot be undone. Messages it submitted that are still waiting will not be sent."
        run={() => api(`/credentials/${c.id}`, { method: 'DELETE' })} done={() => `${c.name} revoked`} />) },
  ]
  return (
    <>
      <PageHeader title="Credentials" description="What your applications use to submit mail to this project and environment." actions={add} />
      <PagedList query={list} label="Credentials" columns={columns} rowKey={(c) => c.id} empty={{ title: 'No credentials', text: 'Create one for each application, so that you can revoke it without stopping the others.', action: add }} />
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent className="overflow-y-auto sm:max-w-md">
          <SheetHeader><SheetTitle>Create a credential</SheetTitle><SheetDescription>It works only in this project and environment.</SheetDescription></SheetHeader>
          <div className="px-4 pb-6">{projectId && <CredentialForm projectId={projectId} environment={environment} onDone={() => setOpen(false)} />}</div>
        </SheetContent>
      </Sheet>
    </>
  )
}
