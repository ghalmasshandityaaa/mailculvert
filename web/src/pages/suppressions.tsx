import { ActionDialog } from '@/components/action-dialog'
import { PagedList, type Column } from '@/components/data-list'
import { Field, PageHeader } from '@/components/page'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { useQuery } from '@tanstack/react-query'
import { api, query } from '@/lib/api'
import { formatDateTime, humanize } from '@/lib/format'
import { projectsQuery, useCan, usePaged } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import type { Suppression, SuppressionImport } from '@/lib/types'

export function Suppressions() {
  const { projectId } = useScope()
  const projects = useQuery(projectsQuery)
  const workspaceId = projects.data?.items.find((p) => p.id === projectId)?.workspace_id
  const canChange = useCan('queue.control')
  const list = usePaged<Suppression>('suppressions', '/suppressions', { workspace_id: workspaceId, project_id: projectId }, workspaceId !== undefined)
  const add = canChange && workspaceId && (
    <ActionDialog size="default" trigger="Add addresses" title="Stop sending to addresses" confirm="Add" reason description="Mail to these addresses is refused from now on, also for messages that are already waiting."
      run={(form) => api<SuppressionImport>('/suppressions/import', { method: 'POST', body: {
        workspace_id: workspaceId, project_id: form.get('everywhere') ? null : projectId, reason: form.get('reason'), expires_at: null,
        addresses: String(form.get('addresses')).split(/[\s,;]+/).filter(Boolean) } })}
      done={(r) => `${r.added} added, ${r.already_present} already there${r.invalid.length ? `, ${r.invalid.length} not valid (positions ${r.invalid.slice(0, 5).map((i) => i + 1).join(', ')})` : ''}`}>
      <Field id="addresses" label="Addresses" hint="Up to 1,000, separated by spaces, commas or new lines."><Textarea id="addresses" name="addresses" required rows={5} spellCheck={false} aria-describedby="addresses-hint" /></Field>
      <label className="flex gap-2 text-sm"><input type="checkbox" name="everywhere" className="mt-1 accent-primary" /> For every project in this workspace</label>
    </ActionDialog>
  )
  const columns: Column<Suppression>[] = [
    { name: 'Address', width: 'minmax(0,1.2fr)', cell: (s) => <span className="font-medium">{s.address}</span> },
    { name: 'Reason', width: 'minmax(0,1fr)', cell: (s) => humanize(s.reason) },
    { name: 'Applies to', width: '10rem', cell: (s) => (s.project_id ? 'This project' : 'Whole workspace') },
    { name: 'Added', width: '13rem', cell: (s) => formatDateTime(s.created_at) },
    { name: 'Actions', width: '6rem', align: 'end', cell: (s) => canChange && (
      <ActionDialog trigger="Remove" about={s.address} title="Allow sending again" confirm="Remove" destructive description={`Mail to ${s.address} will be sent again. If the address complained or does not exist, this harms your reputation as a sender.`}
        run={(form) => api(`/suppressions/${s.id}${query({ reason: String(form.get('why')) })}`, { method: 'DELETE' })} done={() => 'Suppression removed'}>
        <Field id="why" label="Reason"><Input id="why" name="why" required maxLength={200} autoComplete="off" /></Field>
      </ActionDialog>) },
  ]
  return (
    <>
      <PageHeader title="Suppressions" description="Addresses that get no mail, because they bounced, complained, unsubscribed or were added here." actions={add} />
      <PagedList query={list} label="Suppressions" columns={columns} rowKey={(s) => s.id} empty={{ title: 'No suppressed addresses', text: 'Hard bounces and complaints reported by providers are added here automatically.' }} />
    </>
  )
}
