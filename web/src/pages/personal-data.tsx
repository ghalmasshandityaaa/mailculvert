import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Choices, CheckField, FormDialog, ReasonField } from '@/components/change-dialog'
import { DataList } from '@/components/data-list'
import { Facts } from '@/components/facts'
import { NativeSelect } from '@/components/native-select'
import { ErrorState, Field, FormError, PageHeader, RowsSkeleton } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api, ApiError } from '@/lib/api'
import { saveFile } from '@/lib/download'
import { formatDateTime } from '@/lib/format'
import { projectsQuery, useMay, workspacesQuery } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import type { EarlierCopies, ErasedData, PersonalFindings } from '@/lib/types'

type Person = { workspace_id: string; address: string }
type Found = { person: Person; at: string; findings: PersonalFindings }

const kinds: Record<PersonalFindings['found'][number]['kind'], string> = {
  messages_received: 'Messages received',
  messages_sent: 'Messages sent',
  message_contents: 'Message bodies still stored',
  provider_events: 'Reports from providers',
  suppressions: 'Suppressions',
  saved_searches: 'Saved searches with the address',
}
const count = (n: number) => n.toLocaleString()
const messages = (n: number) => `${count(n)} ${n === 1 ? 'message' : 'messages'}`

function backupsText({ backups, backups_until }: EarlierCopies): string {
  if (backups === 0) return 'None that the gateway knows of. Copies that you keep elsewhere are not counted.'
  const files = `${count(backups)} ${backups === 1 ? 'file that can' : 'files that can'} hold the data`
  return backups_until ? `${files}, until ${formatDateTime(backups_until)} at the present schedule` : `${files}. They are not removed by themselves: somebody has to delete them.`
}
const copies = (earlier: EarlierCopies) => ({
  'Earlier backups': backupsText(earlier),
  'Previous database': earlier.previous_database && 'Still there after the move, with the data. Delete it under Data and recovery.',
})

/** What no erasure reaches. */
function Remains({ findings: f }: { findings: PersonalFindings }) {
  return (
    <Facts items={{
      'Still waiting': f.waiting.messages > 0 && `${messages(f.waiting.messages)} not sent yet or on hold${f.waiting.with_others > 0 ? `, ${count(f.waiting.with_others)} of them also to others` : ''}`,
      Member: f.elsewhere.includes('member') && 'Somebody signs in with this address. Remove the member under Members.',
      Sender: f.elsewhere.includes('sender') && 'An account, credential or source names this address as a sender. Change it there.',
      ...copies(f.earlier_copies),
    }} />
  )
}

function Erase({ found: { person, findings: f }, onErased }: { found: Found; onErased: (result: ErasedData) => void }) {
  const canCancel = useMay('queue.control')({ workspace_id: person.workspace_id })
  const number = (kind: keyof typeof kinds) => f.found.find((x) => x.kind === kind)?.count ?? 0
  const searches = number('saved_searches')
  const waiting = f.waiting.messages
  return (
    <FormDialog<ErasedData> wide size="default" trigger="Erase" title={`Erase ${person.address}`} confirm="Erase for good" destructive description="Read what goes and what stays. An erasure cannot be undone."
      run={(form) => api<ErasedData>('/personal-data/erase', { method: 'POST', body: { ...person, cancel_waiting: form.get('waiting') === 'cancel', do_not_mail: form.get('again') === 'refuse', reason: form.get('reason') } })}
      done={(result) => { onErased(result); return result.complete ? 'The data was erased' : 'A part of the data was erased' }}>
      <section aria-labelledby="goes">
        <h3 id="goes" className="text-sm font-medium">What is removed</h3>
        <ul className="mt-1 list-disc space-y-1 pl-5 text-sm">
          <li>The address in every message that has ended. Found: {count(number('messages_received'))} received, {count(number('messages_sent'))} sent.</li>
          <li>The whole body of these messages, for their other recipients too. {count(number('message_contents'))} are still stored.</li>
          <li>What providers wrote about them, and the message IDs of your application.</li>
          {searches > 0 && <li>Saved searches with the address, also those of other members: {count(searches)}.</li>}
        </ul>
      </section>
      <section aria-labelledby="stays">
        <h3 id="stays" className="text-sm font-medium">What stays</h3>
        <p className="mt-1 text-sm">Time, state and size of each message and the provider’s identifier, without the address. So the numbers in reports stay right.</p>
        <Remains findings={f} />
      </section>
      {waiting > 0 && (canCancel
        ? <Choices name="waiting" label={`${messages(waiting)} still waiting`} options={[
            { value: 'cancel', label: 'Cancel them first', hint: `They are not sent${f.waiting.with_others > 0 ? `. ${count(f.waiting.with_others)} of them also had other recipients, who get nothing either` : ''}. One with an unknown outcome still waits for a decision.` },
            { value: 'leave', label: 'Leave them', hint: 'They are still sent and keep the address. Repeat the erasure after they have ended.' },
          ]} />
        : <p className="rounded border border-warning/50 bg-warning/10 p-3 text-sm">{messages(waiting)} still waiting will be sent and keep the address. Only somebody who controls the queue can cancel them. Repeat the erasure after they have ended.</p>)}
      <Choices name="again" label="New mail to this address" options={[
        { value: 'refuse', label: 'Keep refusing it', hint: 'A hash of the address stays as a suppression for this workspace. It only refuses mail and cannot be turned back into the address.' },
        { value: 'allow', label: 'Allow it again', hint: 'Nothing stays, not even suppressions after a bounce, a complaint or an unsubscribe. The next message to the address is sent.' },
      ]} />
      <ReasonField />
      <CheckField name="confirmed" required label="I have read what is removed and what stays" />
    </FormDialog>
  )
}

function Result({ found, workspace, onErased }: { found: Found; workspace: string; onErased: (result: ErasedData) => void }) {
  const { person, findings } = found
  const isStored = findings.found.length > 0 || findings.waiting.messages > 0
  const file = useMutation({
    gcTime: 0,
    mutationFn: () => api<Blob>('/personal-data/export', { method: 'POST', body: person, blob: true }),
    onSuccess: (blob) => saveFile('personal-data.json', blob),
  })
  return (
    <section aria-labelledby="found">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b px-4 py-4 md:px-6">
        <div className="min-w-0 flex-1 basis-72">
          <h2 id="found" className="text-sm font-semibold break-all">{isStored ? `Stored about ${person.address}` : `Nothing is stored about ${person.address}`}</h2>
          <p className="mt-0.5 text-sm text-muted-foreground">In {workspace}, as of {formatDateTime(found.at)}. An address that occurs only inside a message body is not found.</p>
        </div>
        {isStored && <div className="flex flex-wrap gap-2">
          <Button variant="outline" disabled={file.isPending} onClick={() => file.mutate()}>{file.isPending ? 'Exporting' : 'Export'}</Button>
          <Erase found={found} onErased={onErased} />
        </div>}
        {file.isError && <div className="w-full"><FormError error={file.error} /></div>}
      </div>
      {findings.found.length > 0 && <DataList label="What is stored" rows={findings.found} rowKey={(f) => f.kind} columns={[
        { name: 'Kind', width: 'minmax(0,1.4fr)', cell: (f) => <span className="font-medium">{kinds[f.kind]}</span> },
        { name: 'Count', width: '7rem', align: 'end', cell: (f) => <span className="tabular-nums">{count(f.count)}</span> },
        { name: 'First', width: 'minmax(0,1fr)', cell: (f) => (f.first_at ? formatDateTime(f.first_at) : 'Not known') },
        { name: 'Last', width: 'minmax(0,1fr)', cell: (f) => (f.last_at ? formatDateTime(f.last_at) : 'Not known') },
      ]} />}
      <div className="max-w-3xl px-4 py-5 md:px-6">
        <h3 className="mb-1 text-sm font-semibold">What an erasure does not reach</h3>
        <Remains findings={findings} />
      </div>
    </section>
  )
}

function Erased({ result: r, person, again }: { result: ErasedData; person: Person; again: () => void }) {
  const section = useRef<HTMLElement>(null)
  // The button that opened the dialog is gone.
  useEffect(() => { section.current?.focus() }, [])
  return (
    <section ref={section} tabIndex={-1} aria-labelledby="erased" className="max-w-3xl space-y-3 px-4 py-5 text-sm outline-none md:px-6">
      <h2 id="erased" className="font-semibold break-all">{r.complete ? 'Erased' : 'Partly erased'}: {person.address}</h2>
      {!r.complete && <p className="text-warning">There was not enough time for all of it. Search again and repeat the erasure with the same choices.</p>}
      {r.waiting > 0 && <p className="text-warning">{messages(r.waiting)} had not ended and kept the address. Repeat the erasure after they have ended.</p>}
      <Facts items={{
        'Messages erased': count(r.messages),
        'Messages cancelled': count(r.cancelled),
        'Suppressions removed or only a hash now': count(r.suppressions),
        'Saved searches deleted': count(r.saved_searches),
        ...copies(r.earlier_copies),
      }} />
      <p className="text-muted-foreground">After a restore from an earlier backup, repeat this erasure. Your providers have their own copies: ask them too.</p>
      <Button variant="outline" onClick={again}>Search again</Button>
    </section>
  )
}

export function PersonalData() {
  const manages = useMay('personal_data.manage')
  const workspaces = useQuery(workspacesQuery)
  const { projectId } = useScope()
  const here = useQuery(projectsQuery).data?.items.find((p) => p.id === projectId)?.workspace_id
  // A mutation and not a query: each search is written into the audit trail, and the address must stay out of URLs and caches.
  const find = useMutation({ gcTime: 0, mutationFn: async (person: Person): Promise<Found> => ({ person, findings: await api<PersonalFindings>('/personal-data/find', { method: 'POST', body: person }), at: new Date().toISOString() }) })
  const [erased, setErased] = useState<ErasedData>()
  const search = (person: Person) => { setErased(undefined); find.mutate(person) }

  const header = <PageHeader title="Personal data" description="Answer a person who asks what is stored about them, or who wants it erased." />
  if (workspaces.isPending) return <>{header}<RowsSkeleton rows={3} /></>
  if (workspaces.isLoadingError) return <>{header}<ErrorState error={workspaces.error} retry={() => void workspaces.refetch()} /></>
  const own = (workspaces.data?.items ?? []).filter((w) => manages({ workspace_id: w.id }))
  if (own.length === 0) return <>{header}<ErrorState error={new ApiError(403, 'permission_denied', 'You need the permission to find, export and erase what is stored about a person.', null)} /></>
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    search({ workspace_id: String(form.get('workspace_id')), address: String(form.get('address')).trim() })
  }
  const isWrong = find.error instanceof ApiError && find.error.status === 422
  return (
    <>
      {header}
      <form onSubmit={submit} autoComplete="off" className="space-y-4 border-b px-4 py-5 md:px-6">
        <div className="grid max-w-3xl items-start gap-4 sm:grid-cols-2">
          <Field id="address" label="Email address" hint="Complete. Upper and lower case are the same, but ann+shop@example.com is another address than ann@example.com.">
            <Input id="address" name="address" inputMode="email" autoCapitalize="none" autoComplete="off" spellCheck={false} required aria-invalid={isWrong || undefined} aria-describedby="address-hint" />
          </Field>
          {own.length > 1
            ? <Field id="workspace_id" label="Workspace" hint="Repeat the search in each workspace that may have sent mail to the person."><NativeSelect id="workspace_id" name="workspace_id" defaultValue={own.some((w) => w.id === here) ? here : undefined} aria-describedby="workspace_id-hint">{own.map((w) => <option key={w.id} value={w.id}>{w.name}{w.archived_at && ' (archived)'}</option>)}</NativeSelect></Field>
            : <input type="hidden" name="workspace_id" value={own[0]?.id} />}
        </div>
        <FormError error={find.error} />
        <div className="flex flex-wrap items-center gap-3"><Button type="submit" disabled={find.isPending}>{find.isPending ? 'Searching' : 'Search'}</Button><p className="text-xs text-muted-foreground">Each search is kept in the audit trail, without the address.</p></div>
      </form>
      {find.isPending ? <RowsSkeleton rows={4} /> : find.data && (erased
        ? <Erased result={erased} person={find.data.person} again={() => search(find.data.person)} />
        : <Result key={find.data.at} found={find.data} workspace={own.find((w) => w.id === find.data.person.workspace_id)?.name ?? 'this workspace'} onErased={setErased} />)}
    </>
  )
}
