import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { ErrorState, RowsSkeleton } from '@/components/page'
import { ReplayDialog } from '@/components/replay-dialog'
import { ResolveDialog } from '@/components/resolve-dialog'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { api } from '@/lib/api'
import { formatBytes } from '@/lib/format'
import { useCan } from '@/lib/queries'
import type { Message, MessageContent } from '@/lib/types'

type Ordered = { state: string; in_effect: boolean; may_have_been_sent: boolean }
const waiting = ['queued', 'scheduled', 'deferred', 'sending']
const outcome = (word: string) => (result: Ordered) => (result.may_have_been_sent ? `${word}, but some recipients may have it already` : result.in_effect ? word : `${word} as soon as the running attempt ends`)

function Content({ id }: { id: string }) {
  const content = useQuery({ queryKey: ['message-content', id], queryFn: () => api<MessageContent>(`/messages/${id}/content`), retry: false, staleTime: Infinity, gcTime: 0 })
  if (content.isPending) return <RowsSkeleton rows={4} />
  if (content.isError) return <ErrorState error={content.error} />
  const c = content.data
  return (
    <div className="space-y-3 text-sm">
      <p className="font-medium break-words">{c.subject ?? 'No subject'}</p>
      {c.blocked_images > 0 && <p className="text-muted-foreground">{c.blocked_images} images are not shown, because loading them would tell the sender.</p>}
      {c.html !== null ? (
        <iframe title="Message content" sandbox="" srcDoc={c.html} className="h-80 w-full rounded border bg-white" />
      ) : <pre className="max-h-80 overflow-auto rounded border p-3 text-xs whitespace-pre-wrap" tabIndex={0}>{c.text ?? 'This message has no text.'}</pre>}
      {c.html !== null && c.text !== null && <details><summary className="cursor-pointer text-muted-foreground">Text version</summary><pre className="mt-2 max-h-60 overflow-auto rounded border p-3 text-xs whitespace-pre-wrap" tabIndex={0}>{c.text}</pre></details>}
      {c.truncated && <p className="text-warning">The message is long, so only its beginning is shown.</p>}
      {c.attachments.length > 0 && <div><h3 className="font-medium">Attachments</h3><ul>{c.attachments.map((a, i) => <li key={i} className="break-all">{a.name ?? 'Without a name'} <span className="text-muted-foreground">{a.content_type}, {formatBytes(a.size_bytes)}</span></li>)}</ul></div>}
      <details><summary className="cursor-pointer text-muted-foreground">Headers</summary><dl className="mt-2 max-h-60 space-y-1 overflow-auto text-xs">{c.headers.map((h, i) => <div key={i}><dt className="font-medium">{h.name}</dt><dd className="break-all text-muted-foreground">{h.value}</dd></div>)}</dl></details>
      <Button variant="outline" nativeButton={false} render={<a href={`/api/v1/messages/${id}/source`} download={`${id}.eml`} />}>Download the message</Button>
    </div>
  )
}

export function MessageActions({ message: m, account }: { message: Message; account: string | undefined }) {
  const [control, replay, resolve, reveal] = [useCan('queue.control'), useCan('message.replay'), useCan('message.resolve_unknown'), useCan('message.read_sensitive')]
  const order = (name: string) => () => api<Ordered>(`/messages/${m.id}/${name}`, { method: 'POST' })
  const isOver = m.finished_at !== null && !['delivered', 'provider_accepted'].includes(m.state)
  return (
    <>
      {resolve && m.state === 'unknown' && <ResolveDialog size="default" messageId={m.id} account={account ?? 'the provider'} />}
      {control && waiting.includes(m.state) && <ActionDialog size="default" trigger="Pause" title="Pause this message" confirm="Pause" description="It stays stored and is not sent until you resume it. It can still expire." run={order('pause')} done={outcome('Paused')} />}
      {control && m.state === 'paused' && <ActionDialog size="default" trigger="Resume" title="Resume this message" confirm="Resume" description="It goes back into the queue." run={order('resume')} done={() => 'Resumed'} />}
      {control && (waiting.includes(m.state) || m.state === 'paused') && <ActionDialog size="default" trigger="Cancel" about="this message" title="Cancel this message" confirm="Cancel the message" destructive description="Recipients who have not got it never will. An attempt that is running cannot be taken back." run={order('cancel')} done={outcome('Cancelled')} />}
      {replay && isOver && <ReplayDialog trigger="Send again" what={{ message_ids: [m.id] }} />}
      {reveal && (
        <Dialog>
          <DialogTrigger render={<Button variant="outline" />}>Show content</DialogTrigger>
          <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-2xl">
            <DialogHeader><DialogTitle>Message content</DialogTitle><DialogDescription>Opening it is recorded in the audit trail.</DialogDescription></DialogHeader>
            <Content id={m.id} />
          </DialogContent>
        </Dialog>
      )}
    </>
  )
}
