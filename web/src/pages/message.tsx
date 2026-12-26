import type { ReactNode } from 'react'
import { useQueries, useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { MessageActions } from '@/components/message-actions'
import { ErrorState, PageHeader, RowsSkeleton } from '@/components/page'
import { StateLabel } from '@/components/state'
import { api } from '@/lib/api'
import { formatBytes, formatClock, formatDateTime, formatDuration, humanize } from '@/lib/format'
import { accountsQuery } from '@/lib/queries'
import type { Attempt, Message, Page, TimelineEvent } from '@/lib/types'

const route = getRouteApi('/messages/$messageId')

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-b px-4 py-4 last:border-0 md:px-6">
      <h2 className="mb-2 text-sm font-semibold">{title}</h2>
      {children}
    </section>
  )
}

function Reply({ code, enhanced }: { code: number | null; enhanced: string | null }) {
  if (code === null) return null
  return <code className="text-xs text-muted-foreground">{code}{enhanced && ` ${enhanced}`}</code>
}

function AttemptRow({ attempt, names }: { attempt: Attempt; names: Map<string, string> }) {
  const { decision } = attempt
  const name = (id: string) => names.get(id) ?? id
  const took = attempt.finished_at ? new Date(attempt.finished_at).getTime() - new Date(attempt.started_at).getTime() : null
  return (
    <li className="py-3 first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
        <span className="font-medium">{attempt.ordinal}. {attempt.account_name}</span>
        <StateLabel state={attempt.outcome ?? 'sending'} />
        <Reply code={attempt.smtp_code} enhanced={attempt.enhanced_code} />
        {took !== null && <span className="text-xs text-muted-foreground tabular-nums">{formatDuration(took)}</span>}
      </div>
      {attempt.error && <p className="mt-1 text-sm break-words text-destructive">{attempt.error}</p>}
      <details className="mt-1.5 text-sm">
        <summary className="cursor-pointer text-muted-foreground hover:text-foreground">Why this account</summary>
        <dl className="mt-2 grid grid-cols-[8rem_minmax(0,1fr)] gap-x-3 gap-y-1.5">
          <dt className="text-muted-foreground">Selected by</dt><dd>{humanize(decision.strategy)}</dd>
          <dt className="text-muted-foreground">Policy version</dt><dd>{attempt.policy_version}</dd>
          <dt className="text-muted-foreground">Next if it fails</dt><dd>{decision.fallback.map(name).join(', ') || 'No other account'}</dd>
          <dt className="text-muted-foreground">Not eligible</dt>
          <dd>{decision.excluded.length === 0 ? 'None' : decision.excluded.map((e) => <div key={e.account_id}>{name(e.account_id)}: {humanize(e.reason).toLowerCase()}</div>)}</dd>
          {attempt.upstream_id && <><dt className="text-muted-foreground">Upstream ID</dt><dd className="font-mono text-xs break-all">{attempt.upstream_id}</dd></>}
        </dl>
      </details>
    </li>
  )
}

export function MessageDetail() {
  const { messageId } = route.useParams()
  const [message, timeline, attempts] = useQueries({
    queries: [
      { queryKey: ['messages', messageId], queryFn: () => api<Message>(`/messages/${messageId}`) },
      { queryKey: ['messages', messageId, 'timeline'], queryFn: () => api<Page<TimelineEvent>>(`/messages/${messageId}/timeline`) },
      { queryKey: ['messages', messageId, 'attempts'], queryFn: () => api<Page<Attempt>>(`/messages/${messageId}/attempts`) },
    ],
  })
  const accounts = useQuery(accountsQuery)
  const names = new Map(accounts.data?.items.map((a) => [a.id, a.name]))

  if (message.isPending) return <RowsSkeleton />
  if (message.isError) return <ErrorState error={message.error} retry={() => void message.refetch()} />
  const m = message.data
  return (
    <>
      <PageHeader
        title={<>{m.recipients[0]?.address}{m.recipient_count > 1 && ` and ${m.recipient_count - 1} more`}</>}
        description={<span className="flex flex-wrap items-center gap-x-3"><StateLabel state={m.state} /><span>from {m.sender || 'the null sender'}</span></span>}
        actions={<MessageActions message={m} account={attempts.data?.items.findLast((a) => a.outcome === 'unknown')?.account_name} />}
      />
      <div className="lg:grid lg:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="lg:border-r">
          {m.state === 'unknown' && (
            <p className="border-b bg-warning/10 px-4 py-3 text-sm md:px-6">
              The connection failed after the message was handed over, so the provider may have accepted it. It is held because sending it again could create a duplicate.
            </p>
          )}
          <Section title="Timeline">
            {timeline.isPending ? <RowsSkeleton rows={4} /> : timeline.isError ? <ErrorState error={timeline.error} retry={() => void timeline.refetch()} /> : (
              <ol className="text-sm">
                {timeline.data.items.map((event) => (
                  <li key={event.id} className="relative ml-1 border-l pb-3 pl-4 last:border-transparent last:pb-0">
                    <span aria-hidden className="absolute top-1.5 -left-[3.5px] size-1.5 rounded-full bg-muted-foreground" />
                    <div className="flex items-baseline justify-between gap-3">
                      <span className="min-w-0 break-words">{event.summary}</span>
                      <time dateTime={event.at} title={formatDateTime(event.at)} className="shrink-0 text-xs text-muted-foreground tabular-nums">{formatClock(event.at)}</time>
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </Section>
          <Section title="Delivery attempts">
            {attempts.isPending ? <RowsSkeleton rows={2} /> : attempts.isError ? <ErrorState error={attempts.error} retry={() => void attempts.refetch()} /> : attempts.data.items.length === 0 ? (
              <p className="text-sm text-muted-foreground">Nothing has been sent to a provider yet.</p>
            ) : (
              <ol className="divide-y">{attempts.data.items.map((a) => <AttemptRow key={a.id} attempt={a} names={names} />)}</ol>
            )}
          </Section>
        </div>
        <div>
          <Section title={m.recipient_count === 1 ? 'Recipient' : `Recipients (${m.recipient_count})`}>
            <ul className="max-h-96 space-y-2.5 overflow-auto text-sm">
              {m.recipients.map((r) => (
                <li key={r.id}>
                  <div className="break-all">{r.address}</div>
                  <div className="flex flex-wrap items-center gap-x-2"><StateLabel state={r.state} /><Reply code={r.smtp_code} enhanced={r.enhanced_code} /></div>
                  {r.reason && <div className="text-xs text-muted-foreground">{humanize(r.reason)}</div>}
                </li>
              ))}
            </ul>
          </Section>
          <Section title="Details">
            <dl className="grid grid-cols-[6rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-sm">
              <dt className="text-muted-foreground">Received</dt><dd>{formatDateTime(m.created_at)}</dd>
              <dt className="text-muted-foreground">Expires</dt><dd>{formatDateTime(m.expires_at)}</dd>
              <dt className="text-muted-foreground">Input</dt><dd>{humanize(m.ingress)}</dd>
              <dt className="text-muted-foreground">Class</dt><dd>{humanize(m.class)}</dd>
              <dt className="text-muted-foreground">Size</dt><dd>{formatBytes(m.size_bytes)}</dd>
              <dt className="text-muted-foreground">Message ID</dt><dd className="font-mono text-xs break-all">{m.id}</dd>
              <dt className="text-muted-foreground">Request ID</dt><dd className="font-mono text-xs break-all">{m.request_id}</dd>
              {m.parent_message_id && <><dt className="text-muted-foreground">Replay of</dt><dd><Link to="/messages/$messageId" params={{ messageId: m.parent_message_id }} className="font-mono text-xs break-all text-primary underline underline-offset-2">{m.parent_message_id}</Link></dd></>}
            </dl>
          </Section>
        </div>
      </div>
    </>
  )
}
