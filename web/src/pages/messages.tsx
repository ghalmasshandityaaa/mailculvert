import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { useVirtualizer } from '@tanstack/react-virtual'
import { FormDialog, FormField } from '@/components/change-dialog'
import { NativeSelect } from '@/components/native-select'
import { EmptyState, ErrorState, PageHeader, RowsSkeleton } from '@/components/page'
import { SavedFilters } from '@/components/saved-filters'
import { StateLabel } from '@/components/state'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api, query } from '@/lib/api'
import { saveFile } from '@/lib/download'
import { formatAge, formatDateTime, humanize, startOfDay } from '@/lib/format'
import { accountsQuery, useCan } from '@/lib/queries'
import { messageFilters, useScope, type MessageFilters } from '@/lib/scope'
import type { MessageSummary, Page } from '@/lib/types'

const route = getRouteApi('/messages')
const classes = ['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing']
const outcomes = ['accepted', 'partial', 'throttled', 'quota_exhausted', 'transient_rejection', 'permanent_rejection', 'pre_submission_failure', 'auth_failure', 'policy_denied', 'unknown']
const states = ['queued', 'sending', 'deferred', 'provider_accepted', 'delivered', 'partial', 'unknown', 'bounced', 'rejected', 'dead', 'expired']
const columns = 'grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 md:grid-cols-[11rem_minmax(0,1.4fr)_minmax(0,1fr)_7rem_8rem]'

export function Messages() {
  // Without the project and environment of the address, which the API knows by other names and refuses.
  const address = route.useSearch()
  const search: MessageFilters = Object.fromEntries(messageFilters.map((name) => [name, address[name]]))
  const navigate = route.useNavigate()
  const { projectId, environment } = useScope()
  // A complete address stays out of the browser's address bar and history.
  const [recipient, setRecipient] = useState<string>()
  const [more, setMore] = useState(false)
  const accounts = useQuery({ ...accountsQuery, enabled: useCan('provider.read') })
  const filters = { ...search, from: startOfDay(search.from), to: startOfDay(search.to, 1), recipient }
  const canExport = useCan('export.create')
  const scroller = useRef<HTMLDivElement>(null)

  const list = useInfiniteQuery({
    queryKey: ['messages', projectId, environment, filters],
    enabled: projectId !== undefined,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      api<Page<MessageSummary>>(`/messages${query({ project_id: projectId, environment, ...filters, cursor: pageParam, limit: 100 })}`, { signal }),
    getNextPageParam: (page) => page.next_cursor,
  })
  const rows = list.data?.pages.flatMap((page) => page.items) ?? []
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroller.current, estimateSize: () => 38, overscan: 12 })
  const last = virtual.getVirtualItems().at(-1)?.index ?? 0
  const { hasNextPage, isFetchingNextPage, fetchNextPage } = list
  useEffect(() => {
    if (last >= rows.length - 20 && hasNextPage && !isFetchingNextPage) void fetchNextPage()
  }, [last, rows.length, hasNextPage, isFetchingNextPage, fetchNextPage])

  function moveFocus(event: KeyboardEvent) {
    const step = event.key === 'ArrowDown' || event.key === 'j' ? 1 : event.key === 'ArrowUp' || event.key === 'k' ? -1 : 0
    const from = Number((event.target as HTMLElement).dataset.row)
    if (!step || Number.isNaN(from)) return
    event.preventDefault()
    const next = Math.min(rows.length - 1, Math.max(0, from + step))
    virtual.scrollToIndex(next)
    const focus = () => {
      const row = scroller.current?.querySelector<HTMLElement>(`[data-row="${next}"]`)
      row?.focus()
      return row
    }
    // Focus at once when the row exists, so that fast repeated keys are not lost.
    if (!focus()) requestAnimationFrame(focus)
  }

  const change = (next: MessageFilters) => {
    const all = { ...search, ...next }
    // The time of an attempt says nothing without an account or an outcome.
    if (!all.account_id && !all.outcome) all.attempt_from = all.attempt_to = undefined
    void navigate({ search: all })
  }
  const extra = messageFilters.slice(2).filter((name) => search[name]).length
  const attempts = [search.attempt_from && `since ${formatDateTime(search.attempt_from)}`, search.attempt_to && `before ${formatDateTime(search.attempt_to)}`].filter(Boolean).join(' and ')
  const filtered = Boolean(search.state ?? search.q ?? recipient) || extra > 0
  const clear = () => { setRecipient(undefined); void navigate({ search: {} }) }
  return (
    <div className="flex h-full flex-col">
      <PageHeader title="Messages" actions={canExport && projectId && (
        <FormDialog<Blob> size="default" trigger="Export" title="Export this list" confirm="Export" description="All messages that the filters find now, up to 10,000. Addresses are masked, and the content is not in the file."
          run={async (form) => {
            const format = String(form.get('format'))
            const file = await api<Blob>(`/messages/export${query({ project_id: projectId, environment, ...filters, format })}`, { blob: true })
            saveFile(`messages.${format}`, file)
            return file
          }} done={() => 'The file is saved'}>
          <FormField name="format" label="Format">{(c) => <NativeSelect {...c}><option value="csv">CSV, for a spreadsheet</option><option value="json">JSON</option></NativeSelect>}</FormField>
        </FormDialog>
      )} />
      <div className="space-y-2 border-b px-4 py-2 md:px-6">
        <form role="search" className="flex flex-wrap gap-2" onSubmit={(event) => {
          event.preventDefault()
          const q = String(new FormData(event.currentTarget).get('q')).trim()
          const isAddress = q.includes('@')
          setRecipient(isAddress ? q : undefined)
          change({ q: isAddress ? undefined : q || undefined })
        }}>
          <Input name="q" type="search" key={recipient ?? search.q} defaultValue={recipient ?? search.q} data-page-search aria-label="Search messages" placeholder="ID, or a complete recipient address" className="w-full sm:w-72" />
          <div className="w-40"><NativeSelect aria-label="State" value={search.state ?? ''} onChange={(event) => change({ state: event.target.value || undefined })}>
            <option value="">Any state</option>
            {states.map((state) => <option key={state} value={state}>{humanize(state)}</option>)}
          </NativeSelect></div>
          <Button type="button" variant="outline" aria-expanded={more || extra > 0} onClick={() => setMore(!more)}>More filters{extra > 0 && ` (${extra})`}</Button>
          {filtered && <Button type="button" variant="ghost" onClick={clear}>Clear filters</Button>}
          <SavedFilters filter={{ ...search, recipient }} apply={({ recipient: address, ...saved }) => { setRecipient(address); void navigate({ search: saved }) }} />
        </form>
        {(more || extra > 0) && (
          <div className="grid grid-cols-2 gap-2 md:flex md:flex-wrap">
            <NativeSelect aria-label="Class" value={search.class ?? ''} onChange={(e) => change({ class: e.target.value || undefined })}><option value="">Any class</option>{classes.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</NativeSelect>
            {accounts.data && <NativeSelect aria-label="Account" value={search.account_id ?? ''} onChange={(e) => change({ account_id: e.target.value || undefined })}><option value="">Any account</option>{accounts.data.items.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</NativeSelect>}
            <NativeSelect aria-label="Attempt outcome" value={search.outcome ?? ''} onChange={(e) => change({ outcome: e.target.value || undefined })}><option value="">Any attempt</option>{outcomes.map((o) => <option key={o} value={o}>{humanize(o)}</option>)}</NativeSelect>
            <Input key={search.domain} aria-label="Recipient domain" placeholder="Recipient domain" defaultValue={search.domain} className="md:w-44" onBlur={(e) => { if (e.target.value.trim() !== (search.domain ?? '')) change({ domain: e.target.value.trim() || undefined }) }} onKeyDown={(e) => { if (e.key === 'Enter') e.currentTarget.blur() }} />
            <label className="flex items-center gap-2 text-sm">From <Input type="date" value={search.from?.slice(0, 10) ?? ''} onChange={(e) => change({ from: e.target.value || undefined })} /></label>
            <label className="flex items-center gap-2 text-sm">To <Input type="date" value={search.to?.slice(0, 10) ?? ''} onChange={(e) => change({ to: e.target.value || undefined })} /></label>
          </div>
        )}
        {attempts && <p className="text-sm text-muted-foreground">Attempts {attempts}</p>}
      </div>
      {list.isPending ? (
        <RowsSkeleton />
      ) : list.isError ? (
        <ErrorState error={list.error} retry={() => void list.refetch()} />
      ) : rows.length === 0 ? (
        filtered ? (
          <EmptyState title="No messages match">Change or clear the filters to see more.</EmptyState>
        ) : (
          <EmptyState title="No messages yet" action={<Button nativeButton={false} render={<Link to="/setup" />}>Set up sending</Button>}>
            Messages submitted to this project and environment appear here as soon as they are stored.
          </EmptyState>
        )
      ) : (
        <div ref={scroller} role="table" aria-label="Messages" aria-rowcount={hasNextPage ? -1 : rows.length + 1} onKeyDown={moveFocus} className="min-h-0 flex-1 overflow-auto text-sm">
          <div role="row" aria-rowindex={1} className={`${columns} sticky top-0 z-10 hidden border-b bg-background px-6 py-1.5 text-xs text-muted-foreground md:grid`}>
            {['State', 'To', 'From', 'Class', 'Received'].map((name) => <span key={name} role="columnheader">{name}</span>)}
          </div>
          <div role="rowgroup" className="relative" style={{ height: virtual.getTotalSize() }}>
            {virtual.getVirtualItems().map((item) => {
              const row = rows[item.index]
              if (!row) return null
              return (
                <Link
                  key={row.id}
                  role="row"
                  aria-rowindex={item.index + 2}
                  data-row={item.index}
                  to="/messages/$messageId"
                  params={{ messageId: row.id }}
                  className={`${columns} absolute inset-x-0 items-center border-b px-4 hover:bg-muted focus-visible:bg-accent focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring md:px-6`}
                  style={{ height: item.size, transform: `translateY(${item.start}px)` }}
                >
                  <span role="cell" className="order-2 md:order-none"><StateLabel state={row.state} /></span>
                  <span role="cell" className="order-1 truncate md:order-none">
                    {row.recipients_preview[0]}
                    {row.recipient_count > 1 && <span className="text-muted-foreground"> and {row.recipient_count - 1} more</span>}
                  </span>
                  <span role="cell" className="hidden truncate text-muted-foreground md:block">{row.sender || 'Null sender'}</span>
                  <span role="cell" className="hidden truncate text-muted-foreground md:block">{humanize(row.class)}</span>
                  <time role="cell" dateTime={row.created_at} title={formatDateTime(row.created_at)} className="hidden text-muted-foreground tabular-nums md:block">{formatAge(row.created_at)}</time>
                </Link>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}
