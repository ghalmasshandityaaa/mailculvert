import type { ReactNode } from 'react'
import type { InfiniteData, UseInfiniteQueryResult } from '@tanstack/react-query'
import { EmptyState, ErrorState, RowsSkeleton, StaleNotice } from '@/components/page'
import { Button } from '@/components/ui/button'
import { ApiError } from '@/lib/api'
import type { Page } from '@/lib/types'

export type Column<T> = {
  name: string
  /** A CSS grid track, used when the list is shown as a table. */
  width: string
  cell: (row: T) => ReactNode
  align?: 'end'
}

/** A table where there is room for one. In a narrow space each row becomes a labelled block, so nothing is cut off. */
export function DataList<T>({ label, columns, rows, rowKey }: { label: string; columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string }) {
  const template = { '--columns': columns.map((c) => c.width).join(' ') } as React.CSSProperties
  return (
    <div className="@container">
    <div role="table" aria-label={label} className="text-sm" style={template}>
      <div role="row" className="hidden gap-x-4 border-b px-6 py-1.5 text-xs text-muted-foreground @4xl:grid @4xl:grid-cols-(--columns)">
        {columns.map((c) => <span key={c.name} role="columnheader" className={c.align && 'text-right'}>{c.name}</span>)}
      </div>
      <div role="rowgroup">
        {rows.map((row) => (
          <div key={rowKey(row)} role="row" className="grid items-center gap-x-4 gap-y-1 border-b px-4 py-2.5 md:px-6 @4xl:grid-cols-(--columns) @4xl:py-2">
            {columns.map((c, i) => (
              <div key={c.name} role="cell" className={`flex min-w-0 gap-2 @max-4xl:has-[>div:empty]:hidden @4xl:block ${c.align ? '@4xl:text-right' : ''}`}>
                {i > 0 && <span aria-hidden className="w-28 shrink-0 text-muted-foreground @4xl:hidden">{c.name}</span>}
                <div className="min-w-0 flex-1 break-words">{c.cell(row)}</div>
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
    </div>
  )
}

type Props<T> = {
  query: UseInfiniteQueryResult<InfiniteData<Page<T>>>
  label: string
  columns: Column<T>[]
  rowKey: (row: T) => string
  empty: { title: string; text: ReactNode; action?: ReactNode }
}

export function PagedList<T>({ query, label, columns, rowKey, empty }: Props<T>) {
  if (query.isPending) return <RowsSkeleton />
  // After a refresh that failed, the rows from before stay, unless access was taken away.
  if (query.isLoadingError || (query.error instanceof ApiError && query.error.status === 403)) return <ErrorState error={query.error} retry={() => void query.refetch()} />
  const rows = query.data.pages.flatMap((page) => page.items)
  if (rows.length === 0) return <EmptyState title={empty.title} action={empty.action}>{empty.text}</EmptyState>
  return (
    <>
      <StaleNotice query={query} />
      <DataList label={label} columns={columns} rows={rows} rowKey={rowKey} />
      {query.hasNextPage && (
        <div className="p-4 text-center">
          <Button variant="outline" disabled={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>
            {query.isFetchingNextPage ? 'Loading' : 'Show more'}
          </Button>
        </div>
      )}
    </>
  )
}
