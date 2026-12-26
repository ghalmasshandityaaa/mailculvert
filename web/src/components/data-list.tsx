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

type Layout = 'table' | 'cards' | 'stream'

type ListProps<T> = {
  label: string
  layout?: Layout
  columns: Column<T>[]
  rowKey: (row: T) => string
}

export function DataList<T>({ label, columns, rows, rowKey, layout = 'table' }: ListProps<T> & { rows: T[] }) {
  const template = { '--columns': columns.map((c) => c.width).join(' ') } as React.CSSProperties
  return (
    <div className="records" data-layout={layout}>
      <div role="table" aria-label={label} style={template}>
        <div role="row">
          {columns.map((c) => <span key={c.name} role="columnheader" className={c.align && 'text-right'}>{c.name}</span>)}
        </div>
        <div role="rowgroup">
          {rows.map((row) => (
            <div key={rowKey(row)} role="row">
              {columns.map((c, i) => (
                <div key={c.name} role="cell" className={c.align && 'text-right'}>
                  {i > 0 && <span aria-hidden>{c.name}</span>}
                  <div>{c.cell(row)}</div>
                </div>
              ))}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

type Props<T> = ListProps<T> & {
  query: UseInfiniteQueryResult<InfiniteData<Page<T>>>
  empty: { title: string; text: ReactNode; action?: ReactNode }
}

export function PagedList<T>({ query, empty, ...list }: Props<T>) {
  if (query.isPending) return <RowsSkeleton />
  // After a refresh that failed, the rows from before stay, unless access was taken away.
  if (query.isLoadingError || (query.error instanceof ApiError && query.error.status === 403)) return <ErrorState error={query.error} retry={() => void query.refetch()} />
  const rows = query.data.pages.flatMap((page) => page.items)
  if (rows.length === 0) return <EmptyState title={empty.title} action={empty.action}>{empty.text}</EmptyState>
  return (
    <>
      <StaleNotice query={query} />
      <DataList {...list} rows={rows} />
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
