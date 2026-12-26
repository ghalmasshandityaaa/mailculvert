import { useQuery } from '@tanstack/react-query'
import { DataList } from '@/components/data-list'
import { ErrorState, RowsSkeleton, StaleNotice } from '@/components/page'
import { api } from '@/lib/api'
import { formatBytes, formatDuration, humanize } from '@/lib/format'
import type { Page, RuntimeReading } from '@/lib/types'

const labels: Record<string, string> = {
  cpu_seconds: 'CPU time used', cpu_cores: 'CPU cores busy since the last reading', cpu_limit_cores: 'CPU limit in cores',
  memory_bytes: 'Memory used', memory_limit_bytes: 'Memory in total', memory_available_bytes: 'Memory available',
  open_files_limit: 'Most open files allowed', data_bytes: 'Files in the data directory',
  disk_total_bytes: 'Disk of the data directory, size', disk_free_bytes: 'Disk of the data directory, free',
  network_received_bytes: 'Network received', network_sent_bytes: 'Network sent', uptime_seconds: 'Running for',
  pool_connections: 'Database connections open', pool_connections_idle: 'Database connections idle',
  workers_busy: 'Delivery workers busy', workers: 'Delivery workers', queue_depth: 'Messages in the queue',
}
const origins: Record<string, string> = { process: 'Gateway process', container: 'Container', host: 'Host' }

function show(gauge: string, value: number): string {
  if (gauge.endsWith('_bytes')) return formatBytes(value)
  if (gauge.endsWith('_seconds')) return formatDuration(value * 1000)
  return value.toLocaleString(undefined, { maximumFractionDigits: 2 })
}

export function Runtime() {
  const runtime = useQuery({ queryKey: ['metrics', 'runtime'], refetchInterval: 10_000, queryFn: ({ signal }) => api<Page<RuntimeReading>>('/metrics/runtime', { signal }) })
  if (!runtime.data) return runtime.isError ? <ErrorState error={runtime.error} retry={() => void runtime.refetch()} /> : <RowsSkeleton />
  return (
    <>
      <StaleNotice query={runtime} />
      <p className="max-w-3xl px-4 py-3 text-sm text-muted-foreground md:px-6">What the gateway uses now, read every 10 seconds and not stored. Each value belongs to the gateway process, its container or the whole host.</p>
      <DataList label="Readings" rows={runtime.data.items} rowKey={(r) => r.gauge + r.origin} columns={[
        { name: 'Reading', width: 'minmax(0,1.5fr)', cell: (r) => <span className="font-medium">{labels[r.gauge] ?? humanize(r.gauge)}</span> },
        { name: 'Belongs to', width: '10rem', cell: (r) => origins[r.origin] ?? humanize(r.origin) },
        { name: 'Value', width: 'minmax(0,1.5fr)', cell: (r) => (r.value === null ? <span className="text-muted-foreground">Not known: {r.reason ?? 'no reason was given'}</span> : <span className="tabular-nums">{show(r.gauge, r.value)}</span>) },
      ]} />
    </>
  )
}
