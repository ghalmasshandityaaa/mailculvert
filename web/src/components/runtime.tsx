import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Cpu, HardDrive, Inbox, MemoryStick, Network, Send, type LucideIcon } from 'lucide-react'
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

const traffic: Record<string, LucideIcon> = { queue_depth: Inbox, workers_busy: Send, smtp_sessions: Network }
const hardware: Record<string, LucideIcon> = { cpu_cores: Cpu, memory_bytes: MemoryStick, disk_free_bytes: HardDrive }

const capacities: Record<string, string> = {
  cpu_cores: 'cpu_limit_cores', memory_bytes: 'memory_limit_bytes', memory_available_bytes: 'memory_limit_bytes',
  disk_free_bytes: 'disk_total_bytes', open_files: 'open_files_limit', workers_busy: 'workers', pool_connections_idle: 'pool_connections',
}

// Only the samples returned while this view is open. Gaps stay blank.
function Trace({ at, value }: { at: number; value: number | null }) {
  const [points, setPoints] = useState([{ at, value }])
  if (points.at(-1)?.at !== at) setPoints([...points.slice(-29), { at, value }])
  const start = points[0]!.at
  if (at <= start) return null
  const peak = Math.max(1, ...points.map((p) => p.value ?? 0))
  const path = points.map((p, i) => {
    if (p.value === null) return ''
    const move = points[i - 1]?.value == null || p.at - points[i - 1]!.at > 15_000
    return (move ? 'M' : 'L') + (p.at - start) / (at - start) * 120 + ' ' + (32 - p.value / peak * 29)
  }).join(' ')
  return (
    <svg aria-hidden className="trace" viewBox="0 0 120 36" preserveAspectRatio="none">
      <path d={path} stroke="currentColor" fill="none" strokeWidth="1.75" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
    </svg>
  )
}

function Load({ readings, at }: { readings: RuntimeReading[]; at: number }) {
  const sources = new Map<string, Map<string, RuntimeReading>>()
  for (const item of readings) {
    if (!sources.has(item.origin)) sources.set(item.origin, new Map())
    sources.get(item.origin)!.set(item.gauge, item)
  }
  function cell({ origin, gauge, value, reason }: RuntimeReading) {
    const name = labels[gauge] ?? humanize(gauge)
    const Icon = traffic[gauge] ?? hardware[gauge]
    const key = capacities[gauge]
    const limit = key && sources.get(origin)?.get(key)?.value
    return (
      <div role="row" key={gauge} className={traffic[gauge] ? 'traffic' : undefined}>
        <div role="rowheader">{Icon && <Icon aria-hidden size={16} />}{name}</div>
        <div role="cell">
          {traffic[gauge] && <Trace at={at} value={value} />}
          {value === null ? <span className="text-muted-foreground">Not known: {reason ?? 'no reason was given'}</span> : (
            <>
              <strong>{show(gauge, value)}</strong>
              {key && limit && limit > 0 ? (
                <div role="meter" aria-label={name} aria-valuenow={Math.min(value, limit)} aria-valuemin={0} aria-valuemax={limit} aria-valuetext={show(gauge, value) + ' / ' + show(key, limit)} className="mt-2 h-2 overflow-hidden rounded-sm bg-secondary">
                  <div className="meter h-full bg-chart-2" style={{ width: Math.min(100, value / limit * 100) + '%' }} />
                </div>
              ) : gauge === 'cpu_cores' && value <= 1 && <Core value={value} />}
            </>
          )}
        </div>
      </div>
    )
  }
  return (
    <div role="table" aria-label="Readings" className="runtime">
      {[...sources].map(([origin, items]) => (
        <section key={origin} role="rowgroup" aria-label={origins[origin] ?? humanize(origin)} className="panel">
          <div role="row"><div role="columnheader" aria-colspan={2} className="col-span-full"><h2>{origins[origin] ?? humanize(origin)}</h2></div></div>
          {Object.keys(traffic).map((gauge) => {
            const item = items.get(gauge)
            return item && cell(item)
          })}
          {[...items.values()].map((r) => !traffic[r.gauge] && cell(r))}
        </section>
      ))}
    </div>
  )
}

// CPU time is expressed in cores. One full core is a unit, not the machine's limit.
function Core({ value }: { value: number }) {
  return (
    <div aria-hidden className="core">
      <svg viewBox="0 0 200 12" preserveAspectRatio="none">
        <path d="M0 6H200" stroke="var(--secondary)" strokeWidth="12" strokeDasharray="8 2" />
        <path d="M0 6H200" stroke="var(--chart-2)" strokeWidth="12" strokeDasharray="8 2" style={{ clipPath: 'inset(0 ' + 100 * (1 - value) + '% 0 0)' }} />
      </svg>
      <div className="mt-1 flex justify-between text-xs text-muted-foreground"><span>0</span><span>1 core</span></div>
    </div>
  )
}

export function Runtime() {
  const runtime = useQuery({ queryKey: ['metrics', 'runtime'], refetchInterval: 10_000, queryFn: ({ signal }) => api<Page<RuntimeReading>>('/metrics/runtime', { signal }) })
  if (!runtime.data) return runtime.isError ? <ErrorState error={runtime.error} retry={() => void runtime.refetch()} /> : <RowsSkeleton />
  return (
    <>
      <StaleNotice query={runtime} />
      <p className="mb-5 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">What the gateway uses now, read every 10 seconds and not stored. Each value belongs to the gateway process, its container or the whole host.</p>
      <Load readings={runtime.data.items} at={runtime.dataUpdatedAt} />
    </>
  )
}
