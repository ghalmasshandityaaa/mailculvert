import { lazy, Suspense, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import { DataList, type Column } from '@/components/data-list'
import { MetricsError } from '@/components/metrics-error'
import { EmptyState, RowsSkeleton, StaleNotice } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { api, query } from '@/lib/api'
import { describeNote, findMeasure, formatChange, formatMetric, isCount, unitName } from '@/lib/measures'
import { useNames } from '@/lib/names'
import { formatIn } from '@/lib/period'
import { useCan } from '@/lib/queries'
import type { MetricAnomaly, MetricAnswer, MetricPoint } from '@/lib/types'

const SeriesChart = lazy(() => import('@/components/chart'))
/** As many as there are chart colors. */
const SERIES = 5
const ROWS = 24

type Filter = Record<string, string | undefined>
type Props = {
  measure: string
  step: string
  filter: Filter
  range: { key: string; get: () => { from: string; to?: string }; isRelative: boolean }
  group?: string
  compare?: string
  lowest: boolean
  /** Shown where a change is missing only because the current step is not over. */
  finish?: () => void
}
type Series = MetricAnswer['series'][number]

function Anomaly({ unit, measure, filter, range }: { unit: string } & Pick<Props, 'measure' | 'filter' | 'range'>) {
  const anomaly = useQuery({
    queryKey: ['metrics', 'anomaly', measure, filter, range.key],
    refetchInterval: range.isRelative && 300_000,
    queryFn: ({ signal }) => {
      const { to } = range.get()
      // The latest hour that is over. Counting is some seconds behind, so a minute is left for it.
      const moment = to ? Date.parse(to) - 1 : Date.now() - 3_660_000
      return api<MetricAnomaly>(`/metrics/anomaly${query({ measure, ...filter, to: new Date(moment).toISOString() })}`, { signal })
    },
  })
  if (!anomaly.data) return anomaly.isError ? <p>Whether the last hour is unusual could not be found out.</p> : null
  const { from, to, verdict, value, usual, weeks } = anomaly.data
  const zone = filter.time_zone ?? 'UTC'
  const hour = `${formatIn(from, { dateStyle: 'medium', timeStyle: 'short' }, zone)} to ${formatIn(to, { timeStyle: 'short' }, zone)}`
  const number = (n: number | null) => (n === null ? 'not known' : n.toLocaleString())
  if (verdict === 'incomplete') return <p>The hour from {hour} cannot be compared with earlier weeks, because its numbers are not complete.</p>
  if (verdict === 'not_enough_history') return <p>The hour from {hour} had {number(value)} {unit}. There is too little history to say whether that is usual: {weeks} of the 8 weeks before have complete numbers for this hour, and 4 are needed.</p>
  const words = verdict === 'high' ? 'unusually high' : verdict === 'low' ? 'unusually low' : 'usual'
  return <p className={verdict === 'usual' ? undefined : 'font-medium text-warning'}>The hour from {hour} had {number(value)} {unit}, which is {words}. The middle value for this hour of the week is {number(usual)}, from {weeks} earlier weeks.</p>
}

function Notices({ answer, isGrouped, time }: { answer: MetricAnswer; isGrouped: boolean; time: (iso: string) => string }) {
  const { gaps, complete_from, reporting, omitted_series, folded, comparison } = answer
  const points = answer.series.flatMap((s) => s.points)
  const few = points.filter((p) => p.note === 'too_few').length
  const notices: ReactNode[] = [
    ...gaps.slice(0, 3).map((gap) => <>Events were lost between {time(gap.from)} and {time(gap.to)}{gap.events !== null && `, at most ${gap.events.toLocaleString()}`}. The numbers of this time are not complete.</>),
    gaps.length > 3 && <>Events were lost at {gaps.length - 3} more times in this period.</>,
    (comparison?.gaps.length ?? 0) > 0 && <>Events were also lost in the earlier period, so its numbers are not complete.</>,
    complete_from !== null && Date.parse(complete_from) > Date.parse(answer.from) && <>There are no numbers before {time(complete_from)} for this view. Longer steps are kept for longer.</>,
    few > 0 && <>No value is given for {few.toLocaleString()} of {points.length.toLocaleString()} points, because they have too few samples.</>,
    reporting !== null && reporting.silent_accounts > 0 && <>{reporting.silent_accounts.toLocaleString()} of {reporting.accounts.toLocaleString()} accounts did not report deliveries. {reporting.silent_recipients.toLocaleString()} of {reporting.recipients.toLocaleString()} recipients went through them and are not in this rate.</>,
    omitted_series > 0 && <>{omitted_series.toLocaleString()} more {omitted_series === 1 ? 'group is' : 'groups are'} not shown. The total includes {omitted_series === 1 ? 'it' : 'them'}, and so does an export.</>,
    folded && <>There were too many different values to count each one by itself, so some mail of this period is counted under “Other”. The total is right.</>,
    isGrouped && comparison !== null && answer.series.length > 1 && <>The chart shows only the current period. The tables have the earlier one too.</>,
  ].filter(Boolean)
  if (notices.length === 0) return null
  return <div role="status" className="chart-notes">{notices.map((notice, i) => <p key={i}>{notice}</p>)}</div>
}

function Value({ point, unit }: { point: MetricPoint | undefined; unit: string }) {
  if (point?.value == null) return <span className="text-muted-foreground">Not known</span>
  return <span className="tabular-nums">{formatMetric(point.value, unit)}</span>
}

/** Why there is no change, from the notes that withhold it. */
function Change({ series, before }: { series: Series; before: Series | undefined }) {
  if (series.change !== null) return formatChange(series.change)
  const [now, then] = [series.total.note, before?.total.note]
  const why = now ? describeNote(now) : then ? `Earlier period: ${describeNote(then).toLowerCase()}` : 'The earlier value is zero'
  return <span className="text-muted-foreground">Not given. {why}</span>
}

function Answer({ answer, props }: { answer: MetricAnswer; props: Props }) {
  const [shown, setShown] = useState(ROWS)
  const canExport = useCan('export.create')
  const name = useNames()
  const { label, hint } = findMeasure(answer.measure)
  const { unit, comparison, time_zone: zone } = answer
  const isGrouped = answer.group_by.length > 0
  const seriesName = (key: string[]) => key.map((value, i) => name(answer.group_by[i] ?? '', value)).join(', ')
  const time = (iso: string) => formatIn(iso, { dateStyle: 'medium', timeStyle: 'short' }, zone)
  const suffix = unitName(unit)
  const heading = suffix ? `Value (${suffix})` : 'Value'

  const totals = answer.series.map((series, i) => ({ series, before: comparison?.series[i] }))
  type Total = (typeof totals)[number]
  const note = (point: MetricPoint) => (point.note ? describeNote(point.note) : 'Complete')
  const totalColumns: Column<Total>[] = [
    { name: isGrouped ? 'Group' : 'Whole period', width: 'minmax(0,1.2fr)', cell: ({ series }) => <span className="font-medium">{isGrouped ? seriesName(series.key) : label}</span> },
    { name: heading, width: 'minmax(0,1fr)', align: 'end', cell: ({ series }) => <Value point={series.total} unit={unit} /> },
    ...(isCount(unit) ? [] : [{ name: 'Samples', width: '7rem', align: 'end' as const, cell: ({ series }: Total) => <span className="tabular-nums">{series.total.sample.toLocaleString()}</span> }]),
    ...(comparison ? [
      { name: 'Earlier', width: '8rem', align: 'end' as const, cell: ({ before }: Total) => <Value point={before?.total} unit={unit} /> },
      { name: 'Change', width: 'minmax(0,1.4fr)', cell: ({ series, before }: Total) => <Change series={series} before={before} /> },
    ] : []),
    { name: 'State', width: 'minmax(0,1.4fr)', cell: ({ series }) => <span className="text-muted-foreground">{note(series.total)}</span> },
  ]

  const rows = answer.series.flatMap((series, s) => series.points.map((point, i) => ({ id: `${s} ${i}`, i, series, point, before: comparison?.series[s]?.points[i] })))
    .sort((a, b) => b.i - a.i)
  type Row = (typeof rows)[number]
  const columns: Column<Row>[] = [
    { name: 'From', width: '12rem', cell: ({ point }) => <time dateTime={point.from}>{time(point.from)}</time> },
    ...(isGrouped ? [{ name: 'Group', width: 'minmax(0,1fr)', cell: ({ series }: Row) => seriesName(series.key) }] : []),
    { name: heading, width: 'minmax(0,1fr)', align: 'end', cell: ({ point }) => <Value point={point} unit={unit} /> },
    ...(isCount(unit) ? [] : [{ name: 'Samples', width: '7rem', align: 'end' as const, cell: ({ point }: Row) => <span className="tabular-nums">{point.sample.toLocaleString()}</span> }]),
    ...(comparison ? [{ name: 'Earlier', width: '8rem', align: 'end' as const, cell: ({ before }: Row) => <Value point={before} unit={unit} /> }] : []),
    { name: 'State', width: 'minmax(0,1.6fr)', cell: ({ point }) => <span className="text-muted-foreground">{note(point)}</span> },
  ]
  // The times of the answer and not of the address: the file then has the numbers that are on the screen.
  const file = (format: string) => `/api/v1/metrics/export${query({ measure: answer.measure, ...props.filter, from: answer.from, to: answer.to, step: props.step, group_by: props.group, format })}`
  const isUnfinished = comparison !== null && props.finish && answer.series.some((s) => s.change === null && s.total.note === 'partial')

  const empty = answer.series.length === 0 || (answer.total.note === 'missing' && answer.total.value === null)
  return (
    <>
      <section className="panel trend">
      <div className="trend-summary">
        <div className="min-w-0 text-sm">
          <h2 className="font-semibold">{label}</h2>
          {answer.total.value !== null && <div className="my-1 flex flex-wrap items-baseline gap-2 text-4xl font-medium tracking-[-.05em]"><Value point={answer.total} unit={unit} />{suffix && <span className="text-sm font-medium tracking-normal text-muted-foreground">{suffix}</span>}{answer.total.note && <span className="text-sm font-medium tracking-normal text-warning">{describeNote(answer.total.note)}</span>}</div>}
        </div>
        {canExport && (
          <div className="exports">
            {['csv', 'json'].map((format) => <Button key={format} variant="outline" size="sm" nativeButton={false} render={<a href={file(format)} download={`metrics.${format}`} />}><Download aria-hidden /> Export {format.toUpperCase()}</Button>)}
          </div>
        )}
      </div>
      {!empty && (
        <Suspense fallback={<div className="p-4 md:px-6"><Skeleton className="h-64 w-full" /></div>}>
          <SeriesChart answer={answer} label={label} name={seriesName} format={(value) => formatMetric(value, unit)} formatTime={(iso, options) => formatIn(iso, options, zone)} />
        </Suspense>
      )}
      <div className="space-y-1.5 border-t bg-muted/40 px-4 py-4 text-[13px] leading-relaxed md:px-6">
        {hint && <p>{hint}</p>}
        <p className="text-muted-foreground">
          {time(answer.from)} to {time(answer.to)}, {zone.replaceAll('_', ' ')} time. {answer.complete_to ? `Counted up to ${formatIn(answer.complete_to, { dateStyle: 'medium', timeStyle: 'medium' }, zone)}.` : 'Nothing is counted yet.'}
        </p>
        {isCount(unit) && <Anomaly unit={unit} measure={props.measure} filter={props.filter} range={props.range} />}
      </div>
      </section>
      {empty ? (
        <EmptyState title="No numbers for this view">{answer.total.note === 'missing' ? 'Nothing was counted yet, or the numbers of this time are not kept any more. Try a longer step or a later period.' : 'No mail in this period fits these filters.'}</EmptyState>
      ) : (
        <>
          <Notices answer={answer} isGrouped={isGrouped} time={time} />
          <h3 className="mt-6 mb-3 text-[15px]">Total</h3>
          <DataList label="Total" columns={totalColumns} rows={totals} rowKey={({ series }) => series.key.join(' ')} />
          {isGrouped && <p className="border-b px-4 py-2 text-sm md:px-6">All groups together: <span className="font-medium"><Value point={answer.total} unit={unit} />{answer.total.value !== null && suffix && ` ${suffix}`}</span>{answer.total.note && `. ${describeNote(answer.total.note)}`}</p>}
          {isUnfinished && <p className="flex flex-wrap items-center gap-2 px-4 py-2 text-sm md:px-6">A change is given only between complete periods. <Button variant="outline" size="sm" onClick={props.finish}>Leave out the unfinished step</Button></p>}
          <h3 className="mt-6 mb-3 text-[15px]">Every point</h3>
          <DataList label="Every point" columns={columns} rows={rows.slice(0, shown)} rowKey={(row) => row.id} />
          {rows.length > shown && <div className="p-4 text-center"><Button variant="outline" onClick={() => setShown(shown + 100)}>Show more of {rows.length.toLocaleString()}</Button></div>}
        </>
      )}
    </>
  )
}

export function Trend(props: Props) {
  const { measure, step, filter, range, group, compare, lowest } = props
  const metrics = useQuery({
    queryKey: ['metrics', 'series', measure, step, filter, range.key, group, compare, lowest],
    refetchInterval: range.isRelative && 60_000,
    queryFn: ({ signal }) => api<MetricAnswer>(`/metrics${query({ measure, ...filter, ...range.get(), step, group_by: group, compare, top: SERIES, lowest: lowest ? 'true' : undefined })}`, { signal }),
  })
  if (!metrics.data) return metrics.isError ? <MetricsError error={metrics.error} retry={() => void metrics.refetch()} /> : <RowsSkeleton />
  return <><StaleNotice query={metrics} /><Answer answer={metrics.data} props={props} /></>
}
