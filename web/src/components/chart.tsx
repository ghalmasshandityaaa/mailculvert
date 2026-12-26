import { useId } from 'react'
import { CartesianGrid, Line, LineChart, ReferenceArea, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { describeNote } from '@/lib/measures'
import type { MetricAnswer, MetricPoint } from '@/lib/types'

const colors = ['var(--chart-1)', 'var(--chart-2)', 'var(--chart-3)', 'var(--chart-4)', 'var(--chart-5)']
// Lines differ in their pattern too, so nobody has to tell them apart by color.
const dashes = ['', '7 3', '2 3', '10 3 2 3', '4 6']
const bands = [
  { note: 'gap', label: 'Events were lost' },
  { note: 'partial', label: 'Incomplete' },
  { note: 'missing', label: 'No numbers' },
  { note: 'too_few', label: 'Too few samples' },
]
const time = (iso: string) => new Date(iso).getTime()

/** Neighbouring points with the same note become one marked stretch. */
function stretches(answer: MetricAnswer) {
  const found: { note: string; from: number; to: number }[] = []
  answer.series[0]?.points.forEach((point, i) => {
    const notes = answer.series.map((s) => s.points[i]?.note)
    const note = notes.find((n) => n && n !== 'too_few') ?? (notes.every((n) => n === 'too_few') ? 'too_few' : null)
    if (!note) return
    const last = found.at(-1)
    if (last?.note === note && last.to === time(point.from)) last.to = time(point.to)
    else found.push({ note, from: time(point.from), to: time(point.to) })
  })
  return found
}

function Pattern({ note, id }: { note: string; id: string }) {
  return (
    <pattern id={id} width="6" height="6" patternUnits="userSpaceOnUse" patternTransform={note === 'gap' ? 'rotate(45)' : undefined}>
      {note === 'gap' && <><rect width="6" height="6" fill="var(--warning)" opacity="0.12" /><rect width="1.5" height="6" fill="var(--warning)" /></>}
      {note === 'partial' && <rect width="6" height="6" fill="var(--muted-foreground)" opacity="0.18" />}
      {note === 'missing' && <rect width="6" height="1" fill="var(--muted-foreground)" opacity="0.7" />}
      {note === 'too_few' && <circle cx="3" cy="3" r="1" fill="var(--muted-foreground)" />}
    </pattern>
  )
}

type Props = {
  answer: MetricAnswer
  label: string
  name: (key: string[]) => string
  format: (value: number) => string
  formatTime: (iso: string, options: Intl.DateTimeFormatOptions) => string
}

export default function SeriesChart({ answer, label, name, format, formatTime }: Props) {
  const id = useId()
  const points = answer.series[0]?.points ?? []
  // Twice as many lines would be hard to read; the table has both periods of every group.
  const earlier = answer.series.length === 1 ? answer.comparison?.series[0]?.points : undefined
  const marks = stretches(answer)
  const rows = points.map((point, i) => ({
    at: (time(point.from) + time(point.to)) / 2,
    earlier: earlier?.[i]?.value ?? null,
    ...Object.fromEntries(answer.series.map((s, n) => [`s${n}`, s.points[i]?.value ?? null])),
  }))
  const span = time(answer.to) - time(answer.from)
  const isDaily = points[0] !== undefined && time(points[0].to) - time(points[0].from) > 82_800_000
  const tickFormat: Intl.DateTimeFormatOptions = { ...(isDaily || span > 172_800_000 ? { day: 'numeric', month: 'short' } : {}), ...(isDaily ? {} : { hour: '2-digit', minute: '2-digit' }) }
  const every = Math.ceil(points.length / 6)
  const ticks = points.filter((_, i) => i % every === 0).map((p) => time(p.from))
  const said = (point: MetricPoint | undefined) => (point?.value == null ? `Not known. ${describeNote(point?.note ?? 'missing')}` : format(point.value))
  const alone = (key: string) => ({ cx, cy, index }: { cx?: number; cy?: number; index?: number }) => {
    const at = (i: number) => (rows[i] as Record<string, number | null> | undefined)?.[key] ?? null
    const i = index ?? 0
    // Without a neighbour there is no line, so the point itself has to be visible.
    const shown = cy != null && at(i) !== null && at(i - 1) === null && at(i + 1) === null
    return shown ? <circle key={i} cx={cx} cy={cy} r={2.5} fill="currentColor" /> : <g key={i} />
  }
  const lines = [
    ...(earlier ? [{ key: 'earlier', label: 'Earlier period', color: 'var(--muted-foreground)', dash: '3 4' }] : []),
    ...answer.series.map((s, i) => ({ key: `s${i}`, label: answer.group_by.length ? name(s.key) : label, color: colors[i % 5]!, dash: dashes[i % 5]! })),
  ]
  return (
    <figure aria-label={`${label} over time. The table below has the same numbers.`} className="min-w-0 px-2 pt-3 md:px-4 [&_.recharts-surface]:rounded-sm [&_.recharts-surface:focus-visible]:outline-2 [&_.recharts-surface:focus-visible]:outline-ring">
      <ResponsiveContainer width="100%" height={260}>
        <LineChart data={rows} title={`${label}. Move through it with the arrow keys.`} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
          <defs>{bands.map((band) => <Pattern key={band.note} note={band.note} id={`${id}${band.note}`} />)}</defs>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis dataKey="at" type="number" scale="time" domain={[time(answer.from), time(answer.to)]} ticks={ticks} tickFormatter={(at: number) => formatTime(new Date(at).toISOString(), tickFormat)} tick={{ fontSize: 12, fill: 'var(--muted-foreground)' }} stroke="var(--border)" minTickGap={16} />
          <YAxis width="auto" domain={[0, 'auto']} tickFormatter={format} tick={{ fontSize: 12, fill: 'var(--muted-foreground)' }} stroke="var(--border)" />
          {marks.map((mark) => <ReferenceArea key={mark.from} x1={mark.from} x2={mark.to} fill={`url(#${id}${mark.note})`} fillOpacity={1} ifOverflow="hidden" />)}
          <Tooltip isAnimationActive={false} cursor={{ stroke: 'var(--muted-foreground)' }} content={({ active, label: at }) => {
            const i = rows.findIndex((row) => row.at === at)
            const point = points[i]
            if (!active || !point) return null
            return (
              <div data-chart-tooltip className="max-w-64 rounded-md border bg-popover px-3 py-2 text-xs text-popover-foreground shadow-md">
                <p className="mb-1 font-medium">{formatTime(point.from, { dateStyle: 'medium', timeStyle: 'short' })}</p>
                {answer.series.map((s, n) => <p key={n}>{answer.group_by.length > 0 && `${name(s.key)}: `}<span className="tabular-nums">{said(s.points[i])}</span></p>)}
                {earlier && <p className="text-muted-foreground">Earlier: {said(earlier[i])}</p>}
              </div>
            )
          }} />
          {lines.map((line) => <Line key={line.key} dataKey={line.key} stroke={line.color} strokeDasharray={line.dash} strokeWidth={2} style={{ color: line.color }} dot={alone(line.key)} activeDot={{ r: 3 }} connectNulls={false} isAnimationActive={false} />)}
        </LineChart>
      </ResponsiveContainer>
      <figcaption>
        <ul className="flex flex-wrap gap-x-4 gap-y-1 px-2 pt-1 pb-3 text-xs text-muted-foreground">
          {lines.map((line) => <li key={line.key} className="flex min-w-0 items-center gap-1.5"><svg aria-hidden width="22" height="8" className="shrink-0"><line x1="0" x2="22" y1="4" y2="4" stroke={line.color} strokeWidth="2" strokeDasharray={line.dash} /></svg><span className="truncate">{line.label}</span></li>)}
          {bands.filter((band) => marks.some((mark) => mark.note === band.note)).map((band) => <li key={band.note} className="flex items-center gap-1.5"><svg aria-hidden width="18" height="12" className="shrink-0"><rect width="18" height="12" fill={`url(#${id}${band.note})`} /></svg>{band.label}</li>)}
        </ul>
      </figcaption>
    </figure>
  )
}
