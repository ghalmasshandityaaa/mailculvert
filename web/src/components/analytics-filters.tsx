import { useState, type FormEvent, type ReactNode } from 'react'
import { ChevronDown, SlidersHorizontal } from 'lucide-react'
import { ChoiceField } from '@/components/choice-field'
import { Field } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { DateField } from '@/components/date-field'
import { findMeasure, measureGroups, type Dimension } from '@/lib/measures'
import { ingresses, useAccounts, useNames } from '@/lib/names'
import { fromLocal, isZone, lengthOf, localZone, periods, steps, stepsFor, toLocal, untilThisHour, usualStep, type Search } from '@/lib/period'

const classes = ['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing']
const outcomes = ['accepted', 'partial', 'throttled', 'quota_exhausted', 'transient_rejection', 'permanent_rejection', 'pre_submission_failure', 'auth_failure', 'policy_denied', 'unknown']
const dimensions: { value: Dimension; label: string }[] = [
  { value: 'class', label: 'Class' }, { value: 'ingress', label: 'Input' }, { value: 'provider', label: 'Provider' },
  { value: 'account', label: 'Account' }, { value: 'outcome', label: 'Outcome' },
]
const comparisons = [['previous', 'The period before'], ['day_before', 'One day earlier'], ['week_before', 'One week earlier']]
const zones = [...new Set(['UTC', localZone, ...Intl.supportedValuesOf('timeZone')])]

type Props = { search: Search; change: (next: Search) => void; view: 'mail' | 'cost' }

export function AnalyticsFilters({ search, change, view }: Props) {
  const accounts = useAccounts()
  const name = useNames()
  const measure = findMeasure(search.measure)
  const zone = search.zone ?? localZone
  const clock = isZone(zone) ? zone : 'UTC'
  const isCustom = Boolean(search.from && search.to)
  const [expanded, setExpanded] = useState(isCustom)
  const length = lengthOf(search)
  const step = search.step ?? usualStep(length)
  const offered = stepsFor(length)
  // An address can hold what the menus do not offer. It is shown, so that it can be taken out.
  const has = (dimension: Dimension) => view === 'cost' ? dimension !== 'outcome' : measure.by.includes(dimension) || search[dimension] !== undefined
  const shown = dimensions.filter((d) => has(d.value) && (accounts !== undefined || (d.value !== 'account' && d.value !== 'provider')))
  const values: Record<Dimension, string[]> = {
    class: classes, ingress: Object.keys(ingresses), outcome: outcomes,
    account: accounts?.map((a) => a.id) ?? [], provider: [...new Set(accounts?.map((a) => a.provider))],
  }

  function setMeasure(value: string) {
    const { by } = findMeasure(value)
    const keep = (dimension?: string) => by.some((d) => d === dimension)
    change({
      measure: value, group: keep(search.group) ? search.group : undefined,
      ...Object.fromEntries(dimensions.filter((d) => !keep(d.value)).map((d) => [d.value, undefined])),
    })
  }
  function setPeriod(value: string) {
    if (value !== 'custom') {
      const fits = stepsFor(lengthOf({ period: value })).some((s) => s.value === search.step)
      return change({ period: value, from: undefined, to: undefined, step: fits ? search.step : undefined })
    }
    change({ ...untilThisHour(length), period: undefined, finished: undefined })
  }
  function setRange(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const read = (field: string) => new Date(fromLocal(Date.parse(`${form.get(field)}:00Z`), clock)).toISOString()
    change({ from: read('from'), to: read('to'), step: undefined })
  }
  const write = (iso = '') => (Number.isNaN(Date.parse(iso)) ? '' : new Date(toLocal(Date.parse(iso), clock)).toISOString().slice(0, 16))

  const select = (key: string, label: string, value: string, options: ReactNode, onChange = (next: string) => change({ [key]: next || undefined })) => (
    <Field id={`filter-${key}`} label={label}><ChoiceField id={`filter-${key}`} value={value} onValueChange={(selected) => onChange(selected)}>{options}</ChoiceField></Field>
  )
  const active = shown.filter((d) => search[d.value]).length
  const grid = 'filter-grid'
  return (
    <section aria-label="What to show" className="analysis-controls space-y-4">
      <Button variant="outline" aria-expanded={expanded} className="w-full sm:hidden" onClick={() => setExpanded(!expanded)}>
        <SlidersHorizontal aria-hidden />
        Filters{active > 0 && ` (${active} in use)`}
        <span className="ml-auto truncate text-muted-foreground">{isCustom ? 'From and to' : periods.find((p) => p.value === (search.period ?? '24h'))?.label}</span>
        <ChevronDown aria-hidden className={expanded ? 'rotate-180' : ''} />
      </Button>
      <div className={grid} data-view={view}>
        {view === 'mail' && <div className="min-w-0">{select('measure', 'Measure', measure.value, <>
          {!measureGroups.some((g) => g.measures.includes(measure)) && <option value={measure.value}>{measure.label}</option>}
          {measureGroups.map((group) => <optgroup key={group.name} label={group.name}>{group.measures.map((m) => <option key={m.value} value={m.value}>{m.label}</option>)}</optgroup>)}
        </>, setMeasure)}</div>}
        {select('period', 'Period', isCustom ? 'custom' : search.period ?? '24h', <>{periods.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}<option value="custom">From and to</option></>, setPeriod)}
        {view === 'mail' && select('step', 'One point for each', step, steps.filter((s) => offered.includes(s) || s.value === step).map((s) => <option key={s.value} value={s.value}>{s.label}</option>))}
        {view === 'mail' && select('compare', 'Compare with', search.compare ?? '', <><option value="">Nothing</option>{comparisons.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</>)}
        {view === 'mail' && select('group', 'Group by', search.group ?? '', <><option value="">Nothing</option>{shown.filter((d) => measure.by.includes(d.value)).map((d) => <option key={d.value} value={d.value}>{d.label}</option>)}</>)}
        {view === 'mail' && search.group && select('order', 'Show first', search.order ?? '', <><option value="">Highest values</option><option value="lowest">Lowest values</option></>)}
      </div>
      {isCustom && (
        <form key={`${search.from}${search.to}${clock}`} onSubmit={setRange} className="flex flex-wrap items-end gap-3">
          <Field id="filter-from" label="From"><DateField id="filter-from" name="from" type="datetime-local" required defaultValue={write(search.from)} /></Field>
          <Field id="filter-to" label="To"><DateField id="filter-to" name="to" type="datetime-local" required defaultValue={write(search.to)} /></Field>
          <Button type="submit" variant="outline">Show this time</Button>
        </form>
      )}
      {!isCustom && (
        <label className="flex w-fit items-center gap-2 text-sm">
          <Checkbox checked={search.finished === 'yes'} onCheckedChange={(on) => change({ finished: on ? 'yes' : undefined })} />
          Leave out the unfinished {steps.find((s) => s.value === step)?.label ?? 'step'}
        </label>
      )}
      <details open={active > 0 || undefined}>
        <summary className="w-fit cursor-pointer rounded-sm text-sm text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring">Filters and time zone{active > 0 && ` (${active} in use)`}</summary>
        <div className={`${grid} pt-3`}>
          {shown.map((d) => <div key={d.value}>{select(d.value, d.label, search[d.value] ?? '', <>
            <option value="">All</option>
            {[...new Set([...values[d.value], ...(search[d.value] ? [search[d.value]!] : [])])].map((v) => <option key={v} value={v}>{name(d.value, v)}</option>)}
          </>)}</div>)}
          {select('zone', 'Time zone', zone, [...new Set([...zones, zone])].map((z) => <option key={z} value={z}>{z.replaceAll('_', ' ')}</option>))}
        </div>
      </details>
    </section>
  )
}
