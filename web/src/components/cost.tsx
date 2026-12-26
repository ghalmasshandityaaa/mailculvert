import { useQuery } from '@tanstack/react-query'
import { DataList } from '@/components/data-list'
import { MetricsError } from '@/components/metrics-error'
import { ChoiceField } from '@/components/choice-field'
import { Field, RowsSkeleton, StaleNotice } from '@/components/page'
import { api, query } from '@/lib/api'
import { formatMoney, humanize } from '@/lib/format'
import { useAccounts, useNames } from '@/lib/names'
import { formatIn } from '@/lib/period'
import type { CostEstimate } from '@/lib/types'

const doubts: Record<string, string> = {
  unpriced: 'Some mail went through accounts without a price that you can see. It is not in the sum.',
  incomplete_data: 'The period is not over, not completely counted, or events were lost.',
  price_changed: 'A price is newer than the start of the period, or its age is not known. Today’s price is used for all of it.',
  price_list: 'A price comes from a price list and was not entered by a person.',
  unknown_outcomes: 'For some attempts nobody knows whether the provider took the mail. They count as charged.',
}

type Props = {
  filter: Record<string, string | undefined>
  range: { key: string; get: () => { from: string; to?: string }; isRelative: boolean }
  reference?: string
  setReference: (id: string | undefined) => void
}

export function Cost({ filter, range, reference, setReference }: Props) {
  const accounts = useAccounts()
  const name = useNames()
  const cost = useQuery({
    queryKey: ['metrics', 'cost', filter, range.key, reference],
    refetchInterval: range.isRelative && 60_000,
    queryFn: ({ signal }) => api<CostEstimate>(`/metrics/cost${query({ ...filter, ...range.get(), reference_account_id: reference })}`, { signal }),
  })
  if (!cost.data) return cost.isError ? <MetricsError error={cost.error} retry={() => void cost.refetch()} /> : <RowsSkeleton />
  const { data } = cost
  const priced = accounts?.filter((a) => a.cost !== null || a.id === reference) ?? []
  const { saving } = data
  const zone = filter.time_zone ?? 'UTC'
  const time = (iso: string) => formatIn(iso, { dateStyle: 'medium', timeStyle: 'short' }, zone)
  const other = reference && name('account', reference)
  const attempts = data.accounts.reduce((sum, a) => sum + a.attempts, 0)
  return (
    <>
      <StaleNotice query={cost} />
      <section aria-label="Estimated cost" className="panel mb-4 grid gap-5 p-5 text-[13px] md:grid-cols-[1.2fr_1fr] md:p-6">
        <div>
          <h2 className="font-semibold">Estimated cost</h2>
          <p className="mt-2 leading-relaxed text-muted-foreground">{time(data.from)} to {time(data.to)}, {zone.replaceAll('_', ' ')} time. An estimate from the prices of the accounts, never an invoice. Free allowances and volume discounts are not considered.</p>
        </div>
        {data.totals.length > 0 ? (
          <ul aria-label="Total for each currency" className="flex flex-wrap gap-x-8 gap-y-1">{data.totals.map((total) => <li key={total.currency} className="text-3xl font-medium tracking-tight tabular-nums">{formatMoney(total)} <span className="text-sm font-normal text-muted-foreground">{total.currency}</span></li>)}</ul>
        ) : <p>{data.accounts.length === 0 ? 'No attempt in this period fits, so there is nothing to estimate.' : 'The cost is not known: none of the accounts used has a price that you can see.'}</p>}
        <div className="border-t pt-4 md:col-span-2">
          <p>Confidence: <span className="font-medium">{humanize(data.confidence)}</span></p>
          {data.doubts.length > 0 && <ul className="mt-2 grid gap-2 border-l-2 border-warning pl-3 text-muted-foreground">{data.doubts.map((doubt) => <li key={doubt}>{doubts[doubt] ?? humanize(doubt)}</li>)}</ul>}
        </div>
      </section>
      {data.accounts.length > 0 && (
        <DataList label="Cost by account" rows={data.accounts} rowKey={(a) => a.account_id} columns={[
          { name: 'Account', width: 'minmax(0,1.5fr)', cell: (a) => <span className="font-medium">{name('account', a.account_id)}</span> },
          { name: 'Attempts', width: 'minmax(8rem,1fr)', align: 'end', cell: (a) => <><span className="tabular-nums">{a.attempts.toLocaleString()}</span>{attempts > 0 && <div aria-hidden className="mt-1.5 h-1.5 overflow-hidden rounded-sm bg-muted"><div className="meter h-full bg-chart-2" style={{ width: a.attempts / attempts * 100 + '%' }} /></div>}</> },
          { name: 'Charged units', width: '9rem', align: 'end', cell: (a) => (a.charged_units === null ? <span className="text-muted-foreground">Not known</span> : <span className="tabular-nums">{a.charged_units.toLocaleString()}</span>) },
          { name: 'Cost', width: 'minmax(0,1fr)', align: 'end', cell: (a) => (a.cost === null ? <span className="text-muted-foreground">Not known: no price</span> : <span className="tabular-nums">{formatMoney(a.cost)}</span>) },
        ]} />
      )}
      {priced.length > 0 && (
        <section aria-label="Saving" className="panel mt-4 grid items-center gap-4 p-5 text-[13px] md:grid-cols-2 md:p-6">
          <Field id="reference" label="What would the same mail have cost through">
            <ChoiceField id="reference" value={reference ?? ''} onValueChange={(selected) => setReference(selected || undefined)}>
              <option value="">Choose an account</option>
              {priced.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </ChoiceField>
          </Field>
          <div role="status">
            {saving ? (
              <>
                <p>{saving.micros === 0 ? `It would have cost the same through ${other}.` : `It would have cost ${formatMoney({ micros: Math.abs(saving.micros), currency: saving.currency })} ${saving.micros > 0 ? 'more' : 'less'} through ${other}.`}</p>
                {saving.left_out.length > 0 && <p className="mt-1 text-muted-foreground">Not compared, because they have no price or one in another currency: {saving.left_out.map((id) => name('account', id)).join(', ')}.</p>}
              </>
            ) : reference && <p>There is no comparison, because {other} has no price that you can see.</p>}
          </div>
        </section>
      )}
    </>
  )
}
