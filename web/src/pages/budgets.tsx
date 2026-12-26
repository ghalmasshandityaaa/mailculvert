import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FormDialog, FormField, FormGroup } from '@/components/change-dialog'
import { PagedList, type Column } from '@/components/data-list'
import { NativeSelect } from '@/components/native-select'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatAge, formatDateTime, formatMoney, humanize } from '@/lib/format'
import { useAccounts, usePlaceName } from '@/lib/names'
import { localZone } from '@/lib/period'
import { projectsQuery, useMay, usePaged, workspacesQuery } from '@/lib/queries'
import type { Budget, MessageClass } from '@/lib/types'

const classes: MessageClass[] = ['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing']
/** Somebody waits for these at a sign-in form. */
const urgent: Partial<Record<MessageClass, string>> = { otp: 'one-time codes', authentication: 'sign-in mail', reset: 'password resets' }
const urgentIn = (stops: MessageClass[]) => stops.flatMap((c) => urgent[c] ?? []).join(', ')
const micros = (value: FormDataEntryValue | null) => Math.round(Number(value) * 1_000_000)

function StopFields({ initial = [] }: { initial?: MessageClass[] }) {
  const [stops, setStops] = useState(initial)
  const waiting = urgentIn(stops)
  return (
    <>
      <FormGroup name="stops" label="Hold back when the money is spent" hint="Choose nothing to only watch. Mail of a chosen class waits until the next month begins, or until it expires. All other mail goes on.">
        <div className="grid grid-cols-2 gap-1.5">
          {classes.map((c) => <label key={c} className="flex items-center gap-2 text-sm"><input type="checkbox" name="stops" value={c} checked={stops.includes(c)} onChange={(e) => setStops(e.target.checked ? [...stops, c] : stops.filter((s) => s !== c))} className="accent-primary" /> {humanize(c)}</label>)}
        </div>
      </FormGroup>
      <div role="status">{waiting && <p className="rounded border border-warning/50 bg-warning/10 p-3 text-sm">This also stops {waiting}. When the money is spent, people who wait for them cannot sign in, possibly until the next month.</p>}</div>
    </>
  )
}
const amountField = (name: 'amount.micros' | 'amount_micros', label: string, value?: number) => (
  <FormField name={name} label={label}>{(c) => <Input {...c} type="number" min={0.000001} max={9_000_000_000} step="any" required defaultValue={value} />}</FormField>
)

/** Kind and identifier of everything that this person may set a budget for, with a name. */
function useOwners(): [string, string][] {
  const manages = useMay('quota.manage')
  const place = usePlaceName()
  const projects = useQuery(projectsQuery).data?.items ?? []
  const workspaces = useQuery(workspacesQuery).data?.items ?? []
  const accounts = useAccounts() ?? []
  return [
    ...projects.filter((p) => !p.archived_at && manages({ workspace_id: p.workspace_id, project_id: p.id })).map((p): [string, string] => [`project ${p.id}`, `Project ${place({ workspace_id: p.workspace_id, project_id: p.id })}`]),
    ...workspaces.filter((w) => !w.archived_at && manages({ workspace_id: w.id })).map((w): [string, string] => [`workspace ${w.id}`, `Workspace ${w.name}`]),
    ...accounts.filter((a) => !a.details_hidden && manages(a.workspace_id ? { workspace_id: a.workspace_id } : {})).map((a): [string, string] => [`account ${a.id}`, `Account ${a.name}`]),
  ]
}

export function AddBudget() {
  const owners = useOwners()
  const seesPrices = useMay('provider.read')({})
  if (owners.length === 0) return null
  return (
    <FormDialog<Budget> wide size="default" trigger="Add budget" title="Add a budget" confirm="Add"
      description={<>For each calendar month, by the prices of the accounts. It is an estimate and not the invoice of the provider.{!seesPrices && ' When mail can go through an account that the installation shares, only somebody who sees its price can add a budget.'}</>}
      run={(form) => {
        const [kind, id] = String(form.get('owner')).split(' ')
        const before = form.get('spent_before_micros')
        return api<Budget>('/budgets', { method: 'POST', body: {
          owner: { kind, id }, amount: { micros: micros(form.get('amount.micros')), currency: String(form.get('amount.currency')).toUpperCase() }, zone: form.get('zone'), stops: form.getAll('stops'),
          ...(before !== '' && { spent_before_micros: micros(before) }),
        } })
      }}
      done={() => 'Budget added'}>
      <FormField name="owner" label="Applies to">{(c) => <NativeSelect {...c}>{owners.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</NativeSelect>}</FormField>
      <div className="grid grid-cols-2 items-start gap-3">
        {amountField('amount.micros', 'Amount for a month')}
        <FormField name="amount.currency" label="Currency" hint="Only accounts with a price in it count.">{(c) => <Input {...c} required pattern="[A-Za-z]{3}" maxLength={3} autoComplete="off" defaultValue="USD" />}</FormField>
      </div>
      <FormField name="zone" label="Time zone in which months begin">{(c) => <Input {...c} required autoComplete="off" defaultValue={localZone} />}</FormField>
      <FormField name="spent_before_micros" label="Already spent this month (optional)" hint="Without it, the budget counts from now.">{(c) => <Input {...c} type="number" min={0} max={9_000_000_000} step="any" />}</FormField>
      <StopFields />
    </FormDialog>
  )
}

function Spent({ budget: b }: { budget: Budget }) {
  const tone = b.spent_percent >= 100 ? 'bg-destructive' : b.spent_percent >= 80 ? 'bg-warning' : 'bg-primary'
  // Otherwise the budget is older than the month, and no mail of it is missing.
  const isNew = Date.parse(b.resets_at) - Date.parse(b.counted_from) <= 31 * 86_400_000
  return (
    <div>
      <div className="flex justify-between gap-2 text-xs"><span>{b.spent ? formatMoney(b.spent) : 'Amount not shown'}</span><span className="text-muted-foreground tabular-nums">{b.spent_percent.toLocaleString()}% spent</span></div>
      <div aria-hidden className="mt-1 h-1.5 rounded-full bg-muted"><div className={`h-full rounded-full ${tone}`} style={{ width: `${Math.min(100, b.spent_percent)}%` }} /></div>
      <div className="mt-1 space-y-0.5 text-xs text-muted-foreground empty:hidden">
        {b.reserved && b.reserved.micros > 0 && <p>{formatMoney(b.reserved)} more for attempts that run now</p>}
        {isNew && <p>Mail before {formatDateTime(b.counted_from)} is not counted</p>}
      </div>
    </div>
  )
}

function Forecast({ budget: b }: { budget: Budget }) {
  if (!b.forecast) return <span className="text-muted-foreground">Not known in the first day</span>
  const { spent, spent_percent, reached_at } = b.forecast
  return <>{spent ? formatMoney(spent) : `${spent_percent.toLocaleString()}%`} at the end of the month{reached_at && <span className="block text-xs text-warning">{b.spent_percent >= 100 ? 'The budget is spent' : `Spent ${formatAge(reached_at)}, on ${formatDateTime(reached_at)}`}</span>}</>
}

function Stops({ budget: b }: { budget: Budget }) {
  if (b.stops.length === 0) return <>Nothing. It only watches</>
  const waiting = urgentIn(b.stops)
  return <>{b.stops.map(humanize).join(', ')}{waiting && <span className="block text-xs text-warning">This includes {waiting}, so people may not be able to sign in.</span>}{b.spent_percent >= 100 && <span className="block text-xs text-destructive">Such mail waits now, until {formatDateTime(b.resets_at)}</span>}</>
}

export function Budgets() {
  const manages = useMay('quota.manage')
  const place = usePlaceName()
  const projects = useQuery(projectsQuery).data?.items ?? []
  const workspaces = useQuery(workspacesQuery).data?.items ?? []
  const accounts = useAccounts() ?? []
  // Under the key of the limits, because the same events change both.
  const list = usePaged<Budget>('limits', '/budgets', {})
  const scopeOf = ({ owner: { kind, id } }: Budget): Record<string, string> => {
    if (kind === 'workspace') return { workspace_id: id }
    if (kind === 'project') return { workspace_id: projects.find((p) => p.id === id)?.workspace_id ?? '', project_id: id }
    const workspace = accounts.find((a) => a.id === id)?.workspace_id
    return workspace ? { workspace_id: workspace } : {}
  }
  const nameOf = (b: Budget) => (b.owner.kind === 'project' ? place(scopeOf(b)) : (b.owner.kind === 'account' ? accounts : workspaces).find((x) => x.id === b.owner.id)?.name ?? b.owner.id)
  const columns: Column<Budget>[] = [
    { name: 'Applies to', width: 'minmax(0,1fr)', cell: (b) => <><span className="font-medium">{nameOf(b)}</span><span className="block text-xs text-muted-foreground">{humanize(b.owner.kind)}</span></> },
    { name: 'For a month', width: 'minmax(0,1.1fr)', cell: (b) => <>{b.amount ? formatMoney(b.amount) : 'Not shown'}<span className="block text-xs text-muted-foreground">{b.amount ? `Begins again ${formatDateTime(b.resets_at)}, ${b.zone} time zone` : 'Its mail can go through an account that the installation shares, and the amounts would tell its price.'}</span>
      {b.uncounted_account_ids.length > 0 && <span className="block text-xs text-warning">Not counted, without a price in {b.currency}: {b.uncounted_account_ids.map((id) => accounts.find((a) => a.id === id)?.name ?? id).join(', ')}</span>}</> },
    { name: 'Spent', width: 'minmax(0,1.1fr)', cell: (b) => <Spent budget={b} /> },
    { name: 'Forecast', width: 'minmax(0,1fr)', cell: (b) => <Forecast budget={b} /> },
    { name: 'Holds back', width: 'minmax(0,1.1fr)', cell: (b) => <Stops budget={b} /> },
    { name: 'Actions', width: '8rem', align: 'end', cell: (b) => b.amount && manages(scopeOf(b)) && (
      <span className="inline-flex gap-1">
        <FormDialog<Budget> wide trigger="Edit" about={`budget of ${nameOf(b)}`} title={`Change the budget of ${nameOf(b)}`} confirm="Save" version={b.version} description="What was spent stays counted. Mail that waits for money goes on when there is enough now."
          run={(form) => api<Budget>(`/budgets/${b.id}`, { method: 'PUT', ifMatch: b.version, body: { amount_micros: micros(form.get('amount_micros')), stops: form.getAll('stops') } })} done={() => 'Budget changed'}>
          {amountField('amount_micros', `Amount for a month (${b.currency})`, b.amount.micros / 1_000_000)}
          <StopFields initial={b.stops} />
        </FormDialog>
        <FormDialog trigger="Delete" about={`budget of ${nameOf(b)}`} title={`Delete the budget of ${nameOf(b)}`} confirm="Delete" destructive version={b.version} description="Nobody watches this spending any more, and mail that it held back goes on."
          run={() => api(`/budgets/${b.id}`, { method: 'DELETE', ifMatch: b.version })} done={() => 'Budget deleted'} />
      </span>) },
  ]
  return (
    <>
      <p className="max-w-3xl px-4 py-3 text-sm text-muted-foreground md:px-6">Every budget that you may see, in all projects. The amounts come from the prices of the accounts and are an estimate, not an invoice.</p>
      <PagedList query={list} label="Budgets" columns={columns} rowKey={(b) => b.id} empty={{ title: 'No budgets', text: 'Set an amount for a month to see what a project, a workspace or an account spends. Nothing is held back unless you choose it.' }} />
    </>
  )
}
