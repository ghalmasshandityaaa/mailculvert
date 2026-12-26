import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { EditAccount } from '@/components/account-form'
import { ActionDialog } from '@/components/action-dialog'
import { FormDialog, FormGroup } from '@/components/change-dialog'
import { CopyValue } from '@/components/copy'
import { Facts } from '@/components/facts'
import { LimitUse } from '@/components/limit-use'
import { ErrorState, Field, RowsSkeleton } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Input } from '@/components/ui/input'
import { useAcknowledged } from '@/lib/acknowledge'
import { all, api } from '@/lib/api'
import { formatAge, formatDateTime, humanize } from '@/lib/format'
import { describeLimit } from '@/lib/limits'
import { useCan, workspacesQuery } from '@/lib/queries'
import type { Account, AccountAccess, AccountEvents, AccountRemoval, QuotaLimit, Workspace } from '@/lib/types'

function StateButton({ account, state, label, description }: { account: Account; state: Account['state']; label: string; description: string }) {
  const [isLast, ask] = useAcknowledged('last_account')
  return (
    <ActionDialog trigger={label} about={account.name} title={`${label} ${account.name}`} confirm={isLast ? `${label} the last account` : label} destructive={state === 'disabled'} description={description}
      run={() => ask((acknowledged) => api<Account>(`/accounts/${account.id}/state`, { method: 'POST', body: { state, acknowledge_last_account: acknowledged } }))} done={() => `${account.name}: ${state}`}>
      {isLast && <p className={warning}>This is the last account that can send. New mail is still accepted and stored, but it waits until another account is enabled, and expires if that takes too long.</p>}
    </ActionDialog>
  )
}

const warning = 'rounded border border-warning/50 bg-warning/10 p-3 text-sm'
const check = 'flex items-center gap-2 text-sm'
const without = (list: string[], id: string) => list.filter((other) => other !== id)

function AccessFields({ access, workspaces }: { access: AccountAccess; workspaces: Workspace[] }) {
  const [everybody, setEverybody] = useState(access.everybody)
  const [chosen, setChosen] = useState(access.workspace_ids)
  const [senders, setSenders] = useState(access.senders)
  const users = workspaces.filter((w) => everybody || chosen.includes(w.id))
  // A workspace that loses the account loses its senders with it.
  const body = { everybody, workspace_ids: everybody ? [] : chosen, senders: senders.map((s) => ({ ...s, workspace_ids: s.workspace_ids.filter((id) => users.some((w) => w.id === id)) })) }
  return (
    <>
      <input type="hidden" name="access" value={JSON.stringify(body)} />
      <FormGroup name="workspace_ids" label="Who may use it">
        <label className={check}><input type="radio" name="everybody" checked={everybody} onChange={() => setEverybody(true)} className="accent-primary" /> Every workspace, also those created later</label>
        <label className={check}><input type="radio" name="everybody" checked={!everybody} onChange={() => setEverybody(false)} className="accent-primary" /> Only these workspaces</label>
        {!everybody && <div className="space-y-1 pl-6">{workspaces.map((w) => <label key={w.id} className={check}><input type="checkbox" checked={chosen.includes(w.id)} onChange={(e) => setChosen(e.target.checked ? [...chosen, w.id] : without(chosen, w.id))} className="accent-primary" /> {w.name}{w.archived_at && ' (archived)'}</label>)}</div>}
      </FormGroup>
      <p className="text-sm text-muted-foreground">Then choose for each sender who may send as it. Give a sender to the workspace that owns its domain.</p>
      {senders.map((sender) => (
        <fieldset key={sender.pattern} className="min-w-0 border-t pt-2">
          <legend className="float-left mb-1 w-full text-sm font-medium break-all">{sender.pattern}</legend>
          <div className="clear-both space-y-1">
            {users.length === 0 && <p className="text-sm text-muted-foreground">Choose a workspace first.</p>}
            {users.map((w) => <label key={w.id} className={check}><input type="checkbox" checked={sender.workspace_ids.includes(w.id)} className="accent-primary"
              onChange={(e) => setSenders(senders.map((s) => (s === sender ? { ...s, workspace_ids: e.target.checked ? [...s.workspace_ids, w.id] : without(s.workspace_ids, w.id) } : s)))} /> {w.name}</label>)}
          </div>
        </fieldset>
      ))}
    </>
  )
}

function Sharing({ account }: { account: Account }) {
  const [isLast, ask] = useAcknowledged('last_account')
  const access = useQuery({ queryKey: ['accounts', account.id, 'access'], queryFn: () => api<AccountAccess>(`/accounts/${account.id}/access`) })
  const workspaces = useQuery(workspacesQuery)
  if (access.isPending || workspaces.isPending) return <RowsSkeleton rows={2} />
  const failed = [access, workspaces].find((q) => q.isError)
  if (failed || !access.data || !workspaces.data) return <ErrorState error={failed?.error} retry={() => { void access.refetch(); void workspaces.refetch() }} />
  const a = access.data
  const known = workspaces.data.items
  const names = (ids: string[]) => known.filter((w) => ids.includes(w.id)).map((w) => w.name).join(', ')
  const users = known.filter((w) => !w.archived_at && (a.everybody || a.workspace_ids.includes(w.id)))
  const silent = users.filter((w) => !a.senders.some((s) => s.workspace_ids.includes(w.id)))
  return (
    <div className="space-y-2 text-sm">
      <p>{a.everybody ? 'Every workspace may use it, also those created later.' : a.workspace_ids.length === 0 ? 'No workspace may use it, so it sends nothing.' : `Only these may use it: ${names(a.workspace_ids)}.`}</p>
      <ul className="divide-y border-y">{a.senders.map((s) => <li key={s.pattern} className="flex flex-wrap justify-between gap-x-4 py-1.5"><span className="min-w-0 break-all">{s.pattern}</span><span className={s.workspace_ids.length ? 'text-muted-foreground' : 'text-warning'}>{names(s.workspace_ids) || 'Nobody may send as it yet'}</span></li>)}</ul>
      {silent.length > 0 && <p className="text-warning">Without a sender, {silent.map((w) => w.name).join(', ')} cannot send through this account.</p>}
      <FormDialog wide trigger="Change sharing" about={`of ${account.name}`} title={`Share ${account.name}`} confirm={isLast ? 'Save and leave a workspace without an account' : 'Save'} version={a.version}
        description="A workspace that you leave out begins no attempt through it from now on. Workspaces do not see who else uses the account."
        run={(form) => ask((acknowledged) => api<AccountAccess>(`/accounts/${account.id}/access`, { method: 'PUT', ifMatch: a.version, body: { ...(JSON.parse(String(form.get('access'))) as object), acknowledge_last_account: acknowledged } }))} done={() => 'Sharing saved'}>
        <AccessFields access={a} workspaces={known} />
        {isLast && <p className={warning}>A workspace would be left without an enabled account that it may send through. Its mail is still accepted and stored, but it waits until it gets one, and expires if that takes too long.</p>}
      </FormDialog>
    </div>
  )
}

/** What somebody sees of an account that the installation shares with their workspace. */
export function SharedAccount({ account }: { account: Account }) {
  const canRead = useCan('quota.read')
  const limits = useQuery({ queryKey: ['limits', 'all'], enabled: canRead, queryFn: () => all<QuotaLimit>('/limits') })
  const own = limits.data?.items.filter((l) => l.owner.kind === 'account' && l.owner.id === account.id) ?? []
  return (
    <div className="space-y-5 text-sm">
      <p className="text-muted-foreground">The installation shares this account with your workspace. Its settings are visible only to instance administrators.</p>
      <Facts items={{
        State: <StateLabel state={account.state} />,
        Health: <StateLabel state={account.health} />,
        'You may send as': account.senders.map((s) => s.pattern).join(', ') || <span className="text-warning">Nothing yet. An instance administrator has to give your workspace a sender.</span>,
        'Simultaneous connections': `${account.max_concurrency}, together with others`,
      }} />
      {canRead && (
        <section>
          <h3 className="mb-2 font-medium">What is left</h3>
          {limits.isPending ? <RowsSkeleton rows={1} /> : limits.isLoadingError ? <ErrorState error={limits.error} retry={() => void limits.refetch()} /> : own.length === 0 ? <p className="text-muted-foreground">No limit is set for this account itself. A limit that several accounts share is listed under Quotas.</p> : (
            <ul className="space-y-3">{own.map((l) => <li key={l.id}><span className="text-xs text-muted-foreground">{describeLimit(l)}. Resets {formatAge(l.next_reset_at)}.</span><LimitUse limit={l} /></li>)}</ul>
          )}
        </section>
      )}
    </div>
  )
}

function Events({ account }: { account: Account }) {
  const events = useQuery({ queryKey: ['accounts', account.id, 'events'], queryFn: () => api<AccountEvents>(`/accounts/${account.id}/events`) })
  if (events.isPending) return <RowsSkeleton rows={2} />
  if (events.isError) return <ErrorState error={events.error} retry={() => void events.refetch()} />
  const e = events.data
  return (
    <div className="space-y-2 text-sm">
      <p className="text-muted-foreground">{e.configured ? 'The provider reports deliveries, bounces and complaints here.' : 'Not set up. Without it, a message ends as accepted by the provider, and bounces stay unknown.'} {e.last_event_at ? `Last report ${formatDateTime(e.last_event_at)}.` : 'No report yet.'}</p>
      {e.refused_calls > 0 && <p className="text-warning">{e.refused_calls.toLocaleString()} calls were refused since the start, because their signature or address was wrong.</p>}
      <CopyValue label="Address" value={e.address} />
      <div className="flex flex-wrap gap-2">
        <ActionDialog trigger="Set signing secret" title="Check calls from the provider" confirm="Save" description="Enter the address at the provider first. It then shows what is needed to check that a call is genuine."
          run={(form) => api(`/accounts/${account.id}/events`, { method: 'PUT', ifMatch: e.version, body: account.provider === 'ses' ? { sns_topics: form.get('sns_topics') } : { webhook_secret: form.get('webhook_secret') } })} done={() => 'Saved'}>
          {account.provider === 'ses'
            ? <Field id="sns_topics" label="SNS topic ARNs" hint="Separate several with commas."><Input id="sns_topics" name="sns_topics" required autoComplete="off" defaultValue={e.sns_topics ?? ''} /></Field>
            : <Field id="webhook_secret" label="Signing secret or public key"><Input id="webhook_secret" name="webhook_secret" type="password" required autoComplete="off" /></Field>}
        </ActionDialog>
        <ActionDialog trigger="New address" title="Replace the address" confirm="Replace" destructive description="The old address stops working at once. Reports are lost until you enter the new one at the provider." run={() => api(`/accounts/${account.id}/events/renew`, { method: 'POST' })} done={() => 'The address was replaced'} />
      </div>
    </div>
  )
}

export function AccountManage({ account, onRemoved }: { account: Account; onRemoved: () => void }) {
  const isStopped = !['enabled', 'draining'].includes(account.state)
  return (
    <div className="mt-6 space-y-5 border-t pt-4">
      <section>
        <h3 className="mb-2 text-sm font-medium">Use</h3>
        <div className="flex flex-wrap gap-2">
          {['tested', 'draining'].includes(account.state) && <StateButton account={account} state="enabled" label="Enable" description="Routing may choose it from now on." />}
          {account.state === 'enabled' && <StateButton account={account} state="draining" label="Drain" description="It gets no new messages. Attempts that are running finish." />}
          {['enabled', 'draining'].includes(account.state) && <StateButton account={account} state="disabled" label="Disable" description="It gets no more messages at once. Waiting mail goes to other accounts of its pool." />}
        </div>
        {(account.state === 'disabled' || account.state === 'draft') && <p className="text-sm text-muted-foreground">Test the connection first. Then you can enable it.</p>}
      </section>
      <section>
        <h3 className="text-sm font-medium">Settings</h3>
        <p className="mb-2 text-sm text-muted-foreground">{account.secrets_set.length > 0 ? `Secrets that are set, and never shown: ${account.secrets_set.map((name) => humanize(name).toLowerCase()).join(', ')}.` : 'No secret is set.'} To replace one, enter the new one under Edit.</p>
        <EditAccount account={account} />
      </section>
      {account.workspace_id === null && <section><h3 className="mb-2 text-sm font-medium">Sharing</h3><Sharing account={account} /></section>}
      <section>
        <h3 className="text-sm font-medium">Price</h3>
        <p className="mb-2 text-sm text-muted-foreground">{account.cost ? `${(account.cost.micros / 1_000_000).toLocaleString(undefined, { maximumFractionDigits: 6 })} ${account.cost.currency} for each recipient.` : 'Not set. Routing by cost and the cost estimate leave this account out.'}</p>
        <ActionDialog trigger="Set price" about={account.name} title={`Price of ${account.name}`} confirm="Save" description="What the provider charges for one recipient. It is an estimate for routing and reports, not an invoice."
          run={(form) => { const amount = String(form.get('amount')); return api(`/accounts/${account.id}/cost`, { method: 'PUT', ifMatch: account.version, body: { cost: amount === '' ? null : { micros: Math.round(Number(amount) * 1_000_000), currency: String(form.get('currency')).toUpperCase() } } }) }} done={() => 'Price saved'}>
          <div className="grid grid-cols-2 gap-3">
            <Field id="amount" label="Amount" hint="Leave it empty to remove the price."><Input id="amount" name="amount" type="number" min={0} step="0.000001" defaultValue={account.cost ? account.cost.micros / 1_000_000 : ''} /></Field>
            <Field id="currency" label="Currency"><Input id="currency" name="currency" required pattern="[A-Za-z]{3}" maxLength={3} defaultValue={account.cost?.currency ?? 'USD'} /></Field>
          </div>
        </ActionDialog>
      </section>
      {account.events.supported && <section><h3 className="mb-2 text-sm font-medium">Delivery reports</h3><Events account={account} /></section>}
      <section>
        <h3 className="text-sm font-medium">Delete</h3>
        {isStopped ? (
          <>
            <p className="mb-2 text-sm text-muted-foreground">An account that never sent is deleted. One that did is archived: only its name stays, in the history.</p>
            <FormDialog<AccountRemoval> trigger="Delete" about={account.name} title={`Delete ${account.name}`} confirm="Delete" destructive version={account.version} description="It leaves every list, and its secrets and its own limits are deleted. This cannot be undone. If it ever sent mail, its name stays in the history."
              run={() => api<AccountRemoval>(`/accounts/${account.id}`, { method: 'DELETE', ifMatch: account.version })} done={({ outcome }) => { onRemoved(); return outcome === 'archived' ? `${account.name} archived. Its name stays in the history.` : `${account.name} deleted` }} />
          </>
        ) : <p className="text-sm text-muted-foreground">Disable it first. An account that is in use cannot be deleted.</p>}
      </section>
    </div>
  )
}
