import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { CopyValue } from '@/components/copy'
import { ErrorState, Field, RowsSkeleton } from '@/components/page'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import type { Account, AccountEvents } from '@/lib/types'

function StateButton({ account, state, label, description }: { account: Account; state: Account['state']; label: string; description: string }) {
  const [isLast, setLast] = useState(false)
  return (
    <ActionDialog trigger={label} about={account.name} title={`${label} ${account.name}`} confirm={isLast ? `${label} the last account` : label} destructive={state === 'disabled'} description={description}
      run={async () => {
        try {
          return await api<Account>(`/accounts/${account.id}/state`, { method: 'POST', body: { state, acknowledge_last_account: isLast } })
        } catch (error) {
          if ((error as { code?: string }).code === 'last_account') setLast(true)
          throw error
        }
      }} done={() => `${account.name}: ${state}`}>
      {isLast && <p className="rounded border border-warning/50 bg-warning/10 p-3 text-sm">This is the last account that can send. New mail is still accepted and stored, but it waits until another account is enabled, and expires if that takes too long.</p>}
    </ActionDialog>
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

export function AccountManage({ account }: { account: Account }) {
  return (
    <div className="mt-6 space-y-5 border-t pt-4">
      <section>
        <h3 className="mb-2 text-sm font-medium">Use</h3>
        <div className="flex flex-wrap gap-2">
          {['tested', 'disabled', 'draining'].includes(account.state) && <StateButton account={account} state="enabled" label="Enable" description="Routing may choose it from now on." />}
          {account.state === 'enabled' && <StateButton account={account} state="draining" label="Drain" description="It gets no new messages. Attempts that are running finish." />}
          {['enabled', 'draining'].includes(account.state) && <StateButton account={account} state="disabled" label="Disable" description="It gets no more messages at once. Waiting mail goes to other accounts of its pool." />}
        </div>
      </section>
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
    </div>
  )
}
