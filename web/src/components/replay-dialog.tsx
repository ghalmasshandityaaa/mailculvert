import { FormDialog, FormField } from '@/components/change-dialog'
import { ChoiceField } from '@/components/choice-field'
import { DateField } from '@/components/date-field'
import { api } from '@/lib/api'
import { formatDateTime, humanize, readLocalTime } from '@/lib/format'
import type { Page, ReplayResult } from '@/lib/types'

const refusals: Partial<Record<string, string>> = {
  already_replayed: 'It was already replayed',
  nothing_to_replay: 'Every recipient was reached or is unclear',
  payload_deleted: 'Its content has been deleted',
  payload_damaged: 'Its content is damaged',
  expired_for_good: 'A one-time message cannot be sent late',
  expired: 'It has expired and needs a new expiry',
  sender_not_authorized: 'The sender is no longer allowed',
  recipient_suppressed: 'The recipient is suppressed',
  policy_denied: 'The routing policy refuses it',
  project_closed: 'The project is archived or does not use the environment',
}

type Terms = { send_at: string | null; expires_at: string }
type Asked = { message_ids: string[] } | { filter: Record<string, string | undefined> }

/** A filter can find more than one request takes, so the answer leads to the next part. */
async function ask(path: string, what: Asked, body: Terms & { reason?: unknown }): Promise<ReplayResult[]> {
  if ('message_ids' in what) return (await api<Page<ReplayResult>>(path, { method: 'POST', body: { ...body, ...what } })).items
  const items: ReplayResult[] = []
  let cursor: string | null = null
  do {
    const page: Page<ReplayResult> = await api(path, { method: 'POST', body: { ...body, filter: { ...what.filter, cursor } } })
    items.push(...page.items)
    cursor = page.next_cursor
  } while (cursor)
  return items
}

const possible = (items: ReplayResult[]) => items.filter((r) => r.can_replay).length

function Checked({ items, terms }: { items: ReplayResult[]; terms: Terms }) {
  const refused = items.filter((r) => !r.can_replay)
  const reasons = [...new Set(refused.map((r) => r.refusal ?? 'refused'))]
  return (
    <div className="space-y-1 text-sm">
      <p className="font-medium">{possible(items).toLocaleString()} of {items.length.toLocaleString()} can be replayed.</p>
      {reasons.map((refusal) => {
        const of = refused.filter((r) => (r.refusal ?? 'refused') === refusal)
        return <p key={refusal} className="text-muted-foreground">{of.length <= 5 ? <span className="font-mono text-xs">{of.map((r) => r.message_id.slice(-8)).join(', ')}</span> : of.length.toLocaleString()}: {refusals[refusal] ?? humanize(refusal)}</p>
      })}
      <p>They are sent {terms.send_at ? `on ${formatDateTime(terms.send_at)}` : 'at once'}, and tried until {formatDateTime(terms.expires_at)} at the latest.</p>
    </div>
  )
}

export function ReplayDialog({ what, trigger, onDone }: { what: Asked; trigger: string; onDone?: () => void }) {
  return (
    <FormDialog<ReplayResult[], { what: Asked; terms: Terms; items: ReplayResult[] }> size="default" trigger={trigger} title="Send again" confirm="Replay"
      description="Each becomes a new message, linked to the original. Recipients who were already reached are left out."
      review={{
        confirm: 'Check first',
        ask: async (form) => {
          const at = String(form.get('send_at'))
          const send_at = at ? readLocalTime(at) : null
          const terms = { send_at, expires_at: new Date((send_at ? Date.parse(send_at) : Date.now()) + Number(form.get('expires_at')) * 3_600_000).toISOString() }
          // What fails after this check is not part of what the person agrees to.
          const checked = 'filter' in what ? { filter: { ...what.filter, to: what.filter.to ?? new Date().toISOString() } } : what
          return { what: checked, terms, items: await ask('/replays/preview', checked, terms) }
        },
        show: (answer) => <Checked {...answer} />,
      }}
      run={async (form, checked) => {
        const items = checked ? await ask('/replays', checked.what, { ...checked.terms, reason: form.get('reason') }) : []
        onDone?.()
        return items
      }}
      done={(items) => `${possible(items).toLocaleString()} of ${items.length.toLocaleString()} replayed`}>
      <FormField name="send_at" label="Send at (optional)" hint="Without a time, they are sent at once.">{(c) => <DateField {...c} type="datetime-local" />}</FormField>
      <FormField name="expires_at" label="Try for how long">{(c) => <ChoiceField {...c} defaultValue="24"><option value="1">1 hour</option><option value="24">1 day</option><option value="96">4 days</option></ChoiceField>}</FormField>
    </FormDialog>
  )
}
