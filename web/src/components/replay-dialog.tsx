import { useState } from 'react'
import { ActionDialog } from '@/components/action-dialog'
import { NativeSelect } from '@/components/native-select'
import { Field } from '@/components/page'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { humanize } from '@/lib/format'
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

export function ReplayDialog({ ids, trigger, onDone }: { ids: string[]; trigger: string; onDone?: () => void }) {
  const [hours, setHours] = useState('24')
  const expiry = () => new Date(Date.now() + Number(hours) * 3_600_000).toISOString()
  const [preview, setPreview] = useState<ReplayResult[]>()
  const possible = preview?.filter((r) => r.can_replay).length
  return (
    <ActionDialog size="default" trigger={trigger} title="Send again" confirm="Replay" reason
      description="Each becomes a new message, linked to the original. Recipients who were already reached are left out."
      run={async (form) => {
        const { items } = await api<Page<ReplayResult>>('/replays', { method: 'POST', body: { message_ids: ids, send_at: null, expires_at: expiry(), reason: form.get('reason') } })
        onDone?.()
        return items
      }}
      done={(items) => `${items.filter((r) => r.replay_id).length} of ${items.length} replayed`}>
      <Field id="hours" label="Try for how long">
        <NativeSelect id="hours" value={hours} onChange={(e) => { setHours(e.target.value); setPreview(undefined) }}>
          <option value="1">1 hour</option><option value="24">1 day</option><option value="96">4 days</option>
        </NativeSelect>
      </Field>
      <Button type="button" variant="outline" onClick={async () => setPreview((await api<Page<ReplayResult>>('/replays/preview', { method: 'POST', body: { message_ids: ids, send_at: null, expires_at: expiry() } })).items)}>Check first</Button>
      <div role="status" className="text-sm">
        {preview && <p>{possible} of {preview.length} can be replayed.</p>}
        {preview?.filter((r) => !r.can_replay).map((r) => <p key={r.message_id} className="text-muted-foreground"><span className="font-mono text-xs">{r.message_id.slice(-8)}</span>: {refusals[r.refusal ?? ''] ?? humanize(r.refusal ?? 'refused')}</p>)}
      </div>
    </ActionDialog>
  )
}
