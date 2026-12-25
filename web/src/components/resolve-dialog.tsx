import { useState } from 'react'
import { ActionDialog } from '@/components/action-dialog'
import { api } from '@/lib/api'

export function ResolveDialog({ messageId, account, size }: { messageId: string; account: string; size?: 'sm' | 'default' }) {
  const [resend, setResend] = useState(false)
  return (
    <ActionDialog trigger="Decide" about={messageId} size={size} title="Was this message accepted?" confirm={resend ? 'Send again' : 'Mark as accepted'} destructive={resend} reason
      description={`Look for the message in ${account} first. The gateway cannot find out by itself.`}
      run={(form) => api('/messages/' + messageId + '/resolve', { method: 'POST', body: { resolution: resend ? 'resend' : 'accepted', acknowledge_duplicate_risk: form.get('risk') !== null, reason: form.get('reason') } })}
      done={() => (resend ? 'The message is queued again' : 'Marked as accepted')}>
      <fieldset className="space-y-2 text-sm">
        <legend className="sr-only">Decision</legend>
        <label className="flex gap-2"><input type="radio" name="resolution" checked={!resend} onChange={() => setResend(false)} className="mt-1 accent-primary" /><span>Yes, {account} has it<span className="block text-xs text-muted-foreground">Nothing is sent.</span></span></label>
        <label className="flex gap-2"><input type="radio" name="resolution" checked={resend} onChange={() => setResend(true)} className="mt-1 accent-primary" /><span>No, send it again</span></label>
      </fieldset>
      {resend && <label className="flex gap-2 rounded border border-warning/50 bg-warning/10 p-3 text-sm"><input type="checkbox" name="risk" required className="mt-1 accent-primary" /><span>I accept that the recipient may get this message twice.</span></label>}
    </ActionDialog>
  )
}
