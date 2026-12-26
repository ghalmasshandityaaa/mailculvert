import type { FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'
import { Field, FormError } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { askPasskey, passkeysSupported } from '@/lib/passkey'
import type { Factors } from '@/lib/types'

/** Proves again who is at the keyboard, with whatever this person has set up. */
export function Verification({ onVerified }: { onVerified: () => void }) {
  const factors = useQuery({ queryKey: ['factors'], queryFn: () => api<Factors>('/session/factors'), retry: false })
  const verify = useMutation({
    mutationFn: async (body: Record<string, unknown> | 'passkey') => api('/session/verify', { method: 'POST', body: body === 'passkey' ? { passkey: await askPasskey() } : body }),
    onSuccess: onVerified,
  })
  // Without an answer both are offered; the server knows which one counts.
  const hasSecond = factors.data ? factors.data.totp || factors.data.passkeys.length > 0 : false
  const byCode = factors.data ? factors.data.totp || (hasSecond && factors.data.recovery_codes_left > 0) : true
  const byPassword = factors.data ? !hasSecond : true
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    // The form is rendered in a portal, but React still bubbles its events to the form behind it.
    event.stopPropagation()
    const form = new FormData(event.currentTarget)
    verify.mutate(Object.fromEntries([...form].filter(([, value]) => value !== '')))
  }
  return (
    <div className="space-y-4">
      {(byCode || byPassword) && (
        <form onSubmit={submit} className="space-y-4">
          {byPassword && <Field id="current-password" label="Password"><Input id="current-password" name="password" type="password" autoComplete="current-password" required={!byCode} autoFocus /></Field>}
          {byCode && <Field id="current-code" label="Code from your authenticator app" hint="A recovery code works too."><Input id="current-code" name="code" autoComplete="one-time-code" spellCheck={false} required={!byPassword} autoFocus={!byPassword} aria-describedby="current-code-hint" /></Field>}
          <FormError error={verify.error} />
          <Button type="submit" disabled={verify.isPending}>Confirm</Button>
        </form>
      )}
      {(factors.data?.passkeys.length ?? 0) > 0 && passkeysSupported() && <Button variant="outline" disabled={verify.isPending} onClick={() => verify.mutate('passkey')}><KeyRound aria-hidden /> Use a passkey</Button>}
      {!byCode && !byPassword && <FormError error={verify.error} />}
    </div>
  )
}
