import { useState, type FormEvent, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { renderSVG } from 'uqr'
import { toast } from 'sonner'
import { ActionDialog } from '@/components/action-dialog'
import { CopyValue } from '@/components/copy'
import { Field, FormError, PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatDateTime, humanize } from '@/lib/format'
import { createPasskey, passkeysSupported } from '@/lib/passkey'
import { sessionQuery } from '@/lib/queries'
import type { Enrolled, Factors, IdentityLink, OpenSession, Page, SignInEvent, SignInOptions, TotpEnrollment } from '@/lib/types'

function Section({ title, text, children }: { title: string; text?: ReactNode; children: ReactNode }) {
  return (
    <section className="border-b px-4 py-5 last:border-0 md:px-6">
      <h2 className="text-sm font-semibold">{title}</h2>
      {text && <p className="mt-0.5 max-w-2xl text-sm text-muted-foreground">{text}</p>}
      <div className="mt-3 max-w-2xl">{children}</div>
    </section>
  )
}

function RecoveryCodes({ codes, onClose }: { codes: string[] | null; onClose: () => void }) {
  return (
    <Dialog open={codes !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader><DialogTitle>Save your recovery codes</DialogTitle><DialogDescription>Each one works once in place of your second factor. They are not shown again.</DialogDescription></DialogHeader>
        <ul className="grid grid-cols-2 gap-x-6 gap-y-1 rounded border bg-muted p-3 font-mono text-sm select-all">{codes?.map((code) => <li key={code}>{code}</li>)}</ul>
        <Button onClick={onClose}>I have saved them</Button>
      </DialogContent>
    </Dialog>
  )
}

function Authenticator({ onEnrolled }: { onEnrolled: (result: Enrolled) => void }) {
  const [setup, setSetup] = useState<TotpEnrollment>()
  const begin = useMutation({ mutationFn: () => api<TotpEnrollment>('/session/totp', { method: 'POST' }), onSuccess: setSetup })
  const confirm = useMutation({
    mutationFn: (code: FormDataEntryValue | null) => api<Enrolled>('/session/totp/confirm', { method: 'POST', body: { challenge: setup?.challenge, code } }),
    onSuccess: (result) => { setSetup(undefined); onEnrolled(result) },
  })
  return (
    <>
      <Button variant="outline" size="sm" disabled={begin.isPending} onClick={() => begin.mutate()}>Set up authenticator app</Button>
      <FormError error={begin.error} />
      <Dialog open={setup !== undefined} onOpenChange={(open) => !open && setSetup(undefined)}>
        <DialogContent>
          <DialogHeader><DialogTitle>Scan this with your authenticator app</DialogTitle><DialogDescription>Then enter the code that the app shows.</DialogDescription></DialogHeader>
          {setup && <img alt="QR code for your authenticator app. The key below does the same." className="mx-auto size-44 rounded bg-white p-2" src={`data:image/svg+xml,${encodeURIComponent(renderSVG(setup.url, { border: 0 }))}`} />}
          {setup && <CopyValue label="Key" value={setup.secret} />}
          <form className="space-y-4" onSubmit={(event: FormEvent<HTMLFormElement>) => { event.preventDefault(); confirm.mutate(new FormData(event.currentTarget).get('code')) }}>
            <Field id="totp-code" label="Code"><Input id="totp-code" name="code" inputMode="numeric" autoComplete="one-time-code" required /></Field>
            <FormError error={confirm.error} />
            <Button type="submit" disabled={confirm.isPending}>Turn on</Button>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}

function SecondFactor() {
  const client = useQueryClient()
  const [codes, setCodes] = useState<string[] | null>(null)
  const factors = useQuery({ queryKey: ['factors'], queryFn: () => api<Factors>('/session/factors') })
  const enrolled = ({ recovery_codes }: Enrolled) => { setCodes(recovery_codes); toast.success('Your second factor is on'); void client.invalidateQueries() }
  const f = factors.data
  const has = f && (f.totp || f.passkeys.length > 0)
  return (
    <Section title="Second factor" text="A stolen password alone then does not open your account. A passkey also signs you in without a password.">
      <FormError error={factors.error} />
      {f && (
        <ul className="mb-3 divide-y text-sm">
          {f.totp && <li className="flex items-center justify-between gap-3 py-2">Authenticator app<ActionDialog trigger="Remove" about="authenticator app" title="Remove the authenticator app" confirm="Remove" destructive description="Codes from the app stop working at once." run={() => api('/session/totp', { method: 'DELETE' })} done={() => 'Authenticator app removed'} /></li>}
          {f.passkeys.map((p) => (
            <li key={p.id} className="flex items-center justify-between gap-3 py-2">
              <span>{p.name}<span className="block text-xs text-muted-foreground">Passkey, {p.last_used_at ? `last used ${formatDateTime(p.last_used_at)}` : 'not used yet'}</span></span>
              <ActionDialog trigger="Remove" about={p.name} title={`Remove ${p.name}`} confirm="Remove" destructive description="This passkey no longer signs you in. Delete it on the device too." run={() => api(`/session/passkeys/${p.id}`, { method: 'DELETE' })} done={() => 'Passkey removed'} />
            </li>
          ))}
          {has && <li className="flex items-center justify-between gap-3 py-2"><span>{f.recovery_codes_left} recovery codes left</span>
            <ActionDialog<Enrolled> trigger="New codes" title="Make new recovery codes" confirm="Make new codes" description="The codes you have now stop working." run={() => api('/session/recovery-codes', { method: 'POST' })} done={(result) => { setCodes(result.recovery_codes); return 'New recovery codes made' }} /></li>}
          {!has && <li className="py-2 text-muted-foreground">You have none yet.</li>}
        </ul>
      )}
      <div className="flex flex-wrap gap-2">
        {f && !f.totp && <Authenticator onEnrolled={enrolled} />}
        {passkeysSupported() && (
          <ActionDialog<Enrolled> trigger="Add a passkey" title="Add a passkey" confirm="Continue" description="Your browser or device asks you to confirm."
            run={async (form) => api('/session/passkeys', { method: 'POST', body: { name: form.get('name'), passkey: await createPasskey() } })} done={(result) => { setCodes(result.recovery_codes); return 'Passkey added' }}>
            <Field id="name" label="Name" hint="So that you recognize the device later."><Input id="name" name="name" required maxLength={80} placeholder="Work laptop" aria-describedby="name-hint" /></Field>
          </ActionDialog>
        )}
      </div>
      <RecoveryCodes codes={codes} onClose={() => setCodes(null)} />
    </Section>
  )
}

function LinkedSignIns() {
  const links = useQuery({ queryKey: ['identities'], queryFn: () => api<Page<IdentityLink>>('/session/identities') })
  const options = useQuery({ queryKey: ['sign-in-options'], queryFn: () => api<SignInOptions>('/session/options') })
  const link = useMutation({ mutationFn: (id: string) => api<{ authorization_url: string }>('/session/identities', { method: 'POST', body: { identity_provider_id: id } }), onSuccess: ({ authorization_url }) => window.location.assign(authorization_url) })
  const free = options.data?.identity_providers.filter((p) => !links.data?.items.some((l) => l.identity_provider_id === p.id)) ?? []
  if (free.length === 0 && !links.data?.items.length) return null
  return (
    <Section title="Linked sign-ins">
      <ul className="divide-y text-sm">
        {links.data?.items.map((l) => <li key={l.id} className="flex items-center justify-between gap-3 py-2">{l.name}<ActionDialog trigger="Unlink" about={l.name} title={`Unlink ${l.name}`} confirm="Unlink" destructive description="You can no longer sign in through it." run={() => api(`/session/identities/${l.id}`, { method: 'DELETE' })} done={() => `${l.name} unlinked`} /></li>)}
        {free.map((p) => <li key={p.id} className="flex items-center justify-between gap-3 py-2">{p.name}<Button variant="outline" size="sm" disabled={link.isPending} onClick={() => link.mutate(p.id)}>Link<span className="sr-only"> {p.name}</span></Button></li>)}
      </ul>
      <FormError error={link.error} />
    </Section>
  )
}

export function OwnAccount() {
  const { data: session } = useQuery(sessionQuery)
  const sessions = useQuery({ queryKey: ['own-sessions'], queryFn: () => api<Page<OpenSession>>('/sessions') })
  const history = useQuery({ queryKey: ['sign-in-history'], queryFn: () => api<Page<SignInEvent>>('/session/history') })
  return (
    <>
      <PageHeader title="Your account" description={session && `${session.user.display_name}, ${session.user.email}`} />
      {session?.second_factor === 'enroll' && <p role="status" className="border-b bg-warning/10 px-4 py-3 text-sm md:px-6">Your administrator requires a second factor. Set one up to use the rest of the dashboard.</p>}
      <SecondFactor />
      <Section title="Password">
        <ActionDialog trigger="Change password" title="Change your password" confirm="Change" description="You stay signed in here. Every other session ends."
          run={(form) => api('/session/password', { method: 'POST', body: { current_password: form.get('current'), new_password: form.get('next') } })} done={() => 'Password changed'}>
          <Field id="current" label="Current password"><Input id="current" name="current" type="password" autoComplete="current-password" required /></Field>
          <Field id="next" label="New password" hint="At least 12 characters."><Input id="next" name="next" type="password" autoComplete="new-password" minLength={12} required aria-describedby="next-hint" /></Field>
        </ActionDialog>
      </Section>
      <LinkedSignIns />
      <Section title="Open sessions">
        <FormError error={sessions.error} />
        <ul className="mb-3 divide-y text-sm">
          {sessions.data?.items.map((s) => (
            <li key={s.id} className="flex items-center justify-between gap-3 py-2">
              <span className="min-w-0"><span className="block truncate">{s.user_agent || 'Unknown browser'}</span><span className="block text-xs text-muted-foreground">{s.source}, last active {formatDateTime(s.last_seen_at)}</span></span>
              {s.current ? <span className="shrink-0 text-success">This one</span> : <ActionDialog trigger="End" about={`session from ${s.source}`} title="End this session" confirm="End session" destructive description="Whoever uses it is signed out at once." run={() => api(`/sessions/${s.id}`, { method: 'DELETE' })} done={() => 'Session ended'} />}
            </li>
          ))}
        </ul>
        {(sessions.data?.items.length ?? 0) > 1 && <ActionDialog trigger="End all others" title="End all other sessions" confirm="End them" destructive description="You stay signed in here only." run={() => api('/sessions', { method: 'DELETE' })} done={() => 'All other sessions ended'} />}
      </Section>
      <Section title="Recent sign-ins" text="Includes attempts that failed.">
        <FormError error={history.error} />
        <ul className="divide-y text-sm">
          {history.data?.items.slice(0, 10).map((e) => <li key={e.id} className="flex flex-wrap justify-between gap-x-3 py-2"><span className={e.succeeded ? '' : 'text-destructive'}>{e.succeeded ? 'Signed in' : 'Failed'} with {humanize(e.method).toLowerCase()} from {e.source}</span><time dateTime={e.at} className="text-muted-foreground">{formatDateTime(e.at)}</time></li>)}
        </ul>
      </Section>
    </>
  )
}
