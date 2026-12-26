import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { CheckField, FormDialog, FormField, FormGroup } from '@/components/change-dialog'
import { ShownOnce } from '@/components/copy'
import { Facts } from '@/components/facts'
import { ErrorState, RowsSkeleton, StaleNotice } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Input } from '@/components/ui/input'
import { api, ApiError, query } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { usePlaceName } from '@/lib/names'
import { useMay } from '@/lib/queries'
import { SettingsSection } from '@/pages/settings'
import type { ChangedOutcomeTarget, OutcomeEvent, OutcomeTarget, OutcomeTargetTest, Page } from '@/lib/types'

type Place = { workspace_id: string; project_id: string; environment: string }
type Kind = OutcomeTarget['destination']['kind']

const events: { value: OutcomeEvent; label: string; hint: string }[] = [
  { value: 'failed', label: 'Failed', hint: 'The gateway has given up, or did not send it.' },
  { value: 'bounced', label: 'Bounced', hint: 'The provider reported later that it could not be delivered.' },
  { value: 'complained', label: 'Marked as spam', hint: 'The recipient complained at their provider.' },
  { value: 'provider_accepted', label: 'Accepted by the provider', hint: 'This does not mean delivered.' },
  { value: 'delivered', label: 'Delivered', hint: 'The provider reported that the mail server of the recipient took it.' },
]
const texts: Record<Kind, { name: string; about: string; add: string }> = {
  webhook: { name: 'Webhook', about: 'A signed call to your application, with up to 100 events. It is repeated for a day until your application answers with a 2xx status.', add: 'Set up webhook' },
  mail: { name: 'Mail report', about: 'A report to one address when mail was not delivered, at most every 15 minutes.', add: 'Set up mail report' },
}

function Fields({ kind, target, place }: { kind: Kind; target?: OutcomeTarget; place: Place }) {
  const canReveal = useMay('message.read_sensitive')(place)
  const canApprove = useMay('settings.manage')({})
  const to = target?.destination
  return (
    <>
      {kind === 'webhook' ? (
        <>
          <FormField name="destination.url" label="URL">{(c) => <Input {...c} type="url" required maxLength={2000} autoComplete="off" placeholder="https://app.example.com/mail-outcomes" defaultValue={to?.kind === 'webhook' ? to.url : undefined} />}</FormField>
          <FormField name="destination.secret" label="Your own signing secret (optional)" hint={target ? 'Leave it empty to keep the present one. With another URL, the gateway then makes a new one.' : 'Leave it empty and the gateway makes one. Otherwise whsec_ and 24 to 64 random bytes in Base64.'}>{(c) => <Input {...c} type="password" autoComplete="new-password" />}</FormField>
          {canApprove
            ? <CheckField name="internal" defaultChecked={to?.kind === 'webhook' && to.allow_internal_destination} label="Allow a private network address" hint="Applies only to this host and port. Only then may the URL begin with http." />
            : to?.kind === 'webhook' && to.allow_internal_destination && <><input type="hidden" name="internal" value="on" /><p className="text-sm text-warning">An instance administrator approved its private address, so only an instance administrator can save changes.</p></>}
        </>
      ) : (
        <>
          <FormField name="destination.from" label="From" hint="An address that an account of this project may send as.">{(c) => <Input {...c} type="email" required autoComplete="off" defaultValue={to?.kind === 'mail' ? to.from : undefined} />}</FormField>
          <FormField name="destination.to" label="To" hint="It gets nothing until somebody has confirmed it with a code.">{(c) => <Input {...c} type="email" required autoComplete="off" defaultValue={to?.kind === 'mail' ? to.to : undefined} />}</FormField>
        </>
      )}
      <FormGroup name="events" label="Report when a message is" hint="Bounced, marked as spam and delivered are known only for accounts whose delivery reports are set up.">
        {events.filter((e) => kind === 'webhook' || !['provider_accepted', 'delivered'].includes(e.value)).map((e) => (
          <label key={e.value} className="flex items-start gap-2 text-sm"><input type="checkbox" name="events" value={e.value} defaultChecked={target ? target.events.includes(e.value) : ['failed', 'bounced', 'complained'].includes(e.value)} className="mt-1 accent-primary" /><span className="min-w-0">{e.label}<span className="block text-xs text-muted-foreground">{e.hint}</span></span></label>
        ))}
      </FormGroup>
      {canReveal
        ? <CheckField name="shows_addresses" defaultChecked={target?.shows_addresses} label="Show complete addresses of recipients" hint="Otherwise they are masked, like a***@example.net. They are masked again when you lose the right to see them." />
        : target?.shows_addresses && <p className="text-sm text-warning">It shows complete addresses now. When you save, they are masked, because you may not see them yourself.</p>}
      <CheckField name="enabled" defaultChecked={target?.enabled ?? true} label="Send reports" hint="When off, what still waits is forgotten." />
    </>
  )
}

function TargetDialog({ kind, target, place, onSecret }: { kind: Kind; target?: OutcomeTarget; place: Place; onSecret: (secret: string | undefined) => void }) {
  const { name, about, add } = texts[kind]
  return (
    <FormDialog<ChangedOutcomeTarget> wide trigger={target ? 'Edit' : add} about={target && name.toLowerCase()} title={target ? `Change the ${name.toLowerCase()}` : add} confirm="Save" version={target?.version} description={about}
      run={(form) => {
        const secret = form.get('destination.secret')
        const body = {
          destination: kind === 'webhook'
            ? { kind, url: form.get('destination.url'), ...(secret && { secret }), allow_internal_destination: form.has('internal') }
            : { kind, from: form.get('destination.from'), to: form.get('destination.to') },
          events: form.getAll('events'), enabled: form.has('enabled'), shows_addresses: form.has('shows_addresses'),
        }
        return target
          ? api<ChangedOutcomeTarget>(`/outcome-targets/${target.id}`, { method: 'PUT', ifMatch: target.version, body })
          : api<ChangedOutcomeTarget>('/outcome-targets', { method: 'POST', body: { project_id: place.project_id, environment: place.environment, ...body } })
      }}
      done={(saved) => { onSecret(saved.secret ?? undefined); return kind === 'mail' && !target ? 'Saved. Now confirm the address.' : 'Saved' }}>
      <Fields kind={kind} target={target} place={place} />
    </FormDialog>
  )
}

function TargetActions({ target: t, place, onSecret }: { target: OutcomeTarget; place: Place; onSecret: (secret: string | undefined) => void }) {
  const { kind } = t.destination
  const name = texts[kind].name.toLowerCase()
  const path = `/outcome-targets/${t.id}`
  return (
    <>
      {t.destination.kind === 'webhook' && <ActionDialog trigger="Test" about="the webhook" title="Test the webhook" confirm="Call it now" description="Calls the URL once, signed, with the type test and no events."
        run={async () => {
          const { ok, problem } = await api<OutcomeTargetTest>(`${path}/test`, { method: 'POST' })
          if (!ok) throw new ApiError(200, 'not_accepted', `The call did not work. ${problem ?? 'The reason is not known.'}`, null)
        }} done={() => 'Your application accepted the call'} />}
      {t.destination.kind === 'mail' && !t.destination.verified_at && <>
        <FormDialog trigger="Send code" title="Send a code" confirm="Send code" description={`Sends a code to ${t.destination.to}. It works for 30 minutes, and replaces an earlier one.`} run={() => api(`${path}/code`, { method: 'POST' })} done={() => 'The code is on its way'} />
        <FormDialog trigger="Enter code" title="Confirm the address" confirm="Confirm" description={`Enter the code that ${t.destination.to} got.`} run={(form) => api(`${path}/confirm`, { method: 'POST', body: { code: form.get('code') } })} done={() => 'Address confirmed'}>
          <FormField name="code" label="Code">{(c) => <Input {...c} required inputMode="numeric" autoComplete="one-time-code" />}</FormField>
        </FormDialog>
      </>}
      <TargetDialog kind={kind} target={t} place={place} onSecret={onSecret} />
      <FormDialog trigger="Delete" about={name} title={`Delete the ${name}`} confirm="Delete" destructive version={t.version} description={`No more reports are sent this way, and what still waits is forgotten.${kind === 'webhook' ? ' The signing secret is gone too.' : ''}`} run={() => api(path, { method: 'DELETE', ifMatch: t.version })} done={() => `${texts[kind].name} deleted`} />
    </>
  )
}

function TargetFacts({ target: t }: { target: OutcomeTarget }) {
  const to = t.destination
  const isUnconfirmed = to.kind === 'mail' && !to.verified_at
  return (
    <Facts items={{
      State: <StateLabel state={!t.enabled ? 'disabled' : isUnconfirmed ? 'unconfirmed' : 'enabled'} />,
      ...(to.kind === 'webhook' ? { URL: <span className="break-all">{to.url}</span>, 'Private network': to.allow_internal_destination && 'Allowed by an instance administrator' } : { From: to.from, To: to.to }),
      'Reports when': events.filter((e) => t.events.includes(e.value)).map((e) => e.label).join(', '),
      'Addresses of recipients': t.shows_addresses ? 'Complete, while the person who last changed this may see them' : 'Masked',
      'Last result': t.failures > 0
        ? <><StateLabel state="failed" /> <span className="block">{t.problem ?? 'The reason is not known.'} {t.failures.toLocaleString()} {t.failures === 1 ? 'attempt' : 'attempts in a row'} did not work.{t.enabled && ' It is tried again.'}</span></>
        : t.last_sent_at ? <StateLabel state="accepted" /> : 'Nothing was sent yet',
      'Last accepted': t.last_sent_at && formatDateTime(t.last_sent_at),
      Waiting: `${t.waiting.toLocaleString()} ${t.waiting === 1 ? 'event' : 'events'}`,
      Lost: t.lost > 0 && <span className="text-warning">{t.lost.toLocaleString()} {t.lost === 1 ? 'event was' : 'events were'} dropped after a day without success</span>,
    }} />
  )
}

/** Where an application hears what became of its mail. */
export function OutcomeTargets({ place }: { place: Place }) {
  const nameOf = usePlaceName()
  const [secret, setSecret] = useState<string>()
  const scope = query({ project_id: place.project_id, environment: place.environment })
  // The results change without an event.
  const targets = useQuery({ queryKey: ['outcome-targets', scope], queryFn: () => api<Page<OutcomeTarget>>(`/outcome-targets${scope}`), refetchInterval: 10_000 })
  return (
    <SettingsSection title="Outcomes" text={`Tells an application what became of its mail after it was accepted. For ${nameOf(place)}.`}>
      {targets.isPending ? <RowsSkeleton rows={3} /> : targets.isLoadingError || !targets.data ? <ErrorState error={targets.error} retry={() => void targets.refetch()} /> : (
        <>
          <StaleNotice query={targets} />
          <div className="divide-y border-y">
            {(['webhook', 'mail'] as const).map((kind) => {
              const target = targets.data.items.find((t) => t.destination.kind === kind)
              return (
                <section key={kind} aria-label={texts[kind].name} className="py-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1 basis-72"><h3 className="text-sm font-medium">{texts[kind].name}</h3><p className="text-sm text-muted-foreground">{texts[kind].about}</p></div>
                    <div className="flex flex-wrap gap-1.5">{target ? <TargetActions target={target} place={place} onSecret={setSecret} /> : <TargetDialog kind={kind} place={place} onSecret={setSecret} />}</div>
                  </div>
                  {target && <div className="mt-2"><TargetFacts target={target} /></div>}
                </section>
              )
            })}
          </div>
        </>
      )}
      <ShownOnce title="Copy the signing secret now" text="With it, your application checks that a call is genuine. It is not shown again." label="Secret" value={secret} onClose={() => setSecret(undefined)} />
    </SettingsSection>
  )
}
