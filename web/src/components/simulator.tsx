import type { FormEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { ChoiceField } from '@/components/choice-field'
import { Field, FormError } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatDateTime, humanize } from '@/lib/format'
import type { Environment, PolicyDocument, SimulatedRoute, Simulation } from '@/lib/types'

type Props = { projectId: string; environment: Environment; draft: PolicyDocument | null; policyId: string; nameOf: (id: string) => string }

function Result({ route, nameOf }: { route: SimulatedRoute; nameOf: (id: string) => string }) {
  const headline = { send: `Sent through ${route.selected ? nameOf(route.selected.account_id) : 'no account'}`, deny: 'Refused by the policy', capture: 'Kept without sending', unavailable: 'No account can send this now' }[route.route]
  return (
    <div className="border-t pt-3 text-sm">
      <p className="font-medium">{headline}</p>
      <dl className="mt-2 grid grid-cols-[7.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5">
        <dt className="text-muted-foreground">Recipients</dt><dd>{route.recipients.length}</dd>
        <dt className="text-muted-foreground">Rule</dt><dd>{route.rule ? `${route.rule.index + 1}. ${route.rule.name}` : 'None matched, so the default applies'}</dd>
        {route.selected && <><dt className="text-muted-foreground">Through</dt><dd>{route.selected.pools.map(nameOf).join(', then ')}</dd></>}
        {route.route === 'send' && <><dt className="text-muted-foreground">If it fails</dt><dd>{route.fallbacks.map((f) => nameOf(f.account_id)).join(', then ') || 'No other account'}</dd></>}
        {route.retry_at && <><dt className="text-muted-foreground">Next try</dt><dd>{formatDateTime(route.retry_at)}</dd></>}
        {route.exclusions.length > 0 && <><dt className="text-muted-foreground">Not eligible</dt><dd>{route.exclusions.map((e) => <div key={e.account_id}>{nameOf(e.account_id)}: {e.reasons.map(humanize).join(', ').toLowerCase()}</div>)}</dd></>}
        {route.skipped_rules.length > 0 && <><dt className="text-muted-foreground">Rules that did not match</dt><dd>{route.skipped_rules.map((r) => <div key={r.index}>{r.index + 1}. {r.name}</div>)}</dd></>}
        {route.scores.map((s) => <div key={s.pool_id} className="contents"><dt className="text-muted-foreground">{nameOf(s.pool_id)}</dt><dd>{humanize(s.strategy)}: {s.members.map((m) => `${nameOf(m.target)}${m.value === null ? '' : ` ${m.value}`}`).join(', ')}</dd></div>)}
      </dl>
      {route.is_exploration && <p className="mt-2 text-muted-foreground">This account was picked to measure it, not because it ranks first.</p>}
    </div>
  )
}

export function Simulator({ projectId, environment, draft, policyId, nameOf }: Props) {
  const run = useMutation({ mutationFn: (body: unknown) => api<Simulation>('/routing/simulate', { method: 'POST', body }) })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    run.mutate({
      project_id: projectId, environment, ...(draft ? { draft } : { policy_id: policyId }),
      message: { sender: form.get('sender') || form.get('from'), from: form.get('from'), recipients: String(form.get('recipients')).split(/[\s,]+/).filter(Boolean), class: form.get('class'), size_bytes: Math.round(Number(form.get('size')) * 1024), raw_mime: form.get('raw') !== null },
    })
  }
  return (
    <section aria-labelledby="simulator" className="panel space-y-5 p-5">
      <div><h2 id="simulator" className="text-sm font-semibold">Try a message</h2><p className="text-sm text-muted-foreground">Uses {draft ? 'your unsaved changes' : 'the active policy'} with the current state of every account. Nothing is sent or counted.</p></div>
      <form onSubmit={submit} className="space-y-3">
        <Field id="from" label="From"><Input id="from" name="from" required placeholder="billing@example.com" autoComplete="off" /></Field>
        <Field id="sender" label="Bounce address, if it is another one"><Input id="sender" name="sender" autoComplete="off" /></Field>
        <Field id="recipients" label="To"><Input id="recipients" name="recipients" required defaultValue="someone@example.net" autoComplete="off" /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field id="sim-class" label="Class"><ChoiceField id="sim-class" name="class" defaultValue="transactional">{['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing'].map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</ChoiceField></Field>
          <Field id="size" label="Size in KiB"><Input id="size" name="size" type="number" min={1} defaultValue={20} required /></Field>
        </div>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" name="raw" defaultChecked className="accent-primary" /> Submitted over SMTP or as MIME</label>
        <FormError error={run.error} />
        <Button type="submit" variant="outline" disabled={run.isPending}>Show the route</Button>
      </form>
      <div role="status" className="space-y-4">{run.data?.routes.map((r, i) => <Result key={i} route={r} nameOf={nameOf} />)}</div>
    </section>
  )
}
