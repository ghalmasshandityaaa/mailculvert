import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CopyValue } from '@/components/copy'
import { CheckField } from '@/components/change-dialog'
import { Field, FormError } from '@/components/page'
import { ChoiceField } from '@/components/choice-field'
import { Button } from '@/components/ui/button'
import { DateField } from '@/components/date-field'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { humanize, startOfDay } from '@/lib/format'
import type { Environment, IssuedCredential } from '@/lib/types'

export function IssuedSecret({ issued, onDone }: { issued: IssuedCredential; onDone: () => void }) {
  const smtp = issued.credential.kind === 'smtp'
  const endpoint = issued.smtp_endpoint
  return (
    <div className="space-y-3">
      <p className="text-sm">Copy the secret now. It is stored only as a verifier and cannot be shown again.</p>
      {endpoint && <CopyValue label="Host" value={endpoint.host} />}
      {endpoint && <CopyValue label="STARTTLS port" value={String(endpoint.starttls_port)} />}
      {endpoint && <CopyValue label="TLS port" value={String(endpoint.tls_port)} />}
      {smtp && <CopyValue label="Username" value={issued.username} />}
      <CopyValue label={smtp ? 'Password' : 'API key'} value={issued.secret} />
      <Button onClick={onDone}>I have saved it</Button>
    </div>
  )
}

const classes = ['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing']

export function CredentialForm({ projectId, environment, onDone }: { projectId: string; environment: Environment; onDone: () => void }) {
  const client = useQueryClient()
  const [issued, setIssued] = useState<IssuedCredential>()
  const create = useMutation({
    mutationFn: (body: unknown) => api<IssuedCredential>('/credentials', { method: 'POST', body }),
    onSuccess: async (result) => {
      setIssued(result)
      await client.invalidateQueries({ queryKey: ['credentials'] })
    },
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    create.mutate({
      project_id: projectId,
      environment,
      kind: form.get('kind'),
      name: form.get('name'),
      allowed_senders: String(form.get('senders')).split(/[\s,]+/).filter(Boolean),
      null_sender: form.has('null_sender'),
      allowed_classes: form.getAll('classes'),
      allowed_networks: String(form.get('networks')).split(/[\s,]+/).filter(Boolean),
      delivery_mode: form.get('mode'),
      expires_at: startOfDay(String(form.get('expires')), 1) || null,
    })
  }

  if (issued) return <IssuedSecret issued={issued} onDone={onDone} />
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field id="kind" label="Used for">
        <ChoiceField id="kind" name="kind">
          <option value="smtp">SMTP submission</option>
          <option value="api">REST submission</option>
        </ChoiceField>
      </Field>
      <Field id="name" label="Name" hint="The application that will use it.">
        <Input id="name" name="name" required maxLength={80} />
      </Field>
      <Field id="credential-senders" label="May send as" hint="Addresses, or whole domains written as @example.com.">
        <Input id="credential-senders" name="senders" required placeholder="@example.com" autoComplete="off" />
      </Field>
      <CheckField name="null_sender" label="Also allow an empty sender" hint="Bounces and automatic replies have none." />
      <fieldset className="text-sm">
        <legend className="mb-1.5 font-medium">Classes it may use</legend>
        <div className="grid grid-cols-2 gap-1.5">{classes.map((c) => <label key={c} className="flex items-center gap-2"><input type="checkbox" name="classes" value={c} defaultChecked={c === 'transactional'} className="accent-primary" /> {humanize(c)}</label>)}</div>
      </fieldset>
      <details className="space-y-4 text-sm">
        <summary className="cursor-pointer text-muted-foreground">Limits and delivery</summary>
        <Field id="networks" label="Allowed networks" hint="Such as 203.0.113.0/24. Empty means any."><Input id="networks" name="networks" autoComplete="off" aria-describedby="networks-hint" /></Field>
        <Field id="expires" label="Works until the end of"><DateField id="expires" name="expires" type="date" /></Field>
        <Field id="mode" label="When the application gets its answer"><ChoiceField id="mode" name="mode"><option value="durable">As soon as the message is stored</option><option value="synchronous">After the first delivery attempt</option></ChoiceField></Field>
      </details>
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>Create credential</Button>
    </form>
  )
}
