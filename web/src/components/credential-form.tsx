import { useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CopyValue } from '@/components/copy'
import { Field, FormError } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import type { Environment, IssuedCredential } from '@/lib/types'

const selectClass = 'h-8 w-full rounded-md border border-input bg-background px-2 text-sm'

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
      allowed_classes: ['transactional'],
      allowed_networks: [],
      delivery_mode: 'durable',
      expires_at: null,
    })
  }

  if (issued) {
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
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field id="kind" label="Used for">
        <select id="kind" name="kind" className={selectClass}>
          <option value="smtp">SMTP submission</option>
          <option value="api">REST submission</option>
        </select>
      </Field>
      <Field id="name" label="Name" hint="The application that will use it.">
        <Input id="name" name="name" required maxLength={80} />
      </Field>
      <Field id="credential-senders" label="May send as" hint="Addresses, or whole domains written as @example.com.">
        <Input id="credential-senders" name="senders" required placeholder="@example.com" autoComplete="off" />
      </Field>
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>Create credential</Button>
    </form>
  )
}
