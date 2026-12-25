import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Minus, X } from 'lucide-react'
import { ErrorState, Field, FormError, RowsSkeleton } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatDuration } from '@/lib/format'
import { providersQuery, useCan } from '@/lib/queries'
import type { Account, AccountTest, ProviderField } from '@/lib/types'

const selectClass = 'h-8 w-full rounded-md border border-input bg-background px-2 text-sm'

function ManifestField({ field }: { field: ProviderField }) {
  const id = `field-${field.name}`
  if (field.kind === 'boolean') {
    return (
      <label className="flex items-center gap-2 text-sm">
        <Checkbox name={field.name} /> {field.label}
      </label>
    )
  }
  return (
    <Field id={id} label={field.required ? field.label : `${field.label} (optional)`}>
      {field.kind === 'select' ? (
        <select id={id} name={field.name} required={field.required} className={selectClass}>
          {field.options.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
        </select>
      ) : (
        <Input
          id={id}
          name={field.name}
          required={field.required}
          type={field.secret ? 'password' : field.kind === 'number' ? 'number' : 'text'}
          autoComplete={field.secret ? 'new-password' : 'off'}
        />
      )}
    </Field>
  )
}

export function AccountForm({ onCreated }: { onCreated: (account: Account) => void }) {
  const providers = useQuery(providersQuery)
  const client = useQueryClient()
  const canAllowInternal = useCan('settings.manage')
  const [kind, setKind] = useState<string>()
  const create = useMutation({
    mutationFn: (body: unknown) => api<Account>('/accounts', { method: 'POST', body }),
    onSuccess: async (account) => {
      await client.invalidateQueries({ queryKey: ['accounts'] })
      onCreated(account)
    },
  })

  if (providers.isPending) return <RowsSkeleton rows={4} />
  if (providers.isError) return <ErrorState error={providers.error} retry={() => void providers.refetch()} />
  const manifest = providers.data.items.find((p) => p.kind === kind) ?? providers.data.items[0]
  if (!manifest) return null

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!manifest) return
    const form = new FormData(event.currentTarget)
    const settings: Record<string, unknown> = {}
    const secrets: Record<string, string> = {}
    for (const field of manifest.fields) {
      const value = form.get(field.name)
      if (field.kind === 'boolean') settings[field.name] = value !== null
      else if (typeof value === 'string' && value !== '') {
        if (field.secret) secrets[field.name] = value
        else settings[field.name] = field.kind === 'number' ? Number(value) : value
      }
    }
    create.mutate({
      provider: manifest.kind,
      name: form.get('account-name'),
      workspace_id: null,
      settings,
      secrets,
      senders: String(form.get('senders')).split(/[\s,]+/).filter(Boolean),
      max_concurrency: Number(form.get('concurrency')),
      allow_internal_destination: form.get('internal') !== null,
    })
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <Field id="provider" label="Provider" hint={manifest.verification}>
        <select id="provider" className={selectClass} value={manifest.kind} onChange={(e) => setKind(e.target.value)}>
          {providers.data.items.map((p) => (
            <option key={p.kind} value={p.kind}>{p.name}{p.capture_only ? ' (test capture only)' : ''}</option>
          ))}
        </select>
      </Field>
      <Field id="account-name" label="Name">
        <Input id="account-name" name="account-name" required maxLength={80} defaultValue={manifest.name} key={manifest.kind} />
      </Field>
      {manifest.fields.map((field) => <ManifestField key={`${manifest.kind}-${field.name}`} field={field} />)}
      <Field id="senders" label="Allowed senders" hint="Addresses, or whole domains written as @example.com. Separate with commas.">
        <Input id="senders" name="senders" required placeholder="@example.com" autoComplete="off" />
      </Field>
      <Field id="concurrency" label="Simultaneous connections">
        <Input id="concurrency" name="concurrency" type="number" min={1} max={500} defaultValue={5} required />
      </Field>
      {canAllowInternal && (
        <label className="flex items-start gap-2 text-sm">
          <Checkbox name="internal" className="mt-0.5" />
          <span>
            Allow a private network address
            <span className="block text-xs text-muted-foreground">Needed for Mailpit or a relay inside your network. Applies only to this host and port.</span>
          </span>
        </label>
      )}
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>{create.isPending ? 'Saving' : 'Save account'}</Button>
    </form>
  )
}

const stepIcons = { passed: Check, failed: X, skipped: Minus }

export function AccountTestPanel({ account, onEnabled }: { account: Account; onEnabled: () => void }) {
  const client = useQueryClient()
  const test = useMutation({
    mutationFn: () => api<AccountTest>(`/accounts/${account.id}/test`, { method: 'POST' }),
    onSettled: () => client.invalidateQueries({ queryKey: ['accounts'] }),
  })
  const enable = useMutation({
    mutationFn: () => api<Account>(`/accounts/${account.id}/state`, { method: 'POST', body: { state: 'enabled', acknowledge_last_account: false } }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['accounts'] })
      onEnabled()
    },
  })
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">This checks the connection, TLS and sign-in for {account.name}. It sends no mail.</p>
      {test.data && (
        <ol className="divide-y rounded-md border text-sm" aria-label="Test results">
          {test.data.steps.map((step) => {
            const Icon = stepIcons[step.status]
            return (
              <li key={step.name} className="flex gap-3 px-3 py-2">
                <Icon aria-hidden className={step.status === 'failed' ? 'mt-0.5 size-4 text-destructive' : step.status === 'passed' ? 'mt-0.5 size-4 text-success' : 'mt-0.5 size-4 text-muted-foreground'} />
                <div className="min-w-0 flex-1">
                  <span className="font-medium">{step.name}</span> <span className="text-muted-foreground">{step.status}</span>
                  <p className="break-words text-muted-foreground">{step.detail}</p>
                </div>
                <span className="text-xs text-muted-foreground tabular-nums">{formatDuration(step.duration_ms)}</span>
              </li>
            )
          })}
        </ol>
      )}
      <FormError error={test.error ?? enable.error} />
      <div className="flex gap-2">
        <Button variant={test.data?.ok ? 'outline' : 'default'} onClick={() => test.mutate()} disabled={test.isPending}>
          {test.isPending ? 'Testing' : test.data ? 'Test again' : 'Test connection'}
        </Button>
        {test.data?.ok && <Button onClick={() => enable.mutate()} disabled={enable.isPending}>Enable account</Button>}
      </div>
    </div>
  )
}
