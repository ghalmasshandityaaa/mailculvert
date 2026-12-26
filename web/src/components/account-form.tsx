import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckField, FormDialog, FormField } from '@/components/change-dialog'
import { KindFields } from '@/components/kind-fields'
import { ErrorState, Field, FormError, RowsSkeleton } from '@/components/page'
import { NativeSelect } from '@/components/native-select'
import { TestSteps } from '@/components/test-steps'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { api } from '@/lib/api'
import { fieldsFor, readAccount } from '@/lib/forms'
import { providersQuery, useMay, workspacesQuery } from '@/lib/queries'
import type { Account, AccountTest, ProviderManifest } from '@/lib/types'


function AccountFields({ manifest, account }: { manifest: ProviderManifest; account?: Account }) {
  const canApprove = useMay('settings.manage')({})
  const several = (useQuery(workspacesQuery).data?.items.length ?? 0) > 1
  const [transport, setTransport] = useState(account?.settings.transport ?? manifest.fields.find((f) => f.name === 'transport')?.options[0]?.value)
  const isAllowed = account?.settings.allow_internal_destination === true
  return (
    <div className="space-y-4" onChange={(event) => { const { name, value } = event.target as HTMLInputElement; if (name === 'settings.transport') setTransport(value) }}>
      <FormField name="name" label="Name">{(c) => <Input {...c} required maxLength={100} autoComplete="off" defaultValue={account?.name ?? manifest.name} />}</FormField>
      <KindFields fields={fieldsFor(manifest, transport)} stored={account} />
      <FormField name="senders" label="Allowed senders" hint={`Addresses, or whole domains written as @example.com.${several && account?.workspace_id === null ? ' While several workspaces may use this account, a new sender belongs to none of them until you choose under Sharing.' : ''}`}>
        {(c) => <Textarea {...c} required rows={2} placeholder="@example.com" defaultValue={account?.senders.map((s) => s.pattern).join('\n')} />}
      </FormField>
      <FormField name="max_concurrency" label="Simultaneous connections">{(c) => <Input {...c} type="number" min={1} max={500} required defaultValue={account?.max_concurrency ?? 5} />}</FormField>
      {canApprove
        ? <CheckField name="allow_internal_destination" defaultChecked={isAllowed} label="Allow a private network address" hint="Needed for Mailpit or a relay inside your network. Applies only to this host and port." />
        : isAllowed && <><input type="hidden" name="allow_internal_destination" value="on" /><p className="text-sm text-warning">An instance administrator approved its private address. Only an instance administrator can change the host or the port.</p></>}
    </div>
  )
}

/** Where a new account can belong. An account of the instance can be shared. */
function useOwners() {
  const manages = useMay('provider.manage')
  const workspaces = useQuery(workspacesQuery).data?.items.filter((w) => !w.archived_at) ?? []
  const own = workspaces.filter((w) => manages({ workspace_id: w.id })).map((w) => ({ id: w.id, label: `Only the workspace ${w.name}` }))
  if (!manages({})) return own
  return [{ id: '', label: 'The installation, which can share it' }, ...(workspaces.length > 1 ? own : [])]
}

export function AccountForm({ onCreated }: { onCreated: (account: Account) => void }) {
  const providers = useQuery(providersQuery)
  const client = useQueryClient()
  const owners = useOwners()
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
    create.mutate({ provider: manifest.kind, workspace_id: form.get('workspace_id') || null, ...readAccount(manifest, form) })
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <Field id="provider" label="Provider" hint={manifest.verification}>
        <NativeSelect id="provider" value={manifest.kind} onChange={(e) => setKind(e.target.value)}>
          {providers.data.items.map((p) => (
            <option key={p.kind} value={p.kind}>{p.name}{p.capture_only ? ' (test capture only)' : ''}</option>
          ))}
        </NativeSelect>
      </Field>
      {owners.length > 1
        ? <Field id="workspace_id" label="Belongs to"><NativeSelect id="workspace_id" name="workspace_id">{owners.map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}</NativeSelect></Field>
        : <input type="hidden" name="workspace_id" value={owners[0]?.id ?? ''} />}
      <AccountFields key={manifest.kind} manifest={manifest} />
      <FormError error={create.error} />
      <Button type="submit" disabled={create.isPending}>{create.isPending ? 'Saving' : 'Save account'}</Button>
    </form>
  )
}

const meanwhile: Record<Account['state'], string> = {
  enabled: 'Another connection or another secret is tested before it is saved. Until the test has passed, mail goes on with the old settings. If the test fails, nothing changes.',
  draining: 'Another connection or another secret is tested before it is saved. Until the test has passed, running attempts go on with the old settings. If the test fails, nothing changes.',
  tested: 'It sends no mail yet. With another connection or another secret it needs a new test before you can enable it.',
  draft: 'It sends no mail until it has passed a test and you have enabled it.',
  disabled: 'It sends no mail until it has passed a test and you have enabled it again.',
}

export function EditAccount({ account }: { account: Account }) {
  const providers = useQuery(providersQuery)
  const manifest = providers.data?.items.find((p) => p.kind === account.provider)
  if (!manifest) return <FormError error={providers.error} />
  return (
    <FormDialog wide trigger="Edit" about={account.name} title={`Change ${account.name}`} confirm="Save" version={account.version} description={meanwhile[account.state]}
      run={async (form) => api<Account>(`/accounts/${account.id}`, { method: 'PUT', ifMatch: account.version, body: readAccount(manifest, form, account) })}
      done={(saved) => (saved.state === 'draft' && account.state !== 'draft' ? `${saved.name} saved. Test it before you enable it.` : `${saved.name} saved`)}>
      <AccountFields manifest={manifest} account={account} />
    </FormDialog>
  )
}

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
        <TestSteps steps={test.data.steps} />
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
