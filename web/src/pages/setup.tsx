import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { Check } from 'lucide-react'
import { AccountForm, AccountTestPanel } from '@/components/account-form'
import { CredentialForm } from '@/components/credential-form'
import { ErrorState, Field, FormError, PageHeader, RowsSkeleton } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { accountsQuery, sessionQuery, setupQuery } from '@/lib/queries'
import { useScope } from '@/lib/scope'
import type { Account, Environment } from '@/lib/types'
import { cn } from '@/lib/utils'

const steps = [
  { state: 'needs_account', title: 'Connect a sending account' },
  { state: 'needs_credential', title: 'Create a credential for your application' },
  { state: 'needs_test', title: 'Send a test message' },
] as const

function TestSend({ account, environment }: { account: Account | undefined; environment: Environment }) {
  const { projectId } = useScope()
  const { data: session } = useQuery(sessionQuery)
  const client = useQueryClient()
  const navigate = useNavigate()
  const send = useMutation({
    mutationFn: (body: unknown) => api<{ message_id: string }>('/messages/test', { method: 'POST', body }),
    onSuccess: async ({ message_id }) => {
      await client.invalidateQueries({ queryKey: ['setup'] })
      await navigate({ to: '/messages/$messageId', params: { messageId: message_id }, search: { project: projectId, env: environment } })
    },
  })
  if (!account) return <p className="text-sm text-muted-foreground">Enable an account first.</p>
  const pattern = account.senders[0]?.pattern ?? ''
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    send.mutate({ project_id: projectId, environment, account_id: account?.id, from: form.get('from'), to: form.get('to') })
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <p className="text-sm text-muted-foreground">
        {account.capture_only ? `${account.name} only captures mail. Nothing leaves your network.` : `This sends one real message through ${account.name}.`}
      </p>
      <Field id="from" label="From">
        <Input id="from" name="from" type="email" required defaultValue={pattern.startsWith('@') ? `test${pattern}` : pattern} />
      </Field>
      <Field id="to" label="To"><Input id="to" name="to" type="email" required defaultValue={session?.user.email} /></Field>
      <FormError error={send.error} />
      <Button type="submit" disabled={send.isPending}>Send test message</Button>
    </form>
  )
}

export function Setup() {
  const setup = useQuery(setupQuery)
  const accounts = useQuery(accountsQuery)
  const scope = useScope()
  const [draft, setDraft] = useState<Account>()
  const refresh = () => void setup.refetch()

  if (setup.isPending || accounts.isPending) return <RowsSkeleton />
  if (setup.isError) return <ErrorState error={setup.error} retry={refresh} />
  if (accounts.isError) return <ErrorState error={accounts.error} retry={() => void accounts.refetch()} />

  const current = steps.findIndex((step) => step.state === setup.data.state)
  const pending = draft ?? accounts.data.items.find((a) => a.state === 'draft' || a.state === 'tested')
  const enabled = accounts.data.items.find((a) => a.state === 'enabled' && !a.capture_only) ?? accounts.data.items.find((a) => a.state === 'enabled')
  // Capture-only accounts never carry production mail.
  const environment = enabled?.capture_only && scope.environment === 'production' ? 'development' : scope.environment
  return (
    <>
      <PageHeader
        title="Set up sending"
        description="You can leave and finish later. The dashboard works without a sending account."
        actions={<Button variant="outline" nativeButton={false} render={<Link to="/messages" />}>Go to dashboard</Button>}
      />
      <ol className="max-w-xl px-4 py-5 md:px-6">
        {steps.map((step, index) => {
          const done = current === -1 || index < current
          return (
            <li key={step.state} aria-current={index === current ? 'step' : undefined} className="relative border-l pb-6 pl-6 last:border-transparent">
              <span className={cn('absolute top-0 -left-2.5 grid size-5 place-items-center rounded-full border bg-background text-xs', index === current && 'border-primary text-primary', done && 'border-success text-success')}>
                {done ? <Check aria-hidden className="size-3" /> : index + 1}
              </span>
              <h2 className={cn('text-sm font-medium', index > current && !done && 'text-muted-foreground')}>
                {step.title}{done && <span className="sr-only"> (done)</span>}
              </h2>
              {index === current && (
                <div className="mt-4">
                  {step.state === 'needs_account' && (pending ? <AccountTestPanel account={pending} onEnabled={refresh} /> : <AccountForm onCreated={setDraft} />)}
                  {step.state === 'needs_credential' && scope.projectId && <CredentialForm projectId={scope.projectId} environment={environment} onDone={refresh} />}
                  {step.state === 'needs_test' && <TestSend account={enabled} environment={environment} />}
                </div>
              )}
            </li>
          )
        })}
      </ol>
    </>
  )
}
