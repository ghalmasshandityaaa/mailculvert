import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AccountForm, AccountTestPanel } from '@/components/account-form'
import { AccountManage, SharedAccount } from '@/components/account-manage'
import { EmptyState, ErrorState, PageHeader, RowsSkeleton } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { humanize } from '@/lib/format'
import { accountsQuery, useCan, useMay, workspacesQuery } from '@/lib/queries'
import type { Account } from '@/lib/types'

function Health({ account }: { account: Account }) {
  return account.state === 'draft' ? <span className="text-muted-foreground">Not tested</span> : <StateLabel state={account.health} />
}

export function Accounts() {
  const accounts = useQuery(accountsQuery)
  const canManage = useCan('provider.manage')
  const manages = useMay('provider.manage')
  const workspaces = useQuery(workspacesQuery).data?.items ?? []
  const [open, setOpen] = useState(false)
  const [testingId, setTestingId] = useState<string>()
  // From the list, so that it shows the state after each change.
  const testing = accounts.data?.items.find((a) => a.id === testingId)
  const mayManage = (account: Account) => !account.details_hidden && manages(account.workspace_id ? { workspace_id: account.workspace_id } : {})
  function ownerOf(account: Account) {
    if (account.details_hidden) return ', shared by the installation'
    if (workspaces.length < 2) return ''
    return account.workspace_id ? `, only for ${workspaces.find((w) => w.id === account.workspace_id)?.name ?? 'one workspace'}` : ', of the installation'
  }
  const add = canManage && <Button onClick={() => { setTestingId(undefined); setOpen(true) }}>Add account</Button>
  return (
    <>
      <PageHeader title="Sending accounts" actions={accounts.data?.items.length ? add : undefined} />
      {accounts.isPending ? <RowsSkeleton /> : accounts.isError ? <ErrorState error={accounts.error} retry={() => void accounts.refetch()} /> : accounts.data.items.length === 0 ? (
        <EmptyState title="No sending accounts" action={add}>Mail is accepted and queued only when at least one account can carry it.</EmptyState>
      ) : (
        <ul className="account-grid providers">
          {accounts.data.items.map((account) => (
            <li key={account.id} className="panel flex flex-col p-5 text-[13px]">
              <div className="flex items-start justify-between gap-3">
                <span className="provider-mark" aria-hidden>{account.provider.slice(0, 1).toUpperCase()}</span>
                <div className="min-w-0 flex-1">
                  <h2 className="text-[15px] wrap-anywhere">{account.name}</h2>
                  <p className="mt-1 text-muted-foreground">{humanize(account.provider)}{account.capture_only && ', test capture only'}{ownerOf(account)}</p>
                </div>
                <div className="text-right">{(account.details_hidden || mayManage(account)) && <Button variant="outline" size="sm" onClick={() => { setTestingId(account.id); setOpen(true) }}>{account.details_hidden ? 'Details' : 'Manage'}<span className="sr-only"> {account.name}</span></Button>}</div>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-2 pt-6"><StateLabel state={account.state} /><Health account={account} /></div>
              <div className="mt-4 border-t pt-3 text-muted-foreground empty:hidden">{account.blocked_reasons.length > 0 && `Not usable: ${account.blocked_reasons.map(humanize).join(', ').toLowerCase()}`}</div>
            </li>
          ))}
        </ul>
      )}
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent className="overflow-y-auto sm:max-w-md">
          <SheetHeader>
            <SheetTitle>{testing ? testing.name : testingId ? 'This account is gone' : 'Add a sending account'}</SheetTitle>
            <SheetDescription>{testing ? `${humanize(testing.provider)}, ${testing.state}` : testingId ? 'It was deleted or archived.' : 'It stays a draft until a connection test passes.'}</SheetDescription>
          </SheetHeader>
          <div className="px-4 pb-6">{testing?.details_hidden ? <SharedAccount account={testing} /> : testing ? <><AccountTestPanel key={testing.id} account={testing} onEnabled={() => setOpen(false)} /><AccountManage account={testing} onRemoved={() => setOpen(false)} /></> : !testingId && <AccountForm onCreated={(account) => setTestingId(account.id)} />}</div>
        </SheetContent>
      </Sheet>
    </>
  )
}
