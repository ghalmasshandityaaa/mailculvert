import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { NativeSelect } from '@/components/native-select'
import { Field } from '@/components/page'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import type { Page, SavedFilter } from '@/lib/types'

type Filter = Record<string, string | undefined>

/** Searches this person has kept. The server stores them encrypted, since one can hold an address. */
export function SavedFilters({ filter, apply }: { filter: Filter; apply: (filter: Filter) => void }) {
  const saved = useQuery({ queryKey: ['saved-filters'], queryFn: () => api<Page<SavedFilter>>('/session/filters') })
  const [chosen, setChosen] = useState('')
  const current = saved.data?.items.find((s) => s.id === chosen)
  const used = Object.fromEntries(Object.entries(filter).filter(([, value]) => value))
  return (
    <>
      {(saved.data?.items.length ?? 0) > 0 && <div className="w-40"><NativeSelect aria-label="Saved search" value={chosen} onChange={(e) => { setChosen(e.target.value); const next = saved.data?.items.find((s) => s.id === e.target.value); if (next) apply(next.filter) }}><option value="">Saved searches</option>{saved.data?.items.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</NativeSelect></div>}
      {current && <ActionDialog size="default" trigger="Delete search" title={`Delete ${current.name}`} confirm="Delete" destructive description="Only the saved search is deleted, no messages." run={async () => { await api(`/session/filters/${current.id}`, { method: 'DELETE' }); setChosen('') }} done={() => `${current.name} deleted`} />}
      {!current && Object.keys(used).length > 0 && (
        <ActionDialog size="default" trigger="Save search" title="Save this search" confirm="Save" description="Only you see it." run={(form) => api('/session/filters', { method: 'POST', body: { name: form.get('name'), filter: used } })} done={() => 'Search saved'}>
          <Field id="filter-name" label="Name"><Input id="filter-name" name="name" required maxLength={80} autoComplete="off" /></Field>
        </ActionDialog>
      )}
    </>
  )
}
