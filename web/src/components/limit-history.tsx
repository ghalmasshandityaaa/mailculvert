import { useQuery } from '@tanstack/react-query'
import { FormDialog, FormField, ReasonField } from '@/components/change-dialog'
import { PagedList } from '@/components/data-list'
import { NativeSelect } from '@/components/native-select'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatDateTime, humanize } from '@/lib/format'
import { amount, describeLimit } from '@/lib/limits'
import { useCan, usePaged } from '@/lib/queries'
import type { LimitAdjustment, LimitPeriod, Member, Page, QuotaLimit } from '@/lib/types'

type Props = { limit: QuotaLimit; about: string }

export function CorrectLimit({ limit: l, about }: Props) {
  return (
    <FormDialog<QuotaLimit> trigger="Correct" about={about} title="Correct what is used" confirm="Correct" description="For the current period, when the count here is wrong. Giving back lets more mail out at once, so check first that the provider agrees."
      run={(form) => api<QuotaLimit>(`/limits/${l.id}/adjustments`, { method: 'POST', body: { delta: Number(form.get('delta')) * (form.get('direction') === 'back' ? -1 : 1), reason: form.get('reason') } })}
      done={(saved) => `Corrected. ${amount(saved, saved.remaining)} left.`}>
      <FormField name="direction" label="Change">{(c) => <NativeSelect {...c}><option value="add">Add to what is used</option><option value="back">Give back</option></NativeSelect>}</FormField>
      <FormField name="delta" label={`Number (${l.unit})`}>{(c) => <Input {...c} type="number" min={1} required />}</FormField>
      <ReasonField />
    </FormDialog>
  )
}

function History({ limit: l }: { limit: QuotaLimit }) {
  const periods = usePaged<LimitPeriod>('limits', `/limits/${l.id}/history`, {})
  const corrections = usePaged<LimitAdjustment>('limits', `/limits/${l.id}/adjustments`, {})
  const members = useQuery({ queryKey: ['members', 'names'], enabled: useCan('member.manage'), queryFn: () => api<Page<Member>>('/members') })
  const isSliding = l.period.kind === 'sliding' || l.period.kind === 'rolling_24_hours'
  return (
    <div className="-mx-4 space-y-4">
      <section>
        <h3 className="px-4 pb-1 text-sm font-medium md:px-6">{isSliding ? 'Use, in the parts of the window' : 'Use in each period'}</h3>
        <PagedList query={periods} label="Use" rowKey={(p) => p.at} empty={{ title: 'Nothing used yet', text: 'Each period appears here with what was used in it.' }} columns={[
          { name: 'From', width: '1fr', cell: (p) => formatDateTime(p.at) },
          { name: 'Used', width: '1fr', cell: (p) => [`${amount(l, p.consumed)} sent here`, p.reserved > 0 && `${amount(l, p.reserved)} reserved`, p.elsewhere > 0 && `${amount(l, p.elsewhere)} used by others`].filter(Boolean).join(', ') },
        ]} />
      </section>
      <section>
        <h3 className="px-4 pb-1 text-sm font-medium md:px-6">Corrections</h3>
        <PagedList query={corrections} label="Corrections" rowKey={(c) => c.id} empty={{ title: 'No corrections', text: 'Nobody has corrected this count.' }} columns={[
          { name: 'When', width: '1fr', cell: (c) => formatDateTime(c.at) },
          { name: 'Change', width: '1fr', cell: (c) => (c.delta < 0 ? `${amount(l, -c.delta)} given back` : `${amount(l, c.delta)} added`) },
          { name: 'Reason', width: '1fr', cell: (c) => c.reason },
          { name: 'By', width: '1fr', cell: (c) => members.data?.items.find((m) => m.id === c.actor)?.display_name ?? <>{humanize(c.source)} <span className="font-mono text-xs break-all text-muted-foreground">{c.actor}</span></> },
        ]} />
      </section>
    </div>
  )
}

export function LimitHistory({ limit, about }: Props) {
  return (
    <Dialog>
      <DialogTrigger render={<Button variant="outline" size="sm" />}>History<span className="sr-only"> {about}</span></DialogTrigger>
      <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-xl">
        <DialogHeader><DialogTitle>History of the {about}</DialogTitle><DialogDescription>{describeLimit(limit)}. The latest comes first.</DialogDescription></DialogHeader>
        <History limit={limit} />
      </DialogContent>
    </Dialog>
  )
}
