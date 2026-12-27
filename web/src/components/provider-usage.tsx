import { CheckField, FormDialog, FormField, ReasonField } from '@/components/change-dialog'
import { ChoiceField } from '@/components/choice-field'
import { DateField } from '@/components/date-field'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatAge, readLocalTime } from '@/lib/format'
import { amount, isCountedByProvider } from '@/lib/limits'
import type { ProviderManifest, QuotaLimit } from '@/lib/types'

type Reading = NonNullable<QuotaLimit['provider_reading']>
const trouble: Partial<Record<Reading['state'], string>> = {
  no_match: 'The provider counts for another period than this limit, so its number is not used.',
  forbidden: 'The provider refuses to tell how much it counts.',
  unreachable: 'The provider did not answer when asked how much it counts.',
  unreadable: 'The provider answered, but its number could not be read.',
}

function Asked({ reading: r, provider }: { reading: Reading; provider?: ProviderManifest }) {
  const last = r.read_at ? `Last number ${formatAge(r.read_at)}.` : 'No number yet.'
  const next = r.next_at && `Next try ${formatAge(r.next_at)}`
  if (r.state === 'read') return <>{provider?.name ?? 'The provider'} is asked regularly. {last}</>
  if (r.state === 'waiting') return <>{provider?.name ?? 'The provider'} has not been asked yet.</>
  return <span className="text-warning">{trouble[r.state]} {r.detail && `It said: ${r.detail} `}{r.state === 'forbidden' && provider?.usage?.permission && `It needs ${provider.usage.permission}. `}{last} {next}</span>
}

/** What the provider counts of a limit besides our own mail, and how the gateway knows. */
export function ProviderUsage({ limit: l, provider, canChange }: { limit: QuotaLimit; provider?: ProviderManifest; canChange: boolean }) {
  if (l.is_shared || !isCountedByProvider(l)) return null
  const [others, kept] = [l.elsewhere ?? 0, l.kept_free ?? 0]
  return (
    <div className="mt-1 space-y-0.5 text-xs text-muted-foreground empty:hidden">
      {(others > 0 || kept > 0) && <p>{amount(l, l.consumed ?? 0)} sent here, {amount(l, others)} used by others{kept > 0 && `, ${amount(l, kept)} kept free for them`}</p>}
      {l.provider_reading
        ? <p><Asked reading={l.provider_reading} provider={provider} /></p>
        : provider && <p>{provider.name} is not asked how much it counts.{canChange && ` Turn it on under Edit${provider.usage?.permission ? `. It needs ${provider.usage.permission}` : ''}.`}</p>}
    </div>
  )
}

/** For the form that changes a limit. */
export function ProviderFields({ limit: l, provider }: { limit: QuotaLimit; provider?: ProviderManifest }) {
  if (!isCountedByProvider(l)) return null
  const permission = provider?.usage?.permission
  return (
    <>
      <FormField name="kept_free" label={`Kept free for others (${l.unit})`} hint="For those who send through the same provider account without this gateway. What they use is taken from it first.">
        {(c) => <Input {...c} type="number" min={0} required defaultValue={l.kept_free ?? 0} />}
      </FormField>
      {provider && <CheckField name="follows_provider" defaultChecked={l.provider_reading !== null} label={`Ask ${provider.name} regularly how much it counts`}
        hint={permission ? `Sending works without it, but asking needs ${permission}. Add that at the provider first.` : 'The credentials that send are enough for it.'} />}
    </>
  )
}

export function EnterUsage({ limit: l, about }: { limit: QuotaLimit; about: string }) {
  return (
    <FormDialog<QuotaLimit> trigger="Enter usage" about={about} title="Enter what the provider shows" confirm="Save"
      description="Use it when others send through the same provider account. Look up the number for the current period at the provider. The gateway then sends no more than either side allows."
      run={(form) => {
        const readAt = String(form.get('read_at'))
        return api<QuotaLimit>(`/limits/${l.id}/readings`, { method: 'POST', body: { [String(form.get('shows'))]: Number(form.get('used')), ...(readAt && { read_at: readLocalTime(readAt) }), reason: form.get('reason') } })
      }}
      done={(saved) => `Saved. Others used ${amount(saved, saved.elsewhere ?? 0)} besides what was sent here.`}>
      <FormField name="shows" label="The provider shows what is">{(c) => <ChoiceField {...c}><option value="used">Used</option><option value="remaining">Left</option></ChoiceField>}</FormField>
      <FormField name="used" label={`Number (${l.unit})`}>{(c) => <Input {...c} type="number" min={0} required />}</FormField>
      <FormField name="read_at" label="Seen at (optional)" hint="At most a day ago. Leave it empty if you look at it now.">{(c) => <DateField {...c} type="datetime-local" />}</FormField>
      <ReasonField />
    </FormDialog>
  )
}
