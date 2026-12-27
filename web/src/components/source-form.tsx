import { useState } from 'react'
import { CheckField, FormField, FormGroup, InputsDialog } from '@/components/change-dialog'
import { KindFields } from '@/components/kind-fields'
import { ChoiceField } from '@/components/choice-field'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { humanize } from '@/lib/format'
import { readFields } from '@/lib/forms'
import { useMay } from '@/lib/queries'
import type { Environment, Inputs, MessageClass, Source, SourceKind } from '@/lib/types'

const MIB = 1024 * 1024
const urgent: MessageClass[] = ['otp', 'authentication', 'reset']
const classes: MessageClass[] = [...urgent, 'transactional', 'notification', 'marketing']

function readSource(kind: SourceKind, form: FormData, stored?: Source) {
  const rate = form.get('rate_per_second')
  return {
    kind: kind.kind,
    name: form.get('name'),
    ...readFields(kind.fields, form, stored),
    senders: String(form.get('senders')).split(/[\s,]+/).filter(Boolean),
    null_sender: form.has('null_sender'),
    classes: form.getAll('classes'),
    max_size: Math.round(Number(form.get('max_size')) * MIB),
    max_recipients: Number(form.get('max_recipients')),
    concurrency: Number(form.get('concurrency')),
    prefetch: Number(form.get('prefetch')),
    rate_per_second: rate ? Number(rate) : null,
    allow_internal_destination: form.has('allow_internal_destination'),
  }
}

function SourceFields({ kind, source, scope }: { kind: SourceKind; source?: Source; scope: Record<string, string> }) {
  const canApprove = useMay('settings.manage')({})
  const canUrgent = useMay('class.high_priority')(scope)
  const offered = classes.filter((c) => canUrgent || !urgent.includes(c) || source?.classes.includes(c))
  return (
    <>
      <p className="text-sm text-muted-foreground">{kind.advice}</p>
      <FormField name="name" label="Name">{(c) => <Input {...c} required maxLength={100} autoComplete="off" defaultValue={source?.name ?? kind.name} />}</FormField>
      <KindFields fields={kind.fields} stored={source} />
      {canApprove ? (
        <CheckField name="allow_internal_destination" defaultChecked={source?.allow_internal_destination}
          label={kind.reads_local_file ? 'Allow reading this file on the disk of the gateway' : 'Allow a private network address'}
          hint={kind.reads_local_file ? 'Always needed for this kind.' : 'Applies only to this host and port. Also needed for a source without encryption.'} />
      ) : source?.allow_internal_destination ? (
        <><input type="hidden" name="allow_internal_destination" value="on" /><p className="text-sm text-warning">This source uses an address or a file that an instance administrator approved, so only an instance administrator can save changes.</p></>
      ) : kind.reads_local_file && <p className="text-sm text-warning">This kind reads a file on the disk of the gateway. Only an instance administrator can add it.</p>}
      <FormField name="senders" label="Allowed senders" hint="Addresses, or whole domains written as @example.com. Mail from any other sender is refused.">
        {(c) => <Textarea {...c} required rows={2} placeholder="@example.com" defaultValue={source?.senders.join('\n')} />}
      </FormField>
      <CheckField name="null_sender" label="Also allow an empty sender" hint="Bounces and automatic replies have none." defaultChecked={source?.null_sender} />
      <FormGroup name="classes" label="Allowed classes" hint={canUrgent ? undefined : 'You need the permission for urgent classes to offer one-time codes, sign-in mail and resets.'}>
        <div className="grid gap-x-4 gap-y-1 sm:grid-cols-2">{offered.map((c) => <label key={c} className="flex items-center gap-2 text-sm"><input type="checkbox" name="classes" value={c} defaultChecked={source ? source.classes.includes(c) : c === 'transactional'} className="accent-primary" /> {humanize(c)}</label>)}</div>
      </FormGroup>
      <div className="grid gap-3 sm:grid-cols-2">
        <FormField name="max_size" label="Largest message in MiB">{(c) => <Input {...c} type="number" required step="any" min={0.000001} max={100} defaultValue={(source?.max_size ?? 25 * MIB) / MIB} />}</FormField>
        <FormField name="max_recipients" label="Recipients per message">{(c) => <Input {...c} type="number" required min={1} max={1000} defaultValue={source?.max_recipients ?? 100} />}</FormField>
        <FormField name="concurrency" label="Stored at the same time">{(c) => <Input {...c} type="number" required min={1} max={100} defaultValue={source?.concurrency ?? 4} />}</FormField>
        <FormField name="prefetch" label="Taken in advance" hint="At least as many as are stored at the same time. Fewer are taken when large messages could fill the memory.">{(c) => <Input {...c} type="number" required min={1} max={1000} defaultValue={source?.prefetch ?? 20} />}</FormField>
        <FormField name="rate_per_second" label="Messages per second (optional)" hint="Without a number there is no limit.">{(c) => <Input {...c} type="number" min={1} max={10000} defaultValue={source?.rate_per_second ?? undefined} />}</FormField>
      </div>
    </>
  )
}

export function EditSource({ source, kind, version }: { source: Source; kind: SourceKind; version: number }) {
  return (
    <InputsDialog wide size="default" trigger="Edit" title={`Change ${source.name}`} confirm="Save" version={version} description="It applies within seconds, without a restart."
      changes={(form) => [{ action: 'edit', id: source.id, source: readSource(kind, form, source) }]} done={() => `${source.name} saved`}>
      <SourceFields kind={kind} source={source} scope={{ workspace_id: source.workspace_id, project_id: source.project_id, environment: source.environment }} />
    </InputsDialog>
  )
}

function NewSourceFields({ kinds, scope }: { kinds: SourceKind[]; scope: Record<string, string> }) {
  const [code, setCode] = useState(kinds[0]?.kind)
  const kind = kinds.find((k) => k.kind === code)
  return (
    <>
      <FormField name="kind" label="Kind">{(c) => <ChoiceField {...c} value={code} onValueChange={(selected) => setCode(selected)}>{kinds.map((k) => <option key={k.kind} value={k.kind}>{k.name}</option>)}</ChoiceField>}</FormField>
      {kind && <SourceFields key={kind.kind} kind={kind} scope={scope} />}
      <CheckField name="enabled" label="Turn it on at once" hint="Leave this off to test the connection first." />
    </>
  )
}

export function AddSource({ inputs, kinds, scope, place, onAdded }: { inputs: Inputs; kinds: SourceKind[]; scope: { workspace_id: string; project_id: string; environment: Environment }; place: string; onAdded: (id: string) => void }) {
  return (
    <InputsDialog wide size="default" trigger="Add source" title="Add an email source" confirm="Add" version={inputs.version} description={`Its messages belong to ${place}. This cannot change later.`}
      changes={(form) => {
        const kind = kinds.find((k) => k.kind === form.get('kind'))
        return kind ? [{ action: 'create', project_id: scope.project_id, environment: scope.environment, enabled: form.has('enabled'), source: readSource(kind, form) }] : []
      }}
      done={(next) => {
        const added = next.sources.find((s) => !inputs.sources.some((old) => old.id === s.id))
        if (added) onAdded(added.id)
        return added ? `${added.name} added` : 'Source added'
      }}>
      <NewSourceFields kinds={kinds} scope={scope} />
    </InputsDialog>
  )
}
