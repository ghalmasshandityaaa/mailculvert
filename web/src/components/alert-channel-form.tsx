import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { ScopeField } from '@/components/alert-rule-form'
import { AlertsDialog, CheckField, FormField } from '@/components/change-dialog'
import { KindFields } from '@/components/kind-fields'
import { ChoiceField } from '@/components/choice-field'
import { Input } from '@/components/ui/input'
import { api, ApiError } from '@/lib/api'
import { readFields } from '@/lib/forms'
import { projectsQuery, useMay } from '@/lib/queries'
import type { AlertChannel, AlertChannelKind, AlertChannelTest, Alerting, AlertScope } from '@/lib/types'

// Nobody should have to type an identifier: the project is chosen by its name and says which workspace.
const isPlace = (name: string) => name === 'workspace_id' || name === 'project_id'

function ChannelFields({ channel, kinds, scopes }: { channel?: AlertChannel; kinds: AlertChannelKind[]; scopes: AlertScope[] }) {
  const projects = useQuery(projectsQuery)
  const canApprove = useMay('settings.manage')({})
  const [scope, setScope] = useState<AlertScope>(channel?.scope ?? scopes[0] ?? {})
  const [code, setCode] = useState(channel?.kind ?? kinds[0]?.kind)
  const kind = kinds.find((k) => k.kind === code)
  if (!kind) return null
  const old = channel?.settings.project_id
  const inside = projects.data?.items.filter((p) => (!scope.workspace_id || p.workspace_id === scope.workspace_id) && (!scope.project_id || p.id === scope.project_id)) ?? []
  return (
    <>
      {!channel && <FormField name="kind" label="Kind">{(c) => <ChoiceField {...c} value={code} onValueChange={(selected) => setCode(selected as typeof code)}>{kinds.map((k) => <option key={k.kind} value={k.kind}>{k.name}</option>)}</ChoiceField>}</FormField>}
      <p className="text-sm text-muted-foreground">{kind.advice}</p>
      <FormField name="name" label="Name">{(c) => <Input {...c} required maxLength={100} autoComplete="off" defaultValue={channel?.name} />}</FormField>
      {!channel && <ScopeField scopes={scopes} value={scope} onChange={setScope} />}
      <input type="hidden" name="place" value={JSON.stringify(scope)} />
      {kind.fields.some((f) => f.name === 'project_id') && (
        <FormField name="settings.project_id" label="Project">
          {(c) => (
            <ChoiceField {...c} required defaultValue={typeof old === 'string' ? old : undefined}>
              {inside.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              {typeof old === 'string' && !inside.some((p) => p.id === old) && <option value={old}>The project that is set now</option>}
            </ChoiceField>
          )}
        </FormField>
      )}
      <KindFields key={kind.kind} fields={kind.fields.filter((f) => !isPlace(f.name))} stored={channel} />
      {kind.may_be_internal && (canApprove
        ? <CheckField name="allow_internal_destination" defaultChecked={channel?.allow_internal_destination} label="Allow a private network address" hint="Applies only to this host and port." />
        : channel?.allow_internal_destination && <><input type="hidden" name="allow_internal_destination" value="on" /><p className="text-sm text-warning">An instance administrator approved its private address, so only an instance administrator can save changes.</p></>)}
    </>
  )
}

export function ChannelDialog({ channel, alerting, kinds, scopes }: { channel?: AlertChannel; alerting: Alerting; kinds: AlertChannelKind[]; scopes: AlertScope[] }) {
  const projects = useQuery(projectsQuery)
  return (
    <AlertsDialog wide size={channel ? 'sm' : 'default'} trigger={channel ? 'Edit' : 'Add channel'} about={channel?.name} title={channel ? `Change ${channel.name}` : 'Add a channel'} confirm="Save" version={alerting.version}
      description={channel ? 'Rules that use it send through the new settings at once.' : 'A channel leads to one chat, one address of a program, or one mail server. Rules name the channels they use.'}
      changes={(form) => {
        const kind = kinds.find((k) => k.kind === (channel?.kind ?? form.get('kind')))
        if (!kind) return []
        const project = String(form.get('settings.project_id') ?? '')
        if (project) form.set('settings.workspace_id', projects.data?.items.find((p) => p.id === project)?.workspace_id ?? String(channel?.settings.workspace_id ?? ''))
        return [{
          action: 'put_channel', ...(channel && { id: channel.id }), ...(JSON.parse(String(form.get('place'))) as AlertScope), kind: kind.kind, name: form.get('name'),
          ...readFields(kind.fields, form, channel), allow_internal_destination: form.has('allow_internal_destination'),
        }]
      }}
      done={() => 'Channel saved'}>
      <ChannelFields channel={channel} kinds={kinds} scopes={scopes} />
    </AlertsDialog>
  )
}

export function TestChannel({ channel, isEmail }: { channel: AlertChannel; isEmail: boolean }) {
  return (
    <ActionDialog trigger="Test" about={channel.name} title={`Test ${channel.name}`} confirm="Send a test notice" description="Sends one notice now. It does not count towards the hourly limit."
      run={async (form) => {
        const result = await api<AlertChannelTest>(`/alert-channels/${channel.id}/test`, { method: 'POST', body: isEmail ? { address: form.get('address') } : {} })
        if (!result.arrived) throw new ApiError(200, 'not_arrived', `The notice was not sent: ${result.trouble ?? 'the reason is not known.'}`, null)
      }}
      done={() => (channel.kind === 'gateway' ? 'The gateway took the test notice into its queue. Check that it arrives.' : 'The service accepted the test notice. Check that it arrives.')}>
      {isEmail && <FormField name="address" label="Send to">{(c) => <Input {...c} type="email" required autoComplete="email" />}</FormField>}
    </ActionDialog>
  )
}
