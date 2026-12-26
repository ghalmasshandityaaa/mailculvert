import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { X } from 'lucide-react'
import { AlertsDialog, CheckField, FormField, FormGroup } from '@/components/change-dialog'
import { NativeSelect } from '@/components/native-select'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { conditions, placeName, putRule, readCondition, roleName, sameScope, type Role } from '@/lib/alerting'
import { api, query } from '@/lib/api'
import { projectsQuery, useCan } from '@/lib/queries'
import { builtinRoles } from '@/lib/roles'
import type { AlertChannel, AlertChannelKind, AlertCondition, Alerting, AlertRule, AlertScope, AlertTarget, CustomRole, Page } from '@/lib/types'

/** Where something applies. It is chosen once, because channels and rules find each other by it. */
export function ScopeField({ scopes, value, onChange }: { scopes: AlertScope[]; value: AlertScope; onChange: (scope: AlertScope) => void }) {
  const projects = useQuery(projectsQuery)
  return (
    <FormField name="scope" label="Applies to" hint="This cannot change later. A rule can use only channels of exactly the same place.">
      {(c) => <NativeSelect {...c} value={JSON.stringify(value)} onChange={(e) => onChange(JSON.parse(e.target.value) as AlertScope)}>{scopes.map((s) => <option key={JSON.stringify(s)} value={JSON.stringify(s)}>{placeName(s, projects.data?.items ?? [])}</option>)}</NativeSelect>}
    </FormField>
  )
}

/** Custom roles only where the person may list them. */
function useRoles(workspaceId: string | undefined, used: AlertTarget[]): Role[] {
  const canList = useCan('member.manage')
  const custom = useQuery({ queryKey: ['roles', workspaceId], enabled: canList, queryFn: () => api<Page<CustomRole>>(`/roles${query({ workspace_id: workspaceId })}`) })
  const roles: Role[] = [
    ...builtinRoles.map((r) => ({ builtin: r.value })),
    ...(custom.data?.items.map((r) => ({ custom: { workspace: r.workspace_id, name: r.name } })) ?? []),
  ]
  const known = new Set(roles.map((r) => JSON.stringify(r)))
  return [...roles, ...used.flatMap((t) => (t.kind === 'members' && !known.has(JSON.stringify(t.role)) ? [t.role] : []))]
}

function Targets({ name, label, initial, channels, kinds, workspaceId }: { name: string; label: string; initial: AlertTarget[]; channels: AlertChannel[]; kinds: AlertChannelKind[]; workspaceId: string | undefined }) {
  const [inApp, setInApp] = useState(initial.some((t) => t.kind === 'in_app'))
  const [others, setOthers] = useState(initial.filter((t) => t.kind !== 'in_app'))
  const roles = useRoles(workspaceId, initial)
  const isEmail = (id: string) => kinds.find((k) => k.kind === channels.find((c) => c.id === id)?.kind)?.is_email ?? false
  const fresh = (channel: string): (typeof others)[number] => (isEmail(channel) ? { kind: 'contact', channel, address: '' } : { kind: 'channel', channel })
  const change = (index: number, target: (typeof others)[number]) => setOthers(others.map((t, i) => (i === index ? target : t)))
  const targets: AlertTarget[] = [...(inApp ? [{ kind: 'in_app' } as const] : []), ...others]
  const first = channels[0]
  return (
    <FormGroup name={name} label={label}>
      <input type="hidden" name={name} value={JSON.stringify(targets)} />
      <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={inApp} onChange={(e) => setInApp(e.target.checked)} className="accent-primary" /> In the dashboard, for everybody who may see the incident</label>
      {others.map((target, i) => (
        <div key={i} role="group" aria-label={`${label}, channel ${i + 1}`} className="flex items-start gap-2 border-t pt-2">
          <div className="grid min-w-0 flex-1 gap-2 sm:grid-cols-2">
            <NativeSelect aria-label="Channel" value={target.channel} onChange={(e) => change(i, fresh(e.target.value))}>{channels.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</NativeSelect>
            {target.kind !== 'channel' && (
              <>
                <NativeSelect aria-label="Send to" value={target.kind} onChange={(e) => change(i, e.target.value === 'contact' ? { kind: 'contact', channel: target.channel, address: '' } : { kind: 'members', channel: target.channel, role: { builtin: 'operator' } })}>
                  <option value="contact">One address</option>
                  <option value="members">Everybody with a role</option>
                </NativeSelect>
                {target.kind === 'contact'
                  ? <Input aria-label="Address" type="email" required autoComplete="off" placeholder="oncall@example.com" className="sm:col-span-2" value={target.address} onChange={(e) => change(i, { ...target, address: e.target.value })} />
                  : <NativeSelect aria-label="Role" className="sm:col-span-2" value={JSON.stringify(target.role)} onChange={(e) => change(i, { ...target, role: JSON.parse(e.target.value) as Role })}>{roles.map((r) => <option key={JSON.stringify(r)} value={JSON.stringify(r)}>{roleName(r)}</option>)}</NativeSelect>}
              </>
            )}
          </div>
          <Button type="button" variant="ghost" size="icon" aria-label={`Take channel ${i + 1} out`} onClick={() => setOthers(others.filter((_, other) => other !== i))}><X aria-hidden /></Button>
        </div>
      ))}
      {first
        ? <Button type="button" variant="outline" size="sm" onClick={() => setOthers([...others, fresh(first.id)])}>Add a channel</Button>
        : <p className="text-xs text-muted-foreground">There is no channel for this place yet. Add one under Channels to tell people outside the dashboard.</p>}
    </FormGroup>
  )
}

function ConditionFields({ initial }: { initial?: AlertCondition }) {
  const [kind, setKind] = useState<AlertCondition['kind']>(initial?.kind ?? 'quota_low')
  const meaning = conditions[kind]
  const stored = initial?.kind === kind ? (initial as Record<string, unknown>) : undefined
  return (
    <>
      <FormField name="condition" label="Opens when" hint={meaning.note}>
        {(c) => <NativeSelect {...c} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>{Object.entries(conditions).map(([value, { label }]) => <option key={value} value={value}>{label}</option>)}</NativeSelect>}
      </FormField>
      {meaning.fields.map((field) => {
        const scale = field.scale ?? 1
        const old = stored?.[field.name]
        const value = stored ? (typeof old === 'number' ? old / scale : typeof old === 'string' ? old : '') : typeof field.start === 'number' ? field.start / scale : field.start
        return (
          <FormField key={`${kind}.${field.name}`} name={`condition.${field.name}`} label={field.label}>
            {(c) => field.options
              ? <NativeSelect {...c} defaultValue={value}>{field.options.map(([code, text]) => <option key={code} value={code}>{text}</option>)}</NativeSelect>
              : <Input {...c} type="number" required={!field.optional} step={1 / scale} min={(field.min ?? 1) / scale} max={field.max === undefined ? undefined : field.max / scale} defaultValue={value} />}
          </FormField>
        )
      })}
    </>
  )
}

const WEEK = 7 * 24 * 60
const seconds = (form: FormData, name: string) => {
  const minutes = String(form.get(name) ?? '')
  return minutes === '' ? null : Math.round(Number(minutes) * 60)
}

function RuleFields({ rule, alerting, kinds, scopes }: { rule?: AlertRule; alerting: Alerting; kinds: AlertChannelKind[]; scopes: AlertScope[] }) {
  const [scope, setScope] = useState<AlertScope>(rule?.scope ?? scopes[0] ?? {})
  const [escalates, setEscalates] = useState(rule?.escalate_after_seconds != null)
  const place = JSON.stringify(scope)
  const targets = { channels: alerting.channels.filter((c) => sameScope(c.scope, scope)), kinds, workspaceId: scope.workspace_id }
  const minutes = (value: number | null | undefined) => (value == null ? undefined : value / 60)
  return (
    <>
      <FormField name="name" label="Name" hint="It appears in notices, so do not put anything confidential here.">{(c) => <Input {...c} required maxLength={100} autoComplete="off" defaultValue={rule?.name} />}</FormField>
      {!rule && <ScopeField scopes={scopes} value={scope} onChange={setScope} />}
      <ConditionFields initial={rule?.condition} />
      <div className="grid gap-3 sm:grid-cols-2">
        <FormField name="severity" label="Severity" hint="Critical notices also go out while the database is down.">{(c) => <NativeSelect {...c} defaultValue={rule?.severity ?? 'warning'}><option value="warning">Warning</option><option value="critical">Critical</option></NativeSelect>}</FormField>
        <FormField name="remind_every_seconds" label="Remind every (minutes, optional)" hint="Until somebody acknowledges it. At least 5.">{(c) => <Input {...c} type="number" step="any" min={5} max={WEEK} defaultValue={minutes(rule?.remind_every_seconds)} />}</FormField>
        <FormField name="hold_seconds" label="Holds for (minutes)" hint="A shorter trouble opens nothing.">{(c) => <Input {...c} type="number" step="any" min={0} max={WEEK} required defaultValue={minutes(rule?.hold_seconds) ?? 1} />}</FormField>
        <FormField name="clear_seconds" label="Clear for (minutes)" hint="Then the incident is resolved.">{(c) => <Input {...c} type="number" step="any" min={0} max={WEEK} required defaultValue={minutes(rule?.clear_seconds) ?? 10} />}</FormField>
      </div>
      <Targets key={`notify ${place}`} name="notify" label="Who is told" initial={rule?.notify ?? [{ kind: 'in_app' }]} {...targets} />
      <CheckField name="escalates" label="Tell others when nobody acknowledges it" checked={escalates} onChange={(e) => setEscalates(e.target.checked)} />
      {escalates && (
        <>
          <FormField name="escalate_after_seconds" label="After (minutes)" hint="Counted from the first notice.">{(c) => <Input {...c} type="number" step="any" min={1} max={WEEK} required defaultValue={minutes(rule?.escalate_after_seconds) ?? 15} />}</FormField>
          <Targets key={`escalate ${place}`} name="escalate_to" label="Who is told then" initial={rule?.escalate_to ?? []} {...targets} />
        </>
      )}
      <input type="hidden" name="place" value={place} />
    </>
  )
}

export function RuleDialog({ rule, alerting, kinds, scopes }: { rule?: AlertRule; alerting: Alerting; kinds: AlertChannelKind[]; scopes: AlertScope[] }) {
  return (
    <AlertsDialog wide size={rule ? 'sm' : 'default'} trigger={rule ? 'Edit' : 'Add rule'} about={rule?.name} title={rule ? `Change ${rule.name}` : 'Add an alert rule'} confirm="Save" version={alerting.version}
      description="When the condition holds, an incident opens and the people named here are told. When it stays clear, the incident is resolved."
      changes={(form) => [{
        action: 'put_rule', ...(rule && { id: rule.id }), ...(JSON.parse(String(form.get('place'))) as AlertScope),
        name: form.get('name'), enabled: rule?.enabled ?? true, severity: form.get('severity'), condition: readCondition(form),
        hold_seconds: seconds(form, 'hold_seconds'), clear_seconds: seconds(form, 'clear_seconds'), notify: JSON.parse(String(form.get('notify'))) as AlertTarget[],
        escalate_after_seconds: seconds(form, 'escalate_after_seconds'), escalate_to: form.has('escalate_to') ? (JSON.parse(String(form.get('escalate_to'))) as AlertTarget[]) : [],
        remind_every_seconds: seconds(form, 'remind_every_seconds'),
      }]}
      done={() => 'Rule saved'}>
      <RuleFields rule={rule} alerting={alerting} kinds={kinds} scopes={scopes} />
    </AlertsDialog>
  )
}

export function RuleSwitch({ rule, version }: { rule: AlertRule; version: number }) {
  return rule.enabled
    ? <AlertsDialog trigger="Disable" about={rule.name} title={`Disable ${rule.name}`} confirm="Disable" destructive version={version} description="Its open incidents end without a notice, and no new ones open." changes={() => [{ ...putRule(rule), enabled: false }]} done={() => `${rule.name} disabled`} />
    : <AlertsDialog trigger="Enable" about={rule.name} title={`Enable ${rule.name}`} confirm="Enable" version={version} description="It watches again at once. An incident opens when the condition has held long enough." changes={() => [{ ...putRule(rule), enabled: true }]} done={() => `${rule.name} enabled`} />
}
