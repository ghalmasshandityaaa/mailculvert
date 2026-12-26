import { useState } from 'react'
import { FormDialog, FormField } from '@/components/change-dialog'
import { NativeSelect } from '@/components/native-select'
import { Input } from '@/components/ui/input'
import { api, ApiError } from '@/lib/api'
import { localZone } from '@/lib/period'
import { findSetting, inForm, isWhole, isZoneField, readSettings, saySetting, settingOf, type SettingField, type SettingGroup } from '@/lib/settings'
import type { CurrentSettings, PolicyDifference, SettingsEffect, SettingsEffects } from '@/lib/types'

const plain = (value: unknown) => (value === null || value === undefined ? 'nothing' : typeof value === 'object' ? JSON.stringify(value) : String(value))

export function Differences({ items }: { items: PolicyDifference[] }) {
  return (
    <ul className="space-y-1">
      {items.map((d) => {
        const field = findSetting(d.path)
        const say = (value: unknown) => (field ? saySetting(field, value) : plain(value))
        return <li key={d.path} className="break-words">{field?.label ?? <code className="text-xs">{d.path}</code>}: {say(d.before)} becomes <span className="font-medium">{say(d.after)}</span></li>
      })}
    </ul>
  )
}

const inWords: Record<SettingsEffect['kind'], [one: string, more: string]> = {
  bodies_deleted: ['the content of # message', 'the content of # messages'],
  messages_deleted: ['# message with its history', '# messages with their history'],
  quarantine_deleted: ['# refused message of a source', '# refused messages of sources'],
  sign_ins_deleted: ['# recorded sign-in', '# recorded sign-ins'],
  audit_entries_deleted: ['# entry of the audit trail', '# entries of the audit trail'],
  sessions_ended: ['# open session of a member ends. That member has', '# open sessions of members end. These members have'],
}
const sayEffect = ({ kind, count }: SettingsEffect) => inWords[kind][count === 1 ? 0 : 1].replace('#', count.toLocaleString())

/** What new settings do to what is stored now. */
export function Effects({ effects, differences }: SettingsEffects) {
  const deleted = effects.filter((e) => e.kind !== 'sessions_ended')
  const ended = effects.find((e) => e.kind === 'sessions_ended')
  const logs = differences.find((d) => d.path === 'retention.log_days')
  const losesLogs = logs && Number(logs.after) < Number(logs.before)
  const isAboutKeeping = differences.some((d) => d.path.startsWith('retention.'))
  return (
    <>
      {deleted.length > 0 && (
        <div className="rounded border border-warning/50 bg-warning/10 p-3">
          <p className="font-medium">This is deleted for good, soon after you confirm:</p>
          <ul className="mt-1 list-disc pl-5">{deleted.map((e) => <li key={e.kind}>{sayEffect(e)}</li>)}</ul>
        </div>
      )}
      {losesLogs && <p>Log files older than {saySetting(findSetting('retention.log_days')!, logs.after)} are deleted too. How many is not known, because the gateway does not count them.</p>}
      {isAboutKeeping && deleted.length === 0 && !losesLogs && <p>Nothing that is stored now is deleted.</p>}
      {ended && <p>{sayEffect(ended)} to sign in again.</p>}
    </>
  )
}

const showEffects = (answer: SettingsEffects) => <><Differences items={answer.differences} /><Effects {...answer} /></>
async function previewOf(body: { changes: unknown } | { version: number }, nothing: string) {
  const answer = await api<SettingsEffects>('/settings/preview', { method: 'POST', body })
  if (answer.differences.length === 0) throw new ApiError(422, 'no_change', nothing, null)
  return answer
}
const saved = () => 'Settings saved. Every gateway uses them within seconds.'

function SettingInput({ field, current }: { field: SettingField; current: CurrentSettings }) {
  const value = settingOf(current.settings, field.path)
  const [isNever, setNever] = useState(value === null)
  const pin = current.pinned.find((p) => p.path === field.path)
  if (isZoneField(field)) {
    // The browser leaves UTC out of its list.
    const zones = [...new Set(['UTC', localZone, String(value), ...Intl.supportedValuesOf('timeZone')])]
    return <FormField name={field.path} label={field.label} hint={`Default: ${field.usual}. This browser is in ${localZone}.`}>{(c) => <NativeSelect {...c} defaultValue={String(value)}>{zones.map((z) => <option key={z} value={z}>{z}</option>)}</NativeSelect>}</FormField>
  }
  const say = (number: number) => saySetting(field, number)
  return (
    <div className="space-y-1.5">
      <FormField name={field.path} label={field.unit ? `${field.label} (${field.unit})` : field.label}
        hint={<>{field.hint} From {field.zero ? field.min : say(field.min)} to {say(field.max)}. Default: {saySetting(field, field.usual)}.{pin && <> The start-up key <code>{pin.key}</code> goes before it in this gateway, with {say(pin.value)}.</>}</>}>
        {(c) => <Input {...c} type="number" required disabled={isNever} step={isWhole(field) ? 1 : 'any'} min={inForm(field, field.min)} max={inForm(field, field.max)} defaultValue={inForm(field, typeof value === 'number' ? value : Number(field.usual))} />}
      </FormField>
      {field.never && <label className="flex items-center gap-2 text-sm"><input type="checkbox" name={`${field.path}.never`} checked={isNever} onChange={(e) => setNever(e.target.checked)} className="accent-primary" /> Keep it for ever</label>}
    </div>
  )
}

export function EditSettings({ group, current }: { group: SettingGroup; current: CurrentSettings }) {
  const changes = (form: FormData) => readSettings(group.fields, form, current.settings)
  return (
    <FormDialog<CurrentSettings, SettingsEffects> trigger="Edit" about={group.title} title={group.title} description={group.text} confirm="Save" wide version={current.version}
      review={{
        confirm: 'See what changes', show: showEffects,
        ask: (form) => previewOf({ changes: changes(form) }, 'Nothing is different yet. Change something first.'),
      }}
      run={(form) => api<CurrentSettings>('/settings', { method: 'PATCH', ifMatch: current.version, body: { changes: changes(form), reason: form.get('reason') } })} done={saved}>
      <div className="grid items-start gap-4 sm:grid-cols-2">{group.fields.map((f) => <SettingInput key={f.path} field={f} current={current} />)}</div>
    </FormDialog>
  )
}

/** `version` 0 are the defaults. */
export function RestoreSettings({ version, current }: { version: number; current: number }) {
  const what = version === 0 ? 'the defaults' : `version ${version}`
  return (
    <FormDialog<CurrentSettings, SettingsEffects> trigger={version === 0 ? 'Go back to the defaults' : 'Go back'} about={version === 0 ? undefined : `to ${what}`} title={`Go back to ${what}`} confirm="Go back" wide version={current}
      description="All settings get the values from then, as a new version. What was deleted since then does not come back."
      review={{ confirm: 'See what changes', show: showEffects, ask: () => previewOf({ version }, `The settings are already those of ${what}.`) }}
      run={(form) => api<CurrentSettings>(`/settings/versions/${version}/restore`, { method: 'POST', ifMatch: current, body: { reason: form.get('reason') } })} done={saved} />
  )
}
