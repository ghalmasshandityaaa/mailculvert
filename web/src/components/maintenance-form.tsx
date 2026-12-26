import { useState } from 'react'
import { ScopeField } from '@/components/alert-rule-form'
import { AlertsDialog, FormField, FormGroup } from '@/components/change-dialog'
import { ChoiceField } from '@/components/choice-field'
import { DateField } from '@/components/date-field'
import { Input } from '@/components/ui/input'
import { weekdays } from '@/lib/alerting'
import { humanize } from '@/lib/format'
import type { AlertScope, MaintenanceWindow } from '@/lib/types'

function WindowFields({ window: old, scopes }: { window?: MaintenanceWindow; scopes: AlertScope[] }) {
  const [scope, setScope] = useState<AlertScope>(old?.scope ?? scopes[0] ?? {})
  const [repeats, setRepeats] = useState(old?.schedule.repeats ?? 'once')
  const s = old?.schedule.repeats === repeats ? old.schedule : undefined
  const here = Intl.DateTimeFormat().resolvedOptions().timeZone
  // The browser leaves UTC out of its list.
  const zones = [...new Set(['UTC', here, ...(old ? [old.zone] : []), ...Intl.supportedValuesOf('timeZone')])]
  const times = repeats === 'once' ? { type: 'datetime-local' as const, length: 16 } : { type: 'time' as const, length: 5 }
  return (
    <>
      <FormField name="name" label="Name">{(c) => <Input {...c} required maxLength={100} autoComplete="off" defaultValue={old?.name} />}</FormField>
      {!old && <ScopeField scopes={scopes} value={scope} onChange={setScope} />}
      <input type="hidden" name="place" value={JSON.stringify(scope)} />
      <FormField name="repeats" label="When">{(c) => <ChoiceField {...c} value={repeats} onValueChange={(selected) => setRepeats(selected as typeof repeats)}><option value="once">Once</option><option value="weekly">Every week</option></ChoiceField>}</FormField>
      {repeats === 'weekly' && (
        <FormGroup name="days" label="Days">
          <div className="flex flex-wrap gap-x-4 gap-y-1.5">{weekdays.map((d) => <label key={d} className="flex items-center gap-2 text-sm"><input type="checkbox" name="days" value={d} defaultChecked={s?.repeats === 'weekly' && s.days.includes(d)} className="accent-primary" /> {humanize(d)}</label>)}</div>
        </FormGroup>
      )}
      <div key={repeats} className="grid gap-3 sm:grid-cols-2">
        <FormField name="schedule" label="From">{(c) => <DateField {...c} type={times.type} required defaultValue={s?.from.slice(0, times.length)} />}</FormField>
        <FormField name="to" label="To" hint={repeats === 'weekly' ? 'An end before the start is on the next day.' : undefined}>{(c) => <DateField {...c} type={times.type} required defaultValue={s?.to.slice(0, times.length)} />}</FormField>
      </div>
      <FormField name="zone" label="Time zone" hint="The times are those of a clock there.">{(c) => <ChoiceField {...c} defaultValue={old?.zone ?? here}>{zones.map((z) => <option key={z} value={z}>{z}</option>)}</ChoiceField>}</FormField>
    </>
  )
}

export function WindowDialog({ window: old, version, scopes }: { window?: MaintenanceWindow; version: number; scopes: AlertScope[] }) {
  return (
    <AlertsDialog size={old ? 'sm' : 'default'} trigger={old ? 'Edit' : 'Add window'} about={old?.name} title={old ? `Change ${old.name}` : 'Add a maintenance window'} confirm="Save" version={version}
      description="Incidents are recorded as usual during a window, but nobody is told. What is still open at its end is told then."
      changes={(form) => {
        const [from, to] = [`${form.get('schedule')}:00`, `${form.get('to')}:00`]
        return [{
          action: 'put_window', ...(old && { id: old.id }), ...(JSON.parse(String(form.get('place'))) as AlertScope), name: form.get('name'), zone: form.get('zone'),
          schedule: form.get('repeats') === 'once' ? { repeats: 'once', from, to } : { repeats: 'weekly', days: form.getAll('days'), from, to },
        }]
      }}
      done={() => 'Maintenance window saved'}>
      <WindowFields window={old} scopes={scopes} />
    </AlertsDialog>
  )
}
