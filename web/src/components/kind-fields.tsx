import { CheckField, FormField } from '@/components/change-dialog'
import { NativeSelect } from '@/components/native-select'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { controlOf, shownText, type KindField, type Stored } from '@/lib/forms'

/** The settings and secrets of one kind of source or channel, as the server describes them. */
export function KindFields({ fields, stored }: { fields: KindField[]; stored?: Stored }) {
  return fields.map((field) => {
    const isSet = field.secret && (stored?.secrets_set.includes(field.name) ?? false)
    const value = field.secret ? undefined : shownText(stored?.settings[field.name] ?? field.default)
    // The only number that a provider asks for.
    const isPort = field.kind === 'port' || field.kind === 'number'
    const optional = !field.required && !field.default
    const required = field.required && !isSet
    return (
      <div key={field.name} className="space-y-2">
        <FormField name={controlOf(field)} label={optional ? `${field.label} (optional)` : field.label}
          hint={isSet ? 'Set, and never shown. Leave it empty to keep it.' : field.kind === 'certificates' ? 'Certificates in PEM format, without a private key.' : undefined}>
          {(control) => field.kind === 'select' ? (
            <NativeSelect {...control} required={required} defaultValue={value}>
              {optional && <option value="">Not set</option>}
              {field.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </NativeSelect>
          ) : field.kind === 'certificates' ? (
            <Textarea {...control} required={required} rows={4} defaultValue={value} spellCheck={false} className="max-h-48 font-mono text-xs md:text-xs" />
          ) : (
            <Input {...control} required={required} defaultValue={value} autoComplete={field.secret ? 'new-password' : 'off'} type={field.secret ? 'password' : field.kind === 'text' ? 'text' : 'number'}
              min={isPort ? 1 : field.min ?? undefined} max={isPort ? 65535 : field.max ?? undefined} />
          )}
        </FormField>
        {isSet && !field.required && <CheckField name={`remove.${field.name}`} label={`Remove the stored ${field.label.toLowerCase()}`} />}
      </div>
    )
  })
}
