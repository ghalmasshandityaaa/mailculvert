import type { SecretChanges, SourceField } from './types'

/** A field of a source kind or a channel kind. Channels know no defaults and no ranges. */
export type KindField = Pick<SourceField, 'name' | 'label' | 'kind' | 'required' | 'secret' | 'options'> & Partial<Pick<SourceField, 'default' | 'min' | 'max'>>
export type Stored = { settings: Record<string, unknown>; secrets_set: string[] }

/** The name of the control that a path such as `changes[0].source.senders[1]` is about. */
export const fieldOf = (path: string) => path.replace(/^changes\[\d+\]\.(source\.)?/, '').replace(/\[\d+\].*$/, '')
export const controlOf = (field: KindField) => `${field.secret ? 'secrets' : 'settings'}.${field.name}`

/** A text as a textarea gives it back, so that an untouched value compares as equal. */
export const shownText = (value: unknown) => (value === undefined || value === null ? '' : String(value).replace(/\r\n?/g, '\n'))

/** Settings and changed secrets from a form. The server asks about a stored secret that the settings no longer fit. */
export function readFields(fields: KindField[], form: FormData, stored?: Stored): { settings: Record<string, unknown>; secrets?: SecretChanges } {
  const settings: Record<string, unknown> = {}
  const secrets: SecretChanges = {}
  for (const field of fields) {
    const text = String(form.get(controlOf(field)) ?? '')
    const old = stored?.settings[field.name]
    if (field.secret) {
      if (text) secrets[field.name] = text
      else if (form.has(`remove.${field.name}`)) secrets[field.name] = null
    } else if (old !== undefined && shownText(old) === text) settings[field.name] = old
    else if (text.trim() && !(text === field.default && old === undefined)) settings[field.name] = field.kind === 'port' || field.kind === 'seconds' ? Number(text) : text.trim()
  }
  return Object.keys(secrets).length > 0 ? { settings, secrets } : { settings }
}
