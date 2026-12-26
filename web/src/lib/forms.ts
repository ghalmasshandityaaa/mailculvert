import { ApiError } from './api'
import type { Account, ProviderField, ProviderManifest, SecretChanges, SourceField } from './types'

/** A field of a source kind or a channel kind. Channels know no defaults and no ranges. */
export type KindField = Pick<SourceField, 'name' | 'label' | 'required' | 'secret' | 'options'> & { kind: SourceField['kind'] | ProviderField['kind'] } & Partial<Pick<SourceField, 'default' | 'min' | 'max'>>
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
    else if (text.trim() && !(text === field.default && old === undefined)) settings[field.name] = ['port', 'seconds', 'number'].includes(field.kind) ? Number(text) : text.trim()
  }
  return Object.keys(secrets).length > 0 ? { settings, secrets } : { settings }
}

/** The fields that exist for the connection that was chosen. */
export const fieldsFor = (manifest: ProviderManifest, transport: unknown) => manifest.fields.filter((f) => !f.transport || f.transport === transport)

// Settings that decide which server gets the secrets, as the server has them.
const destination = ['transport', 'host', 'port', 'server', 'region', 'endpoint', 'tenant']

/** The body of an account. The server never sends a stored secret to a new destination, so they are asked for here. */
export function readAccount(manifest: ProviderManifest, form: FormData, stored?: Account) {
  const fields = fieldsFor(manifest, form.get('settings.transport'))
  const { settings, secrets = {} } = readFields(fields, form, stored)
  if (stored && destination.some((name) => stored.settings[name] !== settings[name])) {
    const missing = fields.filter((f) => f.secret && f.name !== 'webhook_secret' && stored.secrets_set.includes(f.name) && !(f.name in secrets))
    if (missing.length > 0) throw new ApiError(422, 'validation_failed', '', null, missing.map((f) => ({ path: controlOf(f), code: 'required', message: 'The destination changes, so enter this again. A stored secret is never sent to another server.' })))
  }
  return {
    name: form.get('name'),
    settings,
    secrets: Object.fromEntries(Object.entries(secrets).map(([name, value]) => [name, value ?? ''])),
    senders: String(form.get('senders')).split(/[\s,]+/).filter(Boolean),
    max_concurrency: Number(form.get('max_concurrency')),
    allow_internal_destination: form.has('allow_internal_destination'),
  }
}
