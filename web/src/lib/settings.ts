import { queryOptions } from '@tanstack/react-query'
import { api } from './api'
import { formatBytes } from './format'
import type { CurrentSettings, GatewaySettings } from './types'

export const settingsQuery = queryOptions({ queryKey: ['settings'], queryFn: () => api<CurrentSettings>('/settings') })

const sizes = { days: 86_400, hours: 3600, minutes: 60, seconds: 1, MiB: 1024 ** 2, '': 1 }
type Unit = keyof typeof sizes

/** One setting. Limits and default are in the unit of the API, and the form asks for `unit`. */
export type SettingField = {
  /** Section and name, as in the API. */
  path: string
  label: string
  unit: Unit
  /** Seconds, bytes or things in one unit of the API. */
  factor: number
  min: number
  max: number
  usual: number | string
  hint?: string
  /** What a value without a number means. */
  never?: string
  /** What 0 means. */
  zero?: string
}
export type SettingGroup = { title: string; text: string; fields: SettingField[] }

const days = (name: string, label: string, min: number, max: number, usual: number, more: Partial<SettingField> = {}): SettingField => ({ path: `retention.${name}`, label, unit: 'days', factor: 86_400, min, max, usual, ...more })
const count = (path: string, label: string, min: number, max: number, usual: number, hint: string): SettingField => ({ path, label, unit: '', factor: 1, min, max, usual, hint })
const time = (path: string, label: string, unit: Unit, min: number, max: number, usual: number, hint: string): SettingField => ({ path, label, unit, factor: 1, min, max, usual, hint })

// shortcut: the limits and defaults are those of crates/mailculvert-domain/src/settings.rs, and the server still checks. Read them from the API once it gives them.
export const settingGroups: SettingGroup[] = [
  { title: 'How long things are kept', text: 'What is older is deleted for good. Mail that is not finished stays.', fields: [
    days('body_days', 'Content of messages', 1, 3650, 30, { hint: 'After that, a message can no longer be opened or replayed.' }),
    days('history_days', 'Messages and their history', 2, 3650, 90, { hint: 'Recipients, attempts and events. Not shorter than the content.' }),
    days('quarantine_days', 'Refused messages of sources', 1, 365, 30, { hint: 'Only the reason and the size are stored.' }),
    days('sign_in_days', 'Sign-ins of members', 1, 3650, 90),
    days('log_days', 'Log files', 1, 365, 14),
    days('audit_days', 'Audit trail', 90, 3650, 730, { never: 'For ever' }),
  ] },
  { title: 'Delivery', text: 'How mail is handed to the providers.', fields: [
    count('delivery.workers', 'Messages handled at the same time', 2, 1024, 32, 'In each gateway.'),
    time('delivery.connect_timeout_seconds', 'Time to connect', 'seconds', 3, 18, 15, 'Then the attempt has failed.'),
    time('delivery.attempt_timeout_seconds', 'Time for one attempt', 'minutes', 900, 7200, 3600, 'An attempt that is cut off can end with an unknown outcome.'),
    count('delivery.default_max_attempts', 'Attempts for each message', 1, 100, 12, 'For routing policies that do not set their own number.'),
    time('delivery.default_max_elapsed_seconds', 'Keep trying for', 'hours', 60, 30 * 86_400, 4 * 86_400, 'For routing policies that do not set their own time.'),
  ] },
  { title: 'Limits for incoming mail', text: 'They count in each gateway. Connections that are open keep the limits they began with.', fields: [
    { path: 'delivery.max_message_bytes', label: 'Largest message', unit: 'MiB', factor: 1, min: 64 * 1024, max: 100 * 1024 ** 2, usual: 32 * 1024 ** 2, hint: 'With all attachments, as it is sent.' },
    { path: 'delivery.disk_reserve_mb', label: 'Disk space to keep free', unit: 'MiB', factor: 1024 ** 2, min: 0, max: 1024 ** 2, usual: 512, zero: 'Not checked', hint: 'With less free space, new mail is refused for the time being. 0 turns this off.' },
    count('smtp.max_sessions', 'SMTP connections', 1, 10_000, 512, 'At the same time.'),
    count('smtp.max_sessions_per_address', 'SMTP connections from one address', 1, 10_000, 64, 'Not more than all connections together.'),
    time('smtp.sign_in_timeout_seconds', 'Time to sign in', 'seconds', 10, 300, 60, 'For a new SMTP connection.'),
    time('smtp.command_timeout_seconds', 'Wait for the next command', 'minutes', 30, 1800, 300, 'Then the connection is closed.'),
    time('smtp.data_timeout_seconds', 'Wait for more of a message', 'minutes', 30, 1800, 180, 'Then the connection is closed, and the message is not taken.'),
    time('smtp.message_timeout_seconds', 'Time for a whole message', 'minutes', 60, 7200, 1800, 'From its first to its last part.'),
  ] },
  { title: 'Dashboard sessions', text: 'When members have to sign in again.', fields: [
    { path: 'dashboard.session_idle_minutes', label: 'Without activity', unit: 'minutes', factor: 60, min: 5, max: 1440, usual: 60, hint: 'Not longer than the whole session.' },
    { path: 'dashboard.session_hours', label: 'At the latest', unit: 'hours', factor: 3600, min: 1, max: 24, usual: 12 },
  ] },
  { title: 'Time zone', text: 'The dashboard shows times in it. Quotas and maintenance windows have their own.', fields: [
    { path: 'dashboard.time_zone', label: 'Time zone', unit: '', factor: 1, min: 0, max: 0, usual: 'UTC' },
  ] },
]
export const isZoneField = (field: SettingField) => typeof field.usual === 'string'
export const findSetting = (path: string) => settingGroups.flatMap((g) => g.fields).find((f) => f.path === path)

export function settingOf(settings: GatewaySettings, path: string): unknown {
  const [section = '', name = ''] = path.split('.')
  return (settings as Record<string, Record<string, unknown>>)[section]?.[name]
}

/** A value with its unit, or a smaller one when it is not a whole number of them. */
export function saySetting(field: SettingField, value: unknown): string {
  if (value === null && field.never) return field.never
  if (typeof value !== 'number') return String(value)
  if (value === 0 && field.zero) return field.zero
  const total = value * field.factor
  if (field.unit === '') return total.toLocaleString()
  if (field.unit === 'MiB') return total % sizes.MiB === 0 ? `${(total / sizes.MiB).toLocaleString()} MiB` : formatBytes(total)
  const units = ['days', 'hours', 'minutes', 'seconds'] as const
  const unit = units.slice(units.indexOf(field.unit)).find((u) => total % sizes[u] === 0) ?? 'seconds'
  const number = total / sizes[unit]
  return `${number.toLocaleString()} ${number === 1 ? unit.slice(0, -1) : unit}`
}

/** A number of the API as the form shows it. */
export const inForm = (field: SettingField, value: number) => (value * field.factor) / sizes[field.unit]
export const isWhole = (field: SettingField) => field.factor === sizes[field.unit]

/** Only what differs from the settings, as the API takes it. */
export function readSettings(fields: SettingField[], form: FormData, settings: GatewaySettings): Record<string, Record<string, unknown>> {
  const changes: Record<string, Record<string, unknown>> = {}
  for (const field of fields) {
    const old = settingOf(settings, field.path)
    const text = String(form.get(field.path) ?? '')
    let value: unknown = text
    if (form.has(`${field.path}.never`)) value = null
    // A value that is no round number in this unit stays exactly as it is.
    else if (typeof old === 'number' && text === String(inForm(field, old))) value = old
    else if (!isZoneField(field)) value = Math.round((Number(text) * sizes[field.unit]) / field.factor)
    if (value === old) continue
    const [section = '', name = ''] = field.path.split('.')
    changes[section] = { ...changes[section], [name]: value }
  }
  return changes
}
