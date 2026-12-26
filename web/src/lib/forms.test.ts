import { expect, test } from 'vitest'
import { fieldOf, readFields, type KindField } from './forms'

const field = (name: string, extra: Partial<KindField> = {}): KindField => ({ name, label: name, kind: 'text', required: true, secret: false, options: [], ...extra })
const fields = [field('host'), field('port', { kind: 'port', required: false, default: '5671' }), field('ca', { kind: 'certificates', required: false }), field('password', { secret: true }), field('old', { secret: true, required: false })]
const form = (values: Record<string, string>) => {
  const data = new FormData()
  for (const [name, value] of Object.entries(values)) data.set(name, value)
  return data
}
const stored = { settings: { host: 'mq.example.com', ca: 'one\r\ntwo\r\n' }, secrets_set: ['password', 'old'] }
const same = { 'settings.host': 'mq.example.com', 'settings.port': '5671', 'settings.ca': 'one\ntwo\n', 'secrets.password': '', 'secrets.old': '' }

test('an untouched form gives back the stored settings exactly, and no secrets', () => {
  expect(readFields(fields, form(same), stored)).toEqual({ settings: stored.settings })
})

test('a new source leaves defaults and empty fields out and sends numbers as numbers', () => {
  expect(readFields(fields, form({ 'settings.host': ' mq ', 'settings.port': '5671', 'secrets.password': ' s ' }))).toEqual({ settings: { host: 'mq' }, secrets: { password: ' s ' } })
  expect(readFields(fields, form({ 'settings.host': 'mq', 'settings.port': '5672' })).settings).toEqual({ host: 'mq', port: 5672 })
})

test('a stored secret is removed only when asked to, and a new one wins over that', () => {
  const secrets = (values: Record<string, string>) => readFields(fields, form({ ...same, ...values }), stored).secrets
  expect(secrets({ 'settings.host': 'other' })).toBeUndefined()
  expect(secrets({ 'remove.old': 'on' })).toEqual({ old: null })
  expect(secrets({ 'secrets.password': 'new', 'remove.old': 'on' })).toEqual({ password: 'new', old: null })
  expect(secrets({ 'secrets.old': 'new', 'remove.old': 'on' })).toEqual({ old: 'new' })
})

test('a path in the request leads to its control', () => {
  expect(fieldOf('changes[0].source.settings.host')).toBe('settings.host')
  expect(fieldOf('changes[2].source.senders[1]')).toBe('senders')
  expect(fieldOf('changes[0].hold_seconds')).toBe('hold_seconds')
})
