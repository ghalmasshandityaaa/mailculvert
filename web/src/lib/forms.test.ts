import { expect, test } from 'vitest'
import { ApiError } from './api'
import { fieldOf, readAccount, readFields, type KindField } from './forms'
import type { Account, ProviderManifest } from './types'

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

test('a stored secret is asked for again when the account goes to another server, and only then', () => {
  const own = (name: string, transport: string | null, secret = false): ProviderManifest['fields'][number] => ({ name, label: name, kind: 'text', required: false, secret, transport, options: [] })
  const manifest: ProviderManifest = { kind: 'x', name: 'X', transports: ['http', 'smtp'], capture_only: false, usage: null, verification: '', fields: [own('transport', null), own('region', null), own('tag', null), own('api_key', 'http', true), own('smtp_key', 'smtp', true), own('webhook_secret', null, true)] }
  const account = { settings: { transport: 'http', region: 'eu', allow_internal_destination: true }, secrets_set: ['api_key', 'webhook_secret'] } as unknown as Account
  const read = (values: Record<string, string>) => {
    try {
      return readAccount(manifest, form({ 'settings.transport': 'http', 'settings.region': 'eu', senders: '@a.example, b@a.example', max_concurrency: '5', ...values }), account)
    } catch (error) {
      return (error as ApiError).errors.map((e) => e.path)
    }
  }
  expect(read({ 'settings.tag': 'new' })).toMatchObject({ settings: { transport: 'http', region: 'eu', tag: 'new' }, secrets: {}, senders: ['@a.example', 'b@a.example'] })
  expect(read({ 'settings.region': 'us' })).toEqual(['secrets.api_key'])
  expect(read({ 'settings.region': 'us', 'secrets.api_key': 'k' })).toMatchObject({ secrets: { api_key: 'k' } })
  expect(read({ 'settings.transport': 'smtp', 'secrets.smtp_key': 'k' })).toMatchObject({ settings: { transport: 'smtp' }, secrets: { smtp_key: 'k' } })
  expect(read({ 'remove.webhook_secret': 'on' })).toMatchObject({ secrets: { webhook_secret: '' } })
})
