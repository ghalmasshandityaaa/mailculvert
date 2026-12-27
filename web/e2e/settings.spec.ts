import { readFile } from 'node:fs/promises'
import { expect, test, type Page, type Request } from '@playwright/test'
import { at, id, mockApi } from './fixtures'
import { certificate, current, values } from './fixtures-settings'
import { checkViews } from './views'

const settled = (page: Page) => page.getByRole('dialog').last().evaluate((node) => Promise.all(node.getAnimations().map((a) => a.finished)))
const problem = (status: number, code: string, detail: string, errors: unknown[] = []) => ({ status, contentType: 'application/problem+json', json: { status, code, detail, request_id: id('req', 1), errors } })
const isCall = (method: string, path: string) => (r: Request) => r.method() === method && r.url().endsWith(`/api/v1${path}`)
const file = (content: unknown) => ({ name: 'configuration.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(content)) })
const exported = { format: 1, names: { acc_a: { kind: 'account', name: 'Brevo marketing', inside: null } }, settings: values, accounts: [{ id: 'acc_a' }], policies: [], limits: [] }

async function edit(page: Page, group: string) {
  await page.getByRole('button', { name: `Edit ${group}` }).click()
  const dialog = page.getByRole('dialog', { name: group })
  await expect(dialog).toBeVisible()
  await settled(page)
  return dialog
}
async function shorten(page: Page) {
  const dialog = await edit(page, 'How long things are kept')
  await dialog.getByLabel('Content of messages (days)').fill('7')
  await dialog.getByRole('button', { name: 'See what changes' }).click()
  await expect(dialog.getByText('the content of 1,204 messages')).toBeVisible()
  return dialog
}
async function chooseFile(page: Page) {
  await page.getByRole('button', { name: 'Import' }).click()
  await page.getByLabel('File').setInputFiles(file(exported))
  await expect(page.getByText('configuration.json', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Check the file' }).click()
  await settled(page)
}
const wrongEntries = [
  { path: 'accounts[0].senders[0]', code: 'invalid', message: 'A sender is an address or a domain.' },
  { path: 'settings.retention.body_days', code: 'out_of_range', message: 'This must be from 1 to 3650.' },
]
const refuseFile = (page: Page, errors: unknown[]) => page.route('**/configuration/import/preview', (route) => route.fulfill(problem(422, 'validation_failed', 'The request is not valid.', errors)))
const managed = (page: Page) => page.route('**/api/v1/certificate', (route) => route.fulfill({ json: certificate() }))

checkViews([
  { name: 'settings-operation', path: '/settings?view=operation', ready: (p) => expect(p.getByText('This gateway uses 4')).toBeVisible() },
  { name: 'settings-edit', path: '/settings?view=operation', ready: async (p) => { await edit(p, 'How long things are kept') } },
  { name: 'settings-review', path: '/settings?view=operation', ready: async (p) => { await shorten(p) } },
  { name: 'settings-versions', path: '/settings?view=versions', ready: (p) => expect(p.getByText('Auditors want everything')).toBeVisible() },
  { name: 'settings-startup', path: '/settings?view=startup', ready: (p) => expect(p.getByText('does not count in this gateway')).toBeVisible() },
  { name: 'settings-file', path: '/settings?view=file', ready: (p) => expect(p.getByRole('heading', { name: 'Not in the file' })).toBeVisible() },
  { name: 'settings-import', path: '/settings?view=file', ready: async (p) => { await chooseFile(p); await expect(p.getByText('Created (2)')).toBeVisible() } },
  { name: 'settings-import-wrong', path: '/settings?view=file', ready: async (p) => { await refuseFile(p, wrongEntries); await chooseFile(p); await expect(p.getByText('What is wrong')).toBeVisible() } },
  { name: 'settings-certificate-off', path: '/settings?view=certificate', ready: (p) => expect(p.getByText('MAILCULVERT_ACME_NAMES')).toBeVisible() },
  { name: 'settings-certificate', path: '/settings?view=certificate', ready: async (p) => { await managed(p); await p.reload(); await expect(p.getByText('another server answered')).toBeVisible() } },
])

test('a shorter retention names what it deletes before it is saved, and only the change is sent', async ({ page }) => {
  await mockApi(page)
  const saved: Request[] = []
  await page.route('**/api/v1/settings', (route) => {
    if (route.request().method() !== 'PATCH') return route.fallback()
    saved.push(route.request())
    return route.fulfill({ json: current({ version: 4 }) })
  })
  await page.goto('/settings?view=operation')
  const dialog = await shorten(page)
  const answer = dialog.getByRole('group', { name: 'What this does' })
  await expect(answer).toBeFocused()
  await expect(answer).toContainText('Content of messages: 30 days becomes 7 days')
  await expect(answer).toContainText('1 entry of the audit trail')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog.getByLabel('Reason')).toBeFocused()
  expect(saved).toHaveLength(0)
  await dialog.getByRole('button', { name: 'Back' }).click()
  await expect(dialog.getByLabel('Content of messages (days)')).toBeFocused()
  await expect(dialog.getByLabel('Content of messages (days)')).toHaveValue('7')
  await dialog.getByRole('button', { name: 'See what changes' }).click()
  await dialog.getByLabel('Reason').fill('Less to keep')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(page.getByText('Settings saved.')).toBeVisible()
  expect(saved).toHaveLength(1)
  expect(saved[0]?.headers()['if-match']).toBe('"3"')
  expect(saved[0]?.postDataJSON()).toEqual({ changes: { retention: { body_days: 7 } }, reason: 'Less to keep' })
})

test('values are asked for in their unit and sent in that of the API, and an untouched one is not rounded', async ({ page }) => {
  await mockApi(page)
  await page.goto('/settings?view=operation')
  const dialog = await edit(page, 'Limits for incoming mail')
  await dialog.getByRole('button', { name: 'See what changes' }).click()
  await expect(dialog.getByRole('alert')).toContainText('Nothing is different yet')
  await dialog.getByLabel('Largest message (MiB)').fill('25.5')
  await dialog.getByLabel('Time for a whole message (minutes)').fill('45')
  const request = page.waitForRequest(isCall('POST', '/settings/preview'))
  await dialog.getByRole('button', { name: 'See what changes' }).click()
  expect((await request).postDataJSON()).toEqual({ changes: { delivery: { max_message_bytes: 26_738_688 }, smtp: { message_timeout_seconds: 2700 } } })
  await expect(dialog).toContainText('Time for a whole message: 30 minutes becomes 45 minutes')
})

test('a value that the server refuses is marked at its field', async ({ page }) => {
  await mockApi(page)
  await page.route('**/settings/preview', (route) => route.fulfill(problem(422, 'validation_failed', 'The request is not valid.', [{ path: 'retention.history_days', code: 'below_bodies', message: 'A body belongs to its message.' }])))
  await page.goto('/settings?view=operation')
  const dialog = await edit(page, 'How long things are kept')
  await dialog.getByLabel('Messages and their history (days)').fill('10')
  await dialog.getByRole('button', { name: 'See what changes' }).click()
  await expect(dialog.getByLabel('Messages and their history (days)')).toBeFocused()
  await expect(dialog.getByLabel('Messages and their history (days)')).toHaveAccessibleDescription(/A body belongs to its message/)
  await expect(dialog.getByRole('button', { name: 'Save' })).toHaveCount(0)
})

test('settings that somebody else changed meanwhile are not overwritten', async ({ page }) => {
  await mockApi(page)
  let version = 3
  await page.route('**/api/v1/settings', (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: current({ version }) })
    version = 4
    return route.fulfill(problem(412, 'conflict', 'Somebody changed this.'))
  })
  await page.goto('/settings?view=operation')
  const dialog = await shorten(page)
  await dialog.getByLabel('Reason').fill('Less to keep')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog.getByRole('alert')).toContainText('Somebody else changed this while the dialog was open, so nothing was saved.')
  await expect(page.getByText('Version 4, saved')).toBeAttached()
  // The dialog keeps the version that the person has seen.
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog.getByRole('alert')).toContainText('look at the new state')
})

test('going back shows what it does and makes a new version', async ({ page }) => {
  await mockApi(page)
  await page.goto('/settings?view=versions')
  await expect(page.getByRole('button', { name: 'Go back to version 3' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Go back to the defaults' })).toBeVisible()
  await page.getByRole('button', { name: 'Go back to version 1' }).click()
  const dialog = page.getByRole('dialog', { name: 'Go back to version 1' })
  await expect(dialog).toContainText('What was deleted since then does not come back.')
  const asked = page.waitForRequest(isCall('POST', '/settings/preview'))
  await dialog.getByRole('button', { name: 'See what changes' }).click()
  expect((await asked).postDataJSON()).toEqual({ version: 1 })
  await expect(dialog).toContainText('the content of 1,204 messages')
  await dialog.getByLabel('Reason').fill('Too many connections')
  await page.route('**/settings/versions/1/restore', (route) => route.fulfill({ json: current({ version: 4 }) }))
  const request = page.waitForRequest(isCall('POST', '/settings/versions/1/restore'))
  await dialog.getByRole('button', { name: 'Go back' }).click()
  expect((await request).headers()['if-match']).toBe('"3"')
  expect((await request).postDataJSON()).toEqual({ reason: 'Too many connections' })
  await expect(page.getByText('Settings saved.')).toBeVisible()
})

test('a file with a wrong entry names its place and cannot be imported', async ({ page }) => {
  await mockApi(page)
  await refuseFile(page, wrongEntries.slice(0, 1))
  const imported: Request[] = []
  page.on('request', (r) => { if (isCall('POST', '/configuration/import')(r)) imported.push(r) })
  await page.goto('/settings?view=file')
  await chooseFile(page)
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByLabel('File')).toHaveAccessibleDescription(/Nothing can be imported while one entry is wrong/)
  await expect(dialog.getByRole('list', { name: 'Wrong entries' })).toContainText('Account Brevo marketing accounts[0].senders[0]A sender is an address or a domain.')
  await expect(dialog.getByRole('button', { name: 'Import' })).toHaveCount(0)
  await expect(dialog.getByLabel('Reason')).toHaveCount(0)
  expect(imported).toEqual([])
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Import' }).click()
  await expect(dialog.getByText('What is wrong')).toHaveCount(0)
})

test('an import sends the file with the fingerprint of its preview', async ({ page }) => {
  await mockApi(page)
  await page.goto('/settings?view=file')
  await chooseFile(page)
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('New accounts are drafts')
  await expect(dialog).toContainText('the content of 870 messages')
  await dialog.getByLabel('Reason').fill('From staging')
  const request = page.waitForRequest(isCall('POST', '/configuration/import'))
  await dialog.getByRole('button', { name: 'Import' }).click()
  expect((await request).postDataJSON()).toEqual({ file: exported, fingerprint: 'f00d', reason: 'From staging' })
  await expect(page.getByText('Imported: 2 created, 2 changed')).toBeVisible()
})

test('the export is saved as a file', async ({ page }) => {
  await mockApi(page)
  await page.goto('/settings?view=file')
  await page.getByRole('button', { name: 'Export' }).click()
  const download = page.waitForEvent('download')
  await page.getByRole('dialog').getByRole('button', { name: 'Export' }).click()
  expect((await download).suggestedFilename()).toBe('mailculvert-configuration.json')
  expect(JSON.parse(await readFile(await (await download).path(), 'utf8'))).toMatchObject({ format: 1, settings: { retention: { body_days: 30 } } })
})

test('a renewal that the authority does not want yet says when the next attempt is', async ({ page }) => {
  await mockApi(page)
  await managed(page)
  await page.route('**/certificate/renew', (route) => route.fulfill(problem(429, 'rate_limited', 'Too many requests.')))
  await page.goto('/settings?view=certificate')
  await page.getByRole('button', { name: 'Renew now' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Renew now' }).click()
  await expect(page.getByRole('alert')).toContainText('The authority takes no new order yet. The next attempt is at')
})

const session = (permissions: string[], scope: Record<string, string>, time_zone = 'UTC') => ({ json: { user: { id: id('usr', 2), email: 'admin@acme.example', display_name: 'Budi' }, csrf_token: 'test', verified_at: at(10), second_factor: null, time_zone, grants: [{ role: 'admin', scope, permissions, expires_at: null }] } })

test('somebody without the right for the whole installation sees nothing of the settings', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/session', (route) => route.fulfill(session(['message.read', 'provider.manage', 'route.manage', 'quota.manage'], {})))
  const asked: string[] = []
  page.on('request', (r) => { if (/\/(settings|configuration|certificate|security)/.test(new URL(r.url()).pathname.replace('/api/v1', '')) && r.url().includes('/api/')) asked.push(r.url()) })
  for (const view of ['operation', 'versions', 'startup', 'file', 'certificate']) {
    await page.goto(`/settings?view=${view}`)
    await expect(page.getByText('You do not have access to this')).toBeVisible()
    await expect(page.getByRole('navigation', { name: 'Settings views' })).toHaveCount(0)
  }
  await expect(page.getByRole('link', { name: 'Settings', exact: true })).toHaveCount(0)
  expect(asked).toEqual([])
})

test('the configuration file needs the rights to all of its parts', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/session', (route) => route.fulfill(session(['settings.manage', 'route.manage', 'quota.manage'], {})))
  await page.goto('/settings?view=operation')
  await expect(page.getByRole('link', { name: 'Certificate' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Configuration file' })).toHaveCount(0)
})

test('times are shown in the zone of the settings', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/settings', (route) => route.fulfill({ json: current({ changed_at: '2026-01-31T20:00:00.000000Z' }) }))
  await page.route('**/api/v1/session', (route) => route.fulfill(session(['settings.manage'], {}, 'Asia/Tokyo')))
  await page.goto('/settings?view=operation')
  await expect(page.getByText('Version 3, saved Feb 1, 2026, 5:00:00')).toBeVisible()
})
