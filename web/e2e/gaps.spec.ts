import { choose } from './choose'
import { expect, test, type Page, type Request } from '@playwright/test'
import { readFile } from 'node:fs/promises'
import { id, mockApi, type Answer } from './fixtures'
import { full, limits, lostMetrics } from './fixtures-gaps'
import { checkViews } from './views'

const all = { first: full }
const everything = { several: true, first: full }
const lost: Answer = (call, url, route) => (call === 'GET /metrics/database' ? lostMetrics() : full(call, url, route))
const settled = (page: Page) => page.getByRole('dialog').last().evaluate((node) => Promise.all(node.getAnimations().map((a) => a.finished)))
async function open(page: Page, name: string | RegExp) {
  await page.getByRole('button', { name }).first().click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await settled(page)
}
const view = (name: string, path: string, button?: string | RegExp, then?: (page: Page) => Promise<unknown>, options: Parameters<typeof mockApi>[1] = all) => ({
  name: `gaps-${name}`, path, options, ready: async (p: Page) => { if (button) await open(p, button); await then?.(p) },
})
const addLimit = async (p: Page) => { await choose(p.getByLabel('Applies to'), 'Account Primary SES'); await choose(p.getByLabel('When it is used up'), 'It was free, and sending goes on'); await choose(p.getByLabel('Period'), 'Per custom period') }
const check = async (p: Page) => { await p.getByRole('button', { name: 'Check first' }).click(); await expect(p.getByText('2 of 3 can be replayed.')).toBeVisible() }

checkViews([
  view('limits', '/quotas', undefined, (p) => expect(p.getByText('every 3 months, counted from 2026-01-31')).toBeVisible()),
  view('limit-add', '/quotas', 'Add limit', addLimit),
  view('limit-edit', '/quotas', 'Edit limit of Storefront'),
  view('limit-correct', '/quotas', 'Correct limit of Primary SES'),
  view('limit-history', '/quotas', 'History limit of Primary SES', (p) => expect(p.getByText('500 given back')).toBeVisible()),
  view('routing', '/routing', undefined, (p) => p.getByRole('heading', { name: 'Which policy applies where' }).scrollIntoViewIfNeeded(), everything),
  view('routing-none', `/routing?project=${id('prj', 1)}&env=staging`, undefined, (p) => expect(p.getByText('No routing policy')).toBeVisible(), everything),
  view('policy-create', '/routing', 'Create policy'),
  view('policy-choose', '/routing', 'Choose policy for Storefront, staging', (p) => choose(p.getByLabel('Policy', { exact: true }), 'Production mail')),
  view('metrics', '/data', undefined, (p) => p.getByText('40,000 of 91,000 rows').scrollIntoViewIfNeeded()),
  view('metrics-lost', '/data', undefined, (p) => p.getByText('The file metrics.db is gone.').scrollIntoViewIfNeeded(), { first: lost }),
  view('metrics-start-over', '/data', /^Start over/, undefined, { first: lost }),
  view('credentials', '/credentials', undefined, (p) => expect(p.getByText('2 end in the next 30 days')).toBeVisible()),
  view('credential-form', '/credentials', 'Create credential'),
  view('members', '/members?view=programs', undefined, (p) => expect(p.getByText('One ends in the next 30 days')).toBeVisible()),
  view('dead', '/queue?view=dead&reason=expired', undefined, (p) => expect(p.getByRole('button', { name: /^Cancel the replay/ })).toBeVisible()),
  view('replay', '/queue?view=dead', 'Replay all', check),
  view('replay-cancel', '/queue?view=dead', /^Cancel the replay/),
  view('workspaces', '/workspaces', undefined, (p) => expect(p.getByText('Everybody with access needs a second factor.')).toBeVisible(), everything),
  view('second-factor', '/workspaces', 'Require it in Globex', undefined, everything),
  view('export', '/messages', 'Export'),
])

const isCall = (method: string, path: string) => (r: Request) => r.method() === method && new URL(r.url()).pathname === `/api/v1${path}`
/** Answers a change that the fixtures do not know, and gives what was sent. */
async function sent(page: Page, method: string, path: string, act: () => Promise<unknown>, json: unknown = {}) {
  await page.route((url) => url.pathname === `/api/v1${path}`, (route) => (route.request().method() === method ? route.fulfill({ json }) : route.fallback()))
  const request = page.waitForRequest(isCall(method, path))
  await act()
  return (await request).postDataJSON() as unknown
}

test('an edit of a limit keeps every part of its period', async ({ page }) => {
  await mockApi(page, all)
  await page.goto('/quotas')
  const rows = page.getByRole('table', { name: 'Quotas' }).getByRole('row')
  for (const limit of limits()) {
    // The rows come in the order of the fixtures, after the row with the names of the columns.
    await rows.nth(Number(limit.id.slice(-2))).getByRole('button', { name: /^Edit/ }).click()
    const dialog = page.getByRole('dialog')
    const body = await sent(page, 'PUT', `/limits/${limit.id}`, () => dialog.getByRole('button', { name: 'Save' }).click())
    expect(body).toMatchObject({ cap: limit.cap, period: limit.period })
    await expect(dialog).toHaveCount(0)
  }
})

test('a free allowance with a period of its own is added for an account, and not for a project', async ({ page }) => {
  await mockApi(page, all)
  await page.goto('/quotas')
  await open(page, 'Add limit')
  await expect(page.getByLabel('When it is used up')).toHaveCount(0)
  await addLimit(page)
  await page.getByLabel('Amount').fill('3000')
  await page.getByLabel('Starts over every').fill('30')
  await page.getByLabel('Counted from').fill('2026-12-05')
  await page.getByLabel('Time zone').fill('UTC')
  expect(await sent(page, 'POST', '/limits', () => page.getByRole('button', { name: 'Add', exact: true }).click())).toEqual({
    owner: { kind: 'account', id: id('acc', 1) }, purpose: 'free_allowance', unit: 'messages', cap: 3000, period: { kind: 'custom', zone: 'UTC', first: '2026-12-05', at: '00:00:00', every: { days: 30 } } })
})

test('a correction gives back with a reason, and shows in the history', async ({ page }) => {
  await mockApi(page, all)
  await page.goto('/quotas')
  await open(page, 'Correct limit of Primary SES')
  await choose(page.getByLabel('Change'), 'Give back')
  await page.getByLabel('Number (recipients)').fill('500')
  await page.getByLabel('Reason').fill('Counted twice')
  expect(await sent(page, 'POST', `/limits/${id('lim', 1)}/adjustments`, () => page.getByRole('dialog').getByRole('button', { name: 'Correct' }).click(), { ...limits()[0], remaining: 12_500 })).toEqual({ delta: -500, reason: 'Counted twice' })
  await expect(page.getByText('Corrected. 12,500 left.')).toBeVisible()
  await open(page, 'History limit of Primary SES')
  await expect(page.getByRole('dialog')).toContainText('38,000 sent here, 12 reserved, 400 used by others')
  await expect(page.getByRole('dialog')).toContainText('Ada Operator')
})

test('a second project gets a new policy, and the choice says who else uses one', async ({ page }) => {
  await mockApi(page, everything)
  await page.goto(`/routing?project=${id('prj', 1)}&env=staging`)
  await open(page, 'Create policy')
  await page.getByLabel('Name', { exact: true }).fill('Staging')
  await expect(page.getByLabel('Globex own server')).toHaveCount(0)
  await page.getByLabel('Brevo marketing').uncheck()
  const body = await sent(page, 'POST', '/policies', () => page.getByRole('button', { name: 'Create', exact: true }).click(), { name: 'Staging' })
  expect(body).toMatchObject({ workspace_id: id('wsp', 1), name: 'Staging', document: { rules: [], pools: [{ members: [{ target: id('acc', 1), priority: 0 }] }] } })
  await expect(page.getByText('It routes nothing until you choose it')).toBeVisible()
  await open(page, 'Choose policy for Storefront, staging')
  await choose(page.getByLabel('Policy', { exact: true }), 'Production mail')
  await expect(page.getByRole('dialog')).toContainText('It is also used by Storefront, production.')
  expect(await sent(page, 'POST', `/policies/${id('rte', 1)}/bind`, () => page.getByRole('button', { name: 'Use this policy' }).click(), { name: 'Production mail' })).toEqual({ project_id: id('prj', 1), environment: 'staging' })
})

test('the metrics are checked and moved without a word about mail stopping, and start over only when they are lost', async ({ page }) => {
  let state = lostMetrics()
  await mockApi(page, { first: (call, url, route) => (call === 'GET /metrics/database' ? state : full(call, url, route)) })
  await page.goto('/data')
  await expect(page.getByText('Mail does not depend on it')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Move the metrics' })).toHaveCount(0)
  await open(page, /^Start over/)
  await choose(page.getByLabel('Move to'), 'A new SQLite file in the data directory')
  expect(await sent(page, 'POST', '/metrics/database/start-over', () => page.getByRole('button', { name: 'Give up the old numbers' }).click())).toEqual({ target: { kind: 'sqlite' } })
  state = { ...lostMetrics(), problem: null }
  await page.reload()
  await open(page, 'Move the metrics')
  await page.getByLabel('Host').fill('db.internal')
  await page.getByLabel('User', { exact: true }).fill('metrics')
  await page.getByLabel('Password').fill('secret')
  const target = { kind: 'server', engine: 'postgres', host: 'db.internal', port: 5432, database: 'mailculvert_metrics', username: 'metrics', password: 'secret', tls: true, allow_internal_destination: false, certificate_authorities: null }
  expect(await sent(page, 'POST', '/metrics/database/check', () => page.getByRole('button', { name: 'Check first' }).click())).toEqual({ target })
  await expect(page.getByText('It can be used.')).toBeVisible()
  expect(await sent(page, 'POST', '/metrics/database/move', () => page.getByRole('button', { name: 'Move', exact: true }).click())).toEqual({ target })
})

test('what ends soon is on the page where it is renewed, and a credential may send without a sender', async ({ page }) => {
  await mockApi(page, all)
  await page.goto('/members')
  await expect(page.getByText('CI for the whole workspace: token of a service account, ends in 3 days')).toBeVisible()
  await page.goto('/credentials')
  await expect(page.getByText('Shop backend for Storefront, production: SMTP credential, ends in 9 days')).toBeVisible()
  await expect(page.getByText('token of a service account')).toHaveCount(0)
  await page.getByRole('button', { name: 'Create credential' }).click()
  await page.getByLabel('Name', { exact: true }).fill('Bounces')
  await page.getByLabel('May send as').fill('@example.com')
  await page.getByLabel('Also allow an empty sender').check()
  expect(await sent(page, 'POST', '/credentials', () => page.getByRole('dialog').getByRole('button', { name: 'Create credential' }).click(), { credential: {} })).toMatchObject({ name: 'Bounces', null_sender: true })
})

test.describe('dead letters', () => {
  test.use({ timezoneId: 'UTC' })

  test('everything that a filter finds is replayed later, in parts, and only what was checked', async ({ page }) => {
    await mockApi(page, all)
    const bodies: { filter: Record<string, string | null>; send_at: string; expires_at: string }[] = []
    page.on('request', (r) => { if (r.url().includes('/replays')) bodies.push(r.postDataJSON()) })
    await page.goto('/queue?view=dead')
    await choose(page.getByLabel('Why it failed'), 'Max attempts')
    await choose(page.getByLabel('Class'), 'Transactional')
    await page.getByLabel('Failed from').fill('2026-12-20T08:00')
    const listed = page.waitForRequest((r) => r.url().includes('/dead-letters') && r.url().includes('from='))
    await page.getByLabel('Failed from').press('Enter')
    const query = new URL((await listed).url()).searchParams
    expect([query.get('reason'), query.get('class')]).toEqual(['max_attempts', 'transactional'])
    expect(query.get('from')).toMatch(/^2026-12-/)
    await open(page, 'Replay everything found')
    await page.getByLabel('Send at (optional)').fill('2030-01-05T08:30')
    await check(page)
    await expect(page.getByText('It was already replayed')).toBeVisible()
    await page.getByLabel('Reason').fill('Provider is back')
    await page.getByRole('button', { name: 'Replay', exact: true }).click()
    await expect(page.getByText('2 of 3 replayed')).toBeVisible()
    expect(bodies.map((b) => b.filter.cursor)).toEqual([null, 'part-2', null, 'part-2'])
    expect(new Set(bodies.map((b) => b.filter.to)).size).toBe(1)
    expect(bodies[0]?.filter).toMatchObject({ project_id: id('prj', 1), environment: 'production', reason: 'max_attempts', class: 'transactional', from: query.get('from') })
    expect(Date.parse(bodies[3]?.expires_at ?? '') - Date.parse(bodies[3]?.send_at ?? '')).toBe(86_400_000)
    expect(bodies[3]).toMatchObject({ reason: 'Provider is back' })
  })
})

test('a planned replay is cancelled', async ({ page }) => {
  await mockApi(page, all)
  await page.goto('/queue?view=dead')
  await open(page, /^Cancel the replay/)
  await sent(page, 'DELETE', `/replays/${id('msg', 50)}`, () => page.getByRole('dialog').getByRole('button', { name: 'Cancel the replay' }).click(), { state: 'cancelled', in_effect: true, may_have_been_sent: false })
  await expect(page.getByText('The replay is cancelled')).toBeVisible()
})

test('one workspace requires a second factor', async ({ page }) => {
  await mockApi(page, everything)
  await page.goto('/workspaces')
  await expect(page.getByRole('button', { name: 'Stop requiring it in Acme' })).toBeVisible()
  await open(page, 'Require it in Globex')
  await expect(page.getByRole('dialog')).toContainText('set up your own first')
  expect(await sent(page, 'PUT', `/workspaces/${id('wsp', 2)}/security`, () => page.getByRole('dialog').getByRole('button', { name: 'Require it' }).click())).toEqual({ require_second_factor: true })
})

test('the list of messages is exported with its filters, and says why when it cannot be', async ({ page }) => {
  await mockApi(page, all)
  await page.goto(`/messages?project=${id('prj', 1)}&env=production&state=bounced`)
  let isTooMany = true
  await page.route('**/api/v1/messages/export?*', (route) => (isTooMany
    ? route.fulfill({ status: 422, contentType: 'application/problem+json', json: { status: 422, code: 'validation_failed', detail: 'The request is not valid.', errors: [{ path: 'filter', code: 'too_many', message: 'More than 10,000 messages match.' }] } })
    : route.fulfill({ contentType: 'text/csv', body: 'id\nmsg_1\n' })))
  await open(page, 'Export')
  await page.getByRole('dialog').getByRole('button', { name: 'Export' }).click()
  await expect(page.getByRole('alert')).toContainText('More than 10,000 messages match.')
  isTooMany = false
  const [download, request] = await Promise.all([page.waitForEvent('download'), page.waitForRequest(/messages\/export/), page.getByRole('dialog').getByRole('button', { name: 'Export' }).click()])
  expect(await readFile(await download.path(), 'utf8')).toBe('id\nmsg_1\n')
  expect(download.suggestedFilename()).toBe('messages.csv')
  expect(Object.fromEntries(new URL(request.url()).searchParams)).toEqual({ project_id: id('prj', 1), environment: 'production', state: 'bounced', format: 'csv' })
})

test('the quarantine names no fixed time', async ({ page }) => {
  await mockApi(page)
  await page.goto('/sources?view=quarantine')
  await expect(page.getByText('for as long as the settings of the gateway say')).toBeVisible()
  await expect(page.getByText('30 days')).toHaveCount(0)
})
