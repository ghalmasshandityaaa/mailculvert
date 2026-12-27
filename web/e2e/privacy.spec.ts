import { choose } from './choose'
import { spawn } from 'node:child_process'
import { createHmac } from 'node:crypto'
import { once } from 'node:events'
import { readFile, writeFile } from 'node:fs/promises'
import { expect, test, type Page, type Request } from '@playwright/test'
import { id, mockApi } from './fixtures'
import { budget, equipped, erased, findings, reports, webhook } from './fixtures-privacy'
import { checkViews } from './views'

const settled = (page: Page) => page.getByRole('dialog').last().evaluate((node) => Promise.all(node.getAnimations().map((a) => a.finished)))
const isCall = (method: string, path: string) => (r: Request) => r.method() === method && r.url().endsWith(`/api/v1${path}`)
const problem = (status: number, code: string, detail: string, errors: { path: string; code: string; message: string }[] = []) => ({ status, contentType: 'application/problem+json', json: { status, code, detail, request_id: id('req', 1), errors } })
const person = 'ann.example+shop@example.net'
const body = { workspace_id: id('wsp', 1), address: person }

async function search(page: Page) {
  await page.getByLabel('Email address').fill(person)
  await page.getByRole('button', { name: 'Search', exact: true }).click()
  await expect(page.getByRole('heading', { name: person })).toBeVisible()
}
async function open(page: Page, name: string, exact = true) {
  await page.getByRole('button', { name, exact }).click()
  await settled(page)
}
const all = { first: equipped }

checkViews([
  { name: 'personal-data', path: '/personal-data', ready: search },
  { name: 'personal-data-nothing', path: '/personal-data', options: { first: (call) => (call === 'POST /personal-data/find' ? { ...findings(), found: [], waiting: { messages: 0, with_others: 0 }, elsewhere: [], earlier_copies: { backups: 2, backups_until: null, previous_database: true } } : undefined) }, ready: search },
  { name: 'personal-data-erase', path: '/personal-data', ready: async (p) => { await search(p); await open(p, 'Erase') } },
  { name: 'personal-data-erased', path: '/personal-data', options: { first: (call) => (call === 'POST /personal-data/erase' ? erased({ complete: false, waiting: 3 }) : undefined) }, ready: async (p) => { await search(p); await erase(p); await expect(p.getByRole('heading', { name: 'Partly erased' })).toBeVisible(); await expect(p.getByRole('dialog')).toHaveCount(0) } },
  { name: 'outcomes', path: '/developers', options: all, ready: async (p) => { await expect(p.getByText('The application answered 503.')).toBeVisible(); await p.getByRole('heading', { name: 'Outcomes' }).evaluate((node) => node.scrollIntoView()) } },
  { name: 'outcomes-example', path: '/developers', ready: async (p) => { await expect(p.getByRole('button', { name: 'Set up mail report' })).toBeVisible(); await p.getByRole('heading', { name: 'Check a webhook call' }).evaluate((node) => node.scrollIntoView()) } },
  { name: 'outcomes-webhook', path: '/developers', ready: (p) => open(p, 'Set up webhook') },
  { name: 'outcomes-mail', path: '/developers', options: all, ready: (p) => open(p, 'Edit mail report') },
  { name: 'budgets', path: '/quotas?view=budgets', options: all, ready: (p) => expect(p.getByText(/^Not shown/)).toBeVisible() },
  { name: 'budgets-none', path: '/quotas?view=budgets', ready: (p) => expect(p.getByText('No budgets')).toBeVisible() },
  { name: 'budget-add', path: '/quotas?view=budgets', options: all, ready: async (p) => { await open(p, 'Add budget'); await p.getByLabel('OTP').check() } },
  { name: 'provider-usage', path: '/quotas', options: all, ready: (p) => expect(p.getByText('Brevo is asked regularly.')).toBeVisible() },
  { name: 'provider-usage-edit', path: '/quotas', options: all, ready: (p) => open(p, 'Edit limit of SES Singapore') },
  { name: 'provider-usage-enter', path: '/quotas', options: all, ready: (p) => open(p, 'Enter usage of the limit of Brevo main') },
])

async function erase(page: Page) {
  await open(page, 'Erase')
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Cancel them first').check()
  await dialog.getByLabel('Keep refusing it').check()
  await dialog.getByLabel('Reason').fill('Request 1042')
  await dialog.getByLabel('I have read what is removed').check()
  await dialog.getByRole('button', { name: 'Erase for good' }).click()
}

test('the address stays out of the URL, the history and the storage of the browser, and the export is a file', async ({ page }) => {
  await mockApi(page)
  const asked: string[] = []
  page.on('request', (r) => asked.push(r.url()))
  let refusals = 1
  await page.route('**/personal-data/find', (route) => (refusals-- > 0 ? route.fulfill(problem(403, 'verification_required', 'Confirm your password to continue.')) : route.fallback()))
  await page.route('**/personal-data/export', (route) => route.fulfill({ contentType: 'application/json', body: '{"messages":[]}' }))
  await page.goto('/personal-data')
  const entries = await page.evaluate(() => history.length)
  await page.getByLabel('Email address').fill(person)
  await page.getByLabel('Email address').press('Enter')
  await page.getByLabel('Password').fill('correct horse battery')
  await page.getByRole('button', { name: 'Confirm' }).click()
  await expect(page.getByRole('table', { name: 'What is stored' })).toContainText('1,284')
  const request = page.waitForRequest(isCall('POST', '/personal-data/export'))
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export' }).click()
  expect((await request).postDataJSON()).toEqual(body)
  expect((await download).suggestedFilename()).toBe('personal-data.json')
  expect(await readFile(await (await download).path(), 'utf8')).toBe('{"messages":[]}')
  await expect(page).toHaveURL(/\/personal-data$/)
  const kept = await page.evaluate(() => JSON.stringify([history.length, history.state, { ...localStorage }, { ...sessionStorage }, document.title]))
  expect(JSON.parse(kept)[0]).toBe(entries)
  for (const text of [...asked, kept]) expect(decodeURIComponent(text)).not.toContain('ann.example')
})

test('an erasure needs its preview, a choice about waiting mail, and a confirmation', async ({ page }) => {
  await mockApi(page)
  const sent: unknown[] = []
  page.on('request', (r) => { if (r.url().endsWith('/personal-data/erase')) sent.push(r.postDataJSON()) })
  await page.goto('/personal-data')
  const trigger = page.getByRole('button', { name: 'Erase', exact: true })
  await expect(page.getByRole('button', { name: 'Search' })).toBeVisible()
  await expect(trigger).toHaveCount(0)
  await search(page)
  await expect(trigger).toBeVisible()
  // What was found before says nothing about the next person.
  await page.route('**/personal-data/find', (route) => route.fulfill(problem(422, 'validation_failed', 'The request is not valid.', [{ path: 'address', code: 'invalid', message: 'This is not a complete email address.' }])))
  await page.getByLabel('Email address').fill('ann')
  await page.getByRole('button', { name: 'Search', exact: true }).click()
  await expect(page.getByText('This is not a complete email address.')).toBeVisible()
  await expect(trigger).toHaveCount(0)
  await page.unroute('**/personal-data/find')

  await search(page)
  await open(page, 'Erase')
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('group', { name: '3 messages still waiting' })).toContainText('1 of them also had other recipients, who get nothing either')
  await expect(dialog).toContainText('1,284 received')
  await expect(dialog).toContainText('7 files that can hold the data, until')
  await expect(dialog.getByRole('radio', { checked: true })).toHaveCount(0)
  await dialog.getByLabel('Reason').fill('Request 1042')
  await dialog.getByLabel('Leave them').check()
  await dialog.getByLabel('Allow it again').check()
  await dialog.getByRole('button', { name: 'Erase for good' }).click()
  await expect(dialog).toBeVisible()
  expect(sent).toEqual([])
  await dialog.getByLabel('I have read what is removed').check()
  await dialog.getByRole('button', { name: 'Erase for good' }).click()
  await expect(page.getByRole('region', { name: 'Erased' })).toBeFocused()
  expect(sent).toEqual([{ ...body, cancel_waiting: false, do_not_mail: false, reason: 'Request 1042' }])
  await expect(trigger).toHaveCount(0)
})

test('without the right to control the queue, waiting mail cannot be cancelled', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/session', (route) => route.fulfill({ json: { user: { id: id('usr', 2), email: 'privacy@example.com', display_name: 'Budi' }, csrf_token: 'test', verified_at: null, second_factor: null, grants: [{ role: 'privacy', scope: { workspace_id: id('wsp', 1) }, permissions: ['personal_data.manage'], expires_at: null }] } }))
  await page.goto('/personal-data')
  await search(page)
  await open(page, 'Erase')
  await expect(page.getByRole('dialog')).toContainText('3 messages still waiting will be sent and keep the address.')
  await expect(page.getByLabel('Cancel them first')).toHaveCount(0)
})

test('the signing secret is shown once', async ({ page }) => {
  await mockApi(page)
  const secret = 'whsec_c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0'
  await page.goto('/developers')
  await open(page, 'Set up webhook')
  await page.getByRole('textbox', { name: 'URL' }).fill('https://app.example.com/hooks')
  await page.route('**/outcome-targets*', (route) => (route.request().method() === 'POST' ? route.fulfill({ status: 201, json: { target: webhook(), secret } }) : route.fulfill({ json: { items: [webhook()], next_cursor: null } })))
  const request = page.waitForRequest(isCall('POST', '/outcome-targets'))
  await page.getByRole('button', { name: 'Save' }).click()
  expect((await request).postDataJSON()).toEqual({ project_id: id('prj', 1), environment: 'production', destination: { kind: 'webhook', url: 'https://app.example.com/hooks', allow_internal_destination: false }, events: ['failed', 'bounced', 'complained'], enabled: true, shows_addresses: false })
  await expect(page.getByText(secret)).toHaveCount(1)
  await page.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByText(secret)).toHaveCount(0)
  await open(page, 'Edit webhook')
  await expect(page.getByLabel('Your own signing secret (optional)')).toHaveValue('')
  // A change that keeps the secret shows none.
  await page.route(`**/outcome-targets/${id('otg', 1)}`, (route) => route.fulfill({ json: { target: webhook(), secret: null } }))
  const change = page.waitForRequest(isCall('PUT', `/outcome-targets/${id('otg', 1)}`))
  await page.getByRole('button', { name: 'Save' }).click()
  expect((await change).headers()['if-match']).toBe('"4"')
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('a report address is confirmed with its code, and a failed test call says why', async ({ page }) => {
  await mockApi(page, all)
  await page.goto('/developers')
  await expect(page.getByText('4 attempts in a row did not work.')).toBeVisible()
  await expect(page.getByText('Address not confirmed')).toBeVisible()
  await page.route('**/outcome-targets/*/test', (route) => route.fulfill({ json: { ok: false, problem: 'The application answered 401.' } }))
  await open(page, 'Test the webhook')
  await page.getByRole('button', { name: 'Call it now' }).click()
  await expect(page.getByRole('alert')).toHaveText('The call did not work. The application answered 401.')
  await page.keyboard.press('Escape')
  await page.route('**/outcome-targets/*/code', (route) => route.fulfill({ status: 202 }))
  await open(page, 'Send code')
  await page.getByRole('dialog').getByRole('button', { name: 'Send code' }).click()
  await expect(page.getByText('The code is on its way')).toBeVisible()
  await page.route('**/outcome-targets/*/confirm', (route) => (route.request().postDataJSON().code === '01234567' ? route.fulfill({ json: reports('2026-12-01T00:00:00Z') }) : route.fulfill(problem(422, 'validation_failed', 'The request is not valid.', [{ path: 'code', code: 'invalid', message: 'The code is wrong or too old.' }]))))
  await open(page, 'Enter code')
  await page.getByLabel('Code', { exact: true }).fill('00000000')
  await page.getByRole('button', { name: 'Confirm', exact: true }).click()
  await expect(page.getByText('The code is wrong or too old.')).toBeVisible()
  await page.getByLabel('Code', { exact: true }).fill('01234567')
  await page.getByRole('button', { name: 'Confirm', exact: true }).click()
  await expect(page.getByText('Address confirmed')).toBeVisible()
})

test('the example accepts what the gateway signs, and nothing else', async ({ page }) => {
  await mockApi(page)
  await page.goto('/developers')
  const example = await page.getByLabel('Webhook example').textContent()
  const file = test.info().outputPath('receiver.mjs')
  await writeFile(file, example!.replace('.listen(3000)', ".listen(0, '127.0.0.1', function () { console.log('port ' + this.address().port) })"))
  const key = Buffer.from('MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw', 'base64')
  const receiver = spawn(process.execPath, [file], { env: { ...process.env, MAILCULVERT_WEBHOOK_SECRET: `whsec_${key.toString('base64')}` } })
  try {
    const [line] = await once(receiver.stdout, 'data')
    const url = `http://127.0.0.1:${/port (\d+)/.exec(String(line))?.[1]}`
    const text = JSON.stringify({ version: 1, type: 'test', events: [] })
    const seconds = Math.floor(Date.now() / 1000)
    // As `sign` in crates/mailculvert-alerts/src/channel/outcome.rs.
    const signed = (time: number, content: string) => `v1,${createHmac('sha256', key).update(`obx_1.${time}.${content}`).digest('base64')}`
    const call = async (time: number, signature: string, content = text) => (await fetch(url, { method: 'POST', headers: { 'webhook-id': 'obx_1', 'webhook-timestamp': String(time), 'webhook-signature': signature }, body: content })).status
    expect(await call(seconds, signed(seconds, text))).toBe(204)
    expect(await call(seconds, `v1,AAAA ${signed(seconds, text)}`)).toBe(204)
    expect(await call(seconds, signed(seconds, text), text.replace('test', 'fake'))).toBe(401)
    expect(await call(seconds - 3600, signed(seconds - 3600, text))).toBe(401)
    expect(await call(seconds, 'v1,')).toBe(401)
    expect((await fetch(url, { method: 'POST', body: text })).status).toBe(401)
  } finally {
    receiver.kill()
  }
})

test('a budget holds nothing back unless somebody chooses it, and warns about one-time codes', async ({ page }) => {
  await mockApi(page, all)
  await page.goto('/quotas?view=budgets')
  await open(page, 'Add budget')
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('checkbox', { checked: true })).toHaveCount(0)
  await dialog.getByLabel('Marketing').check()
  await expect(dialog.getByRole('status')).toBeEmpty()
  await dialog.getByLabel('OTP').check()
  await expect(dialog.getByRole('status')).toContainText('This also stops one-time codes.')
  await dialog.getByLabel('OTP').uncheck()
  await expect(dialog.getByRole('status')).toBeEmpty()
  await choose(dialog.getByLabel('Applies to'), 'Account Brevo main')
  await dialog.getByLabel('Amount for a month').fill('12.5')
  await dialog.getByLabel('Currency').fill('eur')
  await dialog.getByLabel('Time zone').fill('UTC')
  await dialog.getByLabel('Already spent').fill('20')
  await page.route('**/api/v1/budgets', (route) => (route.request().method() === 'POST' ? route.fulfill(problem(422, 'validation_failed', 'The request is not valid.', [{ path: 'spent_before_micros', code: 'invalid', message: 'This is more than the budget.' }])) : route.fallback()))
  const request = page.waitForRequest(isCall('POST', '/budgets'))
  await dialog.getByRole('button', { name: 'Add', exact: true }).click()
  expect((await request).postDataJSON()).toEqual({ owner: { kind: 'account', id: id('acc', 1) }, amount: { micros: 12_500_000, currency: 'EUR' }, zone: 'UTC', stops: ['marketing'], spent_before_micros: 20_000_000 })
  await expect(dialog.getByLabel('Already spent')).toBeFocused()
  await expect(dialog.getByText('This is more than the budget.')).toBeVisible()
})

test('a budget with hidden amounts says why and cannot be changed', async ({ page }) => {
  await mockApi(page, all)
  await page.goto('/quotas?view=budgets')
  const rows = page.getByRole('table', { name: 'Budgets' }).getByRole('row')
  const hidden = rows.filter({ hasText: 'Not shown' })
  await expect(hidden).toContainText('the amounts would tell its price')
  await expect(hidden.getByRole('button')).toHaveCount(0)
  await expect(rows.filter({ hasText: 'Brevo main' })).toContainText('This includes one-time codes')
  await page.getByRole('button', { name: 'Edit budget of Brevo main' }).click()
  await page.route('**/api/v1/budgets/*', (route) => route.fulfill({ json: budget(2, { kind: 'account', id: id('acc', 1) }) }))
  const request = page.waitForRequest(isCall('PUT', `/budgets/${id('lim', 52)}`))
  await page.getByLabel('OTP').uncheck()
  await page.getByRole('button', { name: 'Save' }).click()
  expect((await request).postDataJSON()).toEqual({ amount_micros: 200_000_000, stops: ['marketing'] })
  expect((await request).headers()['if-match']).toBe('"5"')
})

test.describe('usage at the provider', () => {
  test.use({ timezoneId: 'Asia/Jakarta' })

  test('a reading sends what the provider shows, when, and why', async ({ page }) => {
    await mockApi(page, all)
    await page.route('**/limits/*/readings', (route) => route.fulfill({ json: { id: id('lim', 1), unit: 'recipients', elsewhere: 1200 } }))
    await page.goto('/quotas')
    const send = async (fill: () => Promise<void>) => {
      await open(page, 'Enter usage of the limit of Brevo main')
      await page.getByLabel('Reason').fill('Seen in the console')
      await fill()
      const request = page.waitForRequest(isCall('POST', `/limits/${id('lim', 1)}/readings`))
      await page.getByRole('button', { name: 'Save' }).click()
      await expect(page.getByRole('dialog')).toHaveCount(0)
      return (await request).postDataJSON()
    }
    expect(await send(async () => { await page.getByLabel('Number (recipients)').fill('39200'); await page.getByLabel('Seen at').fill('2026-12-26T08:30') })).toEqual({ used: 39_200, read_at: '2026-12-26T01:30:00.000Z', reason: 'Seen in the console' })
    await expect(page.getByText('Others used 1,200 besides what was sent here.')).toBeVisible()
    expect(await send(async () => { await choose(page.getByLabel('The provider shows what is'), 'Left'); await page.getByLabel('Number (recipients)').fill('800') })).toEqual({ remaining: 800, reason: 'Seen in the console' })
  })

  test('asking the provider is turned on where it needs more permission, and only where it is possible', async ({ page }) => {
    await mockApi(page, all)
    await page.goto('/quotas')
    const rows = page.getByRole('table', { name: 'Quotas' }).getByRole('row')
    await expect(rows.filter({ hasText: 'SES Jakarta' })).toContainText('It needs the IAM action ses:GetAccount.')
    await expect(rows.filter({ hasText: 'Brevo main' })).toContainText('4,200 used by others, 5,000 kept free for them')
    await open(page, 'Edit limit of SES over SMTP')
    await expect(page.getByLabel(/^Ask /)).toHaveCount(0)
    await page.keyboard.press('Escape')
    await open(page, 'Edit limit of SES Singapore')
    await expect(page.getByLabel('Ask Amazon SES regularly')).not.toBeChecked()
    await page.getByLabel('Ask Amazon SES regularly').check()
    await page.getByLabel('Kept free for others').fill('500')
    await page.route('**/api/v1/limits/*', (route) => route.fulfill({ json: {} }))
    const request = page.waitForRequest(isCall('PUT', `/limits/${id('lim', 3)}`))
    await page.getByRole('button', { name: 'Save' }).click()
    expect((await request).postDataJSON()).toEqual({ cap: 50_000, period: { kind: 'day', zone: 'UTC', at: '00:00:00' }, kept_free: 500, follows_provider: true })
    expect((await request).headers()['if-match']).toBe('"3"')
  })
})
