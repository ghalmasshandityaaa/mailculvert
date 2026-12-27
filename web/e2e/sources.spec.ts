import { choose } from './choose'
import { expect, test, type Page, type Request } from '@playwright/test'
import { at, id, mockApi } from './fixtures'
import { checkViews } from './views'

const orders = `/sources?source=${id('src', 1)}`
const oneIncident = `/incidents?incident=${id('inc', 1)}`

checkViews([
  { name: 'sources', path: '/sources', ready: (p) => expect(p.getByText('The server refused the sign-in.')).toBeVisible() },
  { name: 'source', path: orders, ready: (p) => expect(p.getByText('mq.example.com')).toBeVisible() },
  { name: 'source-webhook', path: `/sources?source=${id('src', 3)}`, ready: (p) => expect(p.getByText(/^http.*\/v1\/sources\/.*\/messages$/)).toBeVisible() },
  { name: 'source-edit', path: orders, ready: async (p) => { await p.getByRole('button', { name: 'Edit' }).click(); await expect(p.getByLabel('Host', { exact: true })).toHaveValue('mq.example.com'); await settled(p) } },
  { name: 'source-switches', path: '/sources', ready: async (p) => { await p.getByRole('button', { name: 'Turn on or off' }).click(); await expect(p.getByRole('checkbox', { name: /SMTP/ })).toBeVisible(); await settled(p) } },
  { name: 'quarantine', path: '/sources?view=quarantine', ready: (p) => expect(p.getByText('The sender is not allowed for this source.')).toBeVisible() },
  { name: 'incidents', path: '/incidents', ready: (p) => expect(p.getByText('Mail is waiting too long')).toBeVisible() },
  { name: 'quarantine-empty', path: `/sources?view=quarantine&source_id=${id('src', 2)}`, ready: (p) => expect(p.getByText('Nothing was refused')).toBeVisible() },
  { name: 'incident', path: oneIncident, ready: (p) => expect(p.getByText('Held back by the hourly limit')).toBeVisible() },
  { name: 'notices', path: '/incidents?view=notices', ready: (p) => expect(p.getByText('Brevo backup')).toBeVisible() },
  { name: 'rules', path: '/incidents?view=rules', ready: (p) => expect(p.getByText('You may not hear of trouble')).toBeVisible() },
  { name: 'rule-edit', path: '/incidents?view=rules', ready: async (p) => { await p.getByRole('button', { name: 'Edit One-time codes waiting' }).click(); await expect(p.getByLabel('Address')).toHaveValue('oncall@example.com'); await settled(p) } },
  { name: 'channels', path: '/incidents?view=channels', ready: (p) => expect(p.getByText('Operations room').first()).toBeVisible() },
  { name: 'channel-edit', path: '/incidents?view=channels', ready: async (p) => { await p.getByRole('button', { name: 'Edit Pager mail' }).click(); await expect(p.getByLabel('Host', { exact: true })).toBeVisible(); await settled(p) } },
  { name: 'windows', path: '/incidents?view=windows', ready: (p) => expect(p.getByText(/Monday, Thursday, 23:00 to 01:00 on the next day/)).toBeVisible() },
  { name: 'window-edit', path: '/incidents?view=windows', ready: async (p) => { await p.getByRole('button', { name: 'Edit Nightly import' }).click(); await expect(p.getByLabel('Monday')).toBeChecked(); await settled(p) } },
])

/** The dialog fades in, and colors are measured. */
async function settled(page: Page) {
  await page.getByRole('dialog').evaluate((node) => Promise.all(node.getAnimations().map((a) => a.finished)))
}

const problem = (status: number, code: string, detail: string, errors: unknown[] = []) => ({ status, contentType: 'application/problem+json', json: { status, code, detail, request_id: id('req', 1), errors } })
const isChange = (path: string) => (r: Request) => r.method() === 'PATCH' && r.url().endsWith(path)

async function answerChange(page: Page, path: string, answer: ReturnType<typeof problem>) {
  await page.route(`**/api/v1${path}`, (route) => (route.request().method() === 'PATCH' ? route.fulfill(answer) : route.fallback()))
}

test('turning off the last input is refused in words, and the list stays as it was', async ({ page }) => {
  await mockApi(page)
  await answerChange(page, '/inputs', problem(409, 'last_input', 'Nothing could submit mail any more.'))
  await page.goto('/sources')
  const states = () => page.getByRole('table', { name: 'Email sources' }).getByRole('row').locator('> :nth-child(2)').allInnerTexts()
  await expect(page.getByText('Order queue')).toBeVisible()
  const before = await states()
  expect(before).toHaveLength(7)
  await page.getByRole('button', { name: 'Turn on or off' }).click()
  for (const name of [/SMTP/, /Order queue/, /Notifications/, /Partner webhook/]) await page.getByRole('checkbox', { name }).uncheck()
  await page.getByRole('button', { name: 'Apply' }).click()
  await expect(page.getByRole('alert')).toContainText('Nothing was changed. This would turn off the last enabled input')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  expect(await states()).toEqual(before)
})

test('REST is turned on and SMTP off in one step', async ({ page }) => {
  await mockApi(page)
  const sent: Request[] = []
  page.on('request', (r) => { if (isChange('/inputs')(r)) sent.push(r) })
  await page.goto('/sources')
  await page.getByRole('button', { name: 'Turn on or off' }).click()
  await page.getByRole('checkbox', { name: /SMTP/ }).uncheck()
  await page.getByRole('checkbox', { name: /REST/ }).check()
  await page.getByRole('button', { name: 'Apply' }).click()
  await expect(page.getByText('Inputs changed')).toBeVisible()
  expect(sent).toHaveLength(1)
  expect(sent[0]?.headers()['if-match']).toBe('"7"')
  expect(sent[0]?.postDataJSON()).toEqual({ changes: [{ action: 'smtp', enabled: false }, { action: 'rest', enabled: true }] })
})

test('a source is edited without its password, and moving it asks for the password again', async ({ page }) => {
  await mockApi(page)
  await answerChange(page, '/inputs', problem(422, 'validation_failed', 'The request is not valid.', [
    { path: 'changes[0].source.secrets.password', code: 'secret_required', message: 'Enter this again, or remove it: it is stored for the settings so far.' }]))
  await page.goto(orders)
  await page.getByRole('button', { name: 'Edit' }).click()
  await page.getByLabel('Host', { exact: true }).fill('other.example.com')
  await page.getByRole('button', { name: 'Save' }).click()
  await expect(page.getByLabel('Password')).toBeFocused()
  await expect(page.getByLabel('Password')).toHaveAccessibleDescription(/Enter this again/)
  await page.getByLabel('Host', { exact: true }).fill('mq.example.com')
  await page.getByLabel('Name', { exact: true }).fill('Orders')
  const request = page.waitForRequest(isChange('/inputs'))
  await page.getByRole('button', { name: 'Save' }).click()
  const { changes } = (await request).postDataJSON()
  expect(changes).toEqual([{ action: 'edit', id: id('src', 1), source: {
    kind: 'rabbitmq', name: 'Orders', settings: { host: 'mq.example.com', tls: 'verify', username: 'app', queue: 'mail' }, senders: ['@example.com'], null_sender: false, classes: ['transactional'],
    max_size: 26_214_400, max_recipients: 100, concurrency: 4, prefetch: 20, rate_per_second: null, allow_internal_destination: false } }])
})

test('an optional password of a channel is removed only when that is chosen', async ({ page }) => {
  await mockApi(page)
  await page.goto('/incidents?view=channels')
  await page.getByRole('button', { name: 'Edit Pager mail' }).click()
  await page.getByLabel('Remove the stored password').check()
  const request = page.waitForRequest(isChange('/alerts'))
  await page.getByRole('button', { name: 'Save' }).click()
  expect((await request).postDataJSON().changes[0].secrets).toEqual({ password: null })
})

test('incidents are narrowed by severity, together with the state', async ({ page }) => {
  await mockApi(page)
  await page.goto('/incidents?state=open')
  const request = page.waitForRequest((r) => r.url().includes('/api/v1/incidents?') && r.url().includes('severity=critical'))
  await choose(page.getByLabel('Severity'), 'Critical')
  expect(new URL((await request).url()).searchParams.get('state')).toBe('open')
  await expect(page).toHaveURL(/severity=critical/)
})

test('a missing field is reported at the field, by the browser and by the server', async ({ page }) => {
  await mockApi(page)
  await answerChange(page, '/inputs', problem(422, 'validation_failed', 'Some fields are not valid.', [
    { path: 'changes[0].source.settings.queue', code: 'required', message: 'This is required.' }, { path: 'changes[0].source.senders[0]', code: 'invalid', message: 'A sender is an address.' }]))
  await page.goto('/sources')
  await page.getByRole('button', { name: 'Add source' }).click()
  await page.getByRole('button', { name: 'Add', exact: true }).click()
  await expect(page.getByLabel('Host', { exact: true })).toBeFocused()
  expect(await page.getByLabel('Host', { exact: true }).evaluate((node: HTMLInputElement) => node.validity.valueMissing)).toBe(true)
  for (const [label, value] of [['Host', 'mq.example.com'], ['Username', 'app'], ['Password', 'secret'], ['Queue', ' '], ['Allowed senders', 'x']] as const) await page.getByLabel(label, { exact: true }).fill(value)
  await page.getByRole('button', { name: 'Add', exact: true }).click()
  await expect(page.getByLabel('Queue', { exact: true })).toHaveAccessibleDescription('This is required.')
  await expect(page.getByLabel('Queue', { exact: true })).toBeFocused()
  await expect(page.getByLabel('Allowed senders')).toHaveAccessibleDescription(/A sender is an address/)
  await expect(page.getByRole('alert')).toHaveText('Nothing was saved. Correct the marked fields.')
})

test('a change on top of somebody else is not sent, even when the page behind has refreshed', async ({ page }) => {
  await mockApi(page)
  let version = 7
  let changes = 0
  await page.route('**/api/v1/inputs', async (route) => {
    if (route.request().method() === 'PATCH') changes += 1
    return route.request().method() === 'PATCH' ? route.fallback() : route.fulfill({ json: { version, smtp: true, rest: true, sources: [] } })
  })
  await page.goto('/sources')
  await page.getByRole('button', { name: 'Turn on or off' }).click()
  await page.getByRole('checkbox', { name: /SMTP/ }).uncheck()
  version = 8
  const refreshed = page.waitForResponse((r) => r.url().endsWith('/inputs'))
  await page.evaluate(() => (window as unknown as { eventSource: EventTarget }).eventSource.dispatchEvent(new Event('inputs.changed')))
  await refreshed
  await expect(async () => {
    await page.getByRole('button', { name: 'Apply' }).click()
    await expect(page.getByRole('alert')).toContainText('Somebody else changed this')
  }).toPass()
  expect(changes).toBe(0)
})

test('an incident is acknowledged with the keyboard alone', async ({ page }) => {
  await mockApi(page)
  await page.route('**/acknowledge', (route) => route.fulfill({ status: 204 }))
  await page.goto('/incidents')
  await expect(page.getByText('Mail is waiting too long')).toBeVisible()
  const button = page.getByRole('button', { name: 'Acknowledge Brevo backup' })
  for (let i = 0; i < 60 && !(await button.evaluate((node) => node === document.activeElement)); i += 1) await page.keyboard.press('Tab')
  await expect(button).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByLabel('Note (optional)')).toBeFocused()
  await page.keyboard.type('Looking at it')
  const request = page.waitForRequest((r) => r.url().endsWith('/acknowledge'))
  await page.keyboard.press('Enter')
  expect((await request).postDataJSON()).toEqual({ reason: 'Looking at it' })
  await expect(page.getByText('Incident acknowledged')).toBeVisible()
})

test('an incident about an account leads to the mail of that account', async ({ page }) => {
  await mockApi(page)
  await page.goto(oneIncident)
  await expect(page.getByRole('link', { name: 'Messages this account handled' })).toHaveAttribute('href', new RegExp(`/messages\\?account_id=${id('acc', 2)}`))
  await expect(page.getByRole('main').getByRole('link', { name: 'Sending accounts' })).toHaveAttribute('href', /^\/accounts/)
})

test('a rule about a low quota sends what the contract says', async ({ page }) => {
  await mockApi(page)
  await page.goto('/incidents?view=rules')
  await page.getByRole('button', { name: 'Add rule' }).click()
  await page.getByLabel('Name', { exact: true }).fill('Quota low')
  await choose(page.getByLabel('Opens when'), 'The queue is too long')
  await expect(page.getByLabel('More messages than')).toBeVisible()
  await choose(page.getByLabel('Opens when'), 'A quota is running low')
  await expect(page.getByLabel('More messages than')).toHaveCount(0)
  await page.getByLabel('Percent that is left').fill('15')
  await page.getByLabel('Holds for (minutes)').fill('0.5')
  await page.getByRole('button', { name: 'Add a channel' }).click()
  await choose(page.getByLabel('Channel', { exact: true }), 'Pager mail')
  await choose(page.getByLabel('Send to'), 'Everybody with a role')
  await choose(page.getByLabel('Role'), 'Admin')
  await page.getByLabel('Tell others when nobody acknowledges it').check()
  await page.getByRole('group', { name: 'Who is told then', exact: true }).getByRole('button', { name: 'Add a channel' }).click()
  const request = page.waitForRequest(isChange('/alerts'))
  await page.getByRole('button', { name: 'Save' }).click()
  expect((await request).headers()['if-match']).toBe('"5"')
  expect((await request).postDataJSON()).toEqual({ changes: [{
    action: 'put_rule', name: 'Quota low', enabled: true, severity: 'warning', condition: { kind: 'quota_low', remaining_percent: 15, runs_out_within_minutes: 60 }, hold_seconds: 30, clear_seconds: 600,
    notify: [{ kind: 'in_app' }, { kind: 'members', channel: id('ach', 2), role: { builtin: 'admin' } }], escalate_after_seconds: 900, escalate_to: [{ kind: 'channel', channel: id('ach', 1) }], remind_every_seconds: null }] })
})

test('a weekly maintenance window is saved with local times and its zone', async ({ page }) => {
  await mockApi(page)
  await page.goto('/incidents?view=windows')
  await page.getByRole('button', { name: 'Add window' }).click()
  await page.getByLabel('Name', { exact: true }).fill('Patch night')
  await choose(page.getByLabel('Applies to'), 'Storefront')
  await choose(page.getByLabel('When'), 'Every week')
  await page.getByLabel('Sunday').check()
  await page.getByLabel('From').fill('22:30')
  await page.getByLabel('To', { exact: true }).fill('02:00')
  await choose(page.getByLabel('Time zone'), 'Asia/Jakarta')
  const request = page.waitForRequest(isChange('/alerts'))
  await page.getByRole('button', { name: 'Save' }).click()
  expect((await request).postDataJSON()).toEqual({ changes: [{ action: 'put_window', workspace_id: id('wsp', 1), project_id: id('prj', 1), name: 'Patch night', zone: 'Asia/Jakarta', schedule: { repeats: 'weekly', days: ['sunday'], from: '22:30:00', to: '02:00:00' } }] })
})

test('a test notice that did not go out says why', async ({ page }) => {
  await mockApi(page)
  await page.goto('/incidents?view=channels')
  await page.getByRole('button', { name: 'Test Pager mail' }).click()
  await page.getByLabel('Send to').fill('oncall@example.com')
  const request = page.waitForRequest((r) => r.url().endsWith('/test'))
  await page.getByRole('button', { name: 'Send a test notice' }).click()
  expect((await request).postDataJSON()).toEqual({ address: 'oncall@example.com' })
  await expect(page.getByRole('alert')).toContainText('The notice was not sent: The server refused the sign-in.')
})

test('without alert.manage there are incidents but no rules', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/session', (route) => route.fulfill({ json: { user: { id: id('usr', 2), email: 'viewer@example.com', display_name: 'Budi' }, csrf_token: 'test', verified_at: at(10), second_factor: null, grants: [{ role: 'viewer', scope: {}, permissions: ['message.read', 'provider.read'], expires_at: null }] } }))
  await page.route('**/api/v1/alerts', (route) => route.fulfill(problem(403, 'permission_denied', 'You need permission to manage alerts.')))
  await page.goto('/incidents')
  await expect(page.getByText('Mail is waiting too long')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Notices' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Alert rules' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /Acknowledge/ })).toHaveCount(0)
  await page.goto('/incidents?view=rules')
  await expect(page.getByText('You do not have access to this')).toBeVisible()
  await page.goto('/sources')
  await expect(page.getByText('Order queue')).toBeVisible()
  await expect(page.getByRole('button', { name: /Add source|Turn on or off/ })).toHaveCount(0)
})

test('numbers from before a failed refresh stay, and say that they are old', async ({ page }) => {
  await mockApi(page)
  await page.goto('/sources')
  await expect(page.getByText('Order queue')).toBeVisible()
  await page.route('**/api/v1/inputs', (route) => route.fulfill(problem(400, 'internal', 'Something went wrong.')))
  await page.evaluate(() => (window as unknown as { eventSource: EventTarget }).eventSource.dispatchEvent(new Event('inputs.changed')))
  await expect(page.getByText('This could not be refreshed.')).toBeVisible()
  await expect(page.getByText('Order queue')).toBeVisible()
})
