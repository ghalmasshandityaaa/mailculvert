import { choose } from './choose'
import { expect, test, type Page } from '@playwright/test'
import type { MetricAnswer, Overview } from '../src/lib/types'
import { id, mockApi } from './fixtures'
import { metrics, overview } from './fixtures-analytics'
import { checkViews } from './views'

const table = (page: Page, name: string) => page.getByRole('table', { name })
/** Answers one call differently, after the page has loaded once. */
async function instead(page: Page, path: string, answer: { status?: number; json: unknown }) {
  await page.route((url) => url.pathname === `/api/v1${path}`, (route) => route.fulfill(answer))
  await page.reload()
}
const down = { status: 503, json: { status: 503, code: 'storage_unavailable', detail: 'Storage is not available.', request_id: id('req', 1) } }
const quiet = (): Overview => ({ ...overview(), messages: { ...overview().messages, unknown: 0 }, waiting: [], blocked_accounts: [], low_limits: [], account_troubles: [], problems: [] })
const none = { items: [], next_cursor: null }

checkViews([
  { name: 'overview', path: '/overview', ready: (p) => expect(p.getByText('Its last 10 attempts failed.')).toBeVisible() },
  { name: 'overview-quiet', path: '/overview', ready: async (p) => { await p.route('**/api/v1/incidents?*', (r) => r.fulfill({ json: none })); await instead(p, '/overview', { json: quiet() }); await expect(p.getByText(/^Nothing needs attention/)).toBeVisible() } },
  { name: 'analytics', path: '/analytics', ready: (p) => expect(p.locator('.recharts-line-curve')).toBeVisible() },
  { name: 'analytics-compared', path: '/analytics?measure=delivery_rate&compare=previous&finished=yes', ready: (p) => expect(p.locator('.recharts-line-curve')).toHaveCount(2) },
  { name: 'analytics-grouped', path: '/analytics?measure=attempts&group=account&class=otp', ready: (p) => expect(p.locator('.recharts-line-curve')).toHaveCount(3) },
  { name: 'analytics-custom', path: '/analytics?from=2026-12-01T00:00:00.000Z&to=2026-12-08T00:00:00.000Z&zone=Asia/Jakarta', ready: async (p) => { await expect(p.getByLabel('From', { exact: true })).toHaveValue('2026-12-01T07:00'); await expect(p.locator('.recharts-line-curve')).toBeVisible() } },
  { name: 'analytics-down', path: '/analytics', ready: async (p) => { await instead(p, '/metrics', down); await expect(p.getByText('Mail is not affected')).toBeVisible({ timeout: 15_000 }) } },
  { name: 'cost', path: `/analytics?view=cost&reference=${id('acc', 1)}`, ready: (p) => expect(p.getByText(/less through Primary SES/)).toBeVisible() },
  { name: 'gateway-load', path: '/analytics?view=gateway', ready: (p) => expect(p.getByText('CPU limit').or(p.getByText('Running for'))).toBeVisible() },
])

test('the gateway trace starts with the first real update and keeps zero', async ({ page }) => {
  await page.clock.install()
  let depth = 12
  await mockApi(page, { first: (call) => call === 'GET /metrics/runtime'
    ? { ...none, items: [{ gauge: 'queue_depth', origin: 'process', value: depth, reason: null }] }
    : undefined })
  await page.goto('/analytics?view=gateway')
  const queue = table(page, 'Readings').getByRole('row').filter({ hasText: 'Messages in the queue' }).getByRole('cell')
  await expect(queue).toHaveText('12')
  await expect(queue.locator('svg')).toHaveCount(0)
  depth = 0
  await page.clock.fastForward(10_100)
  await expect(queue).toHaveText('0')
  await expect(queue.locator('svg')).toBeVisible()
})

test('changing chart type keeps the selected measure, gaps, and keyboard values', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics')
  const figure = page.getByRole('figure')
  await figure.getByRole('button', { name: 'Bar chart' }).click()
  await expect(figure.locator('.recharts-bar-rectangle').first()).toBeVisible()
  await expect(figure.locator('.recharts-reference-area')).toHaveCount(2)
  await page.screenshot({ path: 'node_modules/.tmp/shots/analytics-bars.png' })
  await page.getByRole('application').focus()
  await page.keyboard.press('ArrowRight')
  const answer = metrics(new URLSearchParams('measure=accepted_messages'))
  await expect(page.locator('[data-chart-tooltip]')).toContainText(answer.series[0]!.points[1]!.value!.toLocaleString('en-US'))
  await figure.getByRole('button', { name: 'Line chart' }).click()
  await expect(figure.locator('.recharts-line-curve')).toBeVisible()
  await expect(page.getByLabel('Measure', { exact: true })).toHaveText('Accepted messages')
})

test('mobile filters retain the period and the menu opens another section', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await mockApi(page)
  await page.goto('/analytics')
  const filters = page.getByRole('button', { name: /^Filters/ })
  await filters.press('Enter')
  await choose(page.getByLabel('Period', { exact: true }), 'Last 7 days')
  await filters.press('Enter')
  await expect(filters).toContainText('Last 7 days')
  await expect(page.getByRole('figure')).toBeInViewport()
  await page.getByRole('button', { name: 'Open navigation' }).press('Enter')
  await page.getByRole('link', { name: 'Settings', exact: true }).press('Enter')
  await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible()
})

test('load only uses capacity from the same origin and keeps a real zero', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics?view=gateway')
  await instead(page, '/metrics/runtime', { json: { ...none, items: [
    { gauge: 'workers_busy', origin: 'process', value: 0, reason: null },
    { gauge: 'workers', origin: 'process', value: 16, reason: null },
    { gauge: 'memory_bytes', origin: 'process', value: 256, reason: null },
    { gauge: 'memory_limit_bytes', origin: 'host', value: 1024, reason: null },
  ] } })
  const meters = table(page, 'Readings').getByRole('meter')
  await expect(meters).toHaveCount(1)
  await expect(meters).toHaveAttribute('aria-valuetext', '0 / 16')
})

test('the custom calendar rejects a nonexistent day and keeps local time', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics?from=2026-12-01T00:00:00.000Z&to=2026-12-08T00:00:00.000Z&zone=Asia/Jakarta')
  const from = page.getByLabel('From', { exact: true })
  await from.fill('2026-02-30T07:00')
  await expect(from).toHaveAttribute('aria-invalid', 'true')
  await from.fill('2026-12-01T07:00')
  await page.getByRole('button', { name: 'Choose date' }).first().click()
  await page.getByRole('button', { name: '2026-12-02' }).click()
  await page.getByRole('button', { name: 'Apply', exact: true }).click()
  await page.getByRole('button', { name: 'Show this time' }).click()
  await expect.poll(() => new URL(page.url()).searchParams.get('from')).toBe('2026-12-02T00:00:00.000Z')
})

test('a value that is not known says why and is never zero', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics?measure=delivery_rate')
  await page.getByRole('button', { name: /^Show more/ }).or(table(page, 'Every point')).first().waitFor()
  const few = table(page, 'Every point').getByRole('row').filter({ hasText: 'Too few samples' })
  await expect(few).toHaveCount(1)
  await expect(few).toContainText('Not known')
  await expect(few.getByRole('cell').nth(1)).not.toContainText('0')
  await expect(page.getByText('1 of 3 accounts did not report deliveries.')).toBeVisible()
  await page.goto('/analytics?view=gateway')
  await expect(page.getByText('Not known: no limit is set')).toBeVisible()
  await page.goto('/analytics?view=cost')
  await expect(page.getByText('Not known: no price')).toBeVisible()
  await expect(page.getByRole('navigation', { name: 'Analytics views' }).locator('[aria-current=page]')).toHaveText('Cost')
})

test('a gap is marked in the chart, explained in its legend and announced in text', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics')
  await expect(page.getByRole('status').filter({ hasText: /Events were lost between .*, at most 340\./ })).toBeVisible()
  await expect(page.getByRole('figure').getByRole('listitem').filter({ hasText: 'Events were lost' })).toBeVisible()
  await expect(page.locator('.recharts-reference-area')).toHaveCount(2)
  await expect(table(page, 'Every point').getByRole('row').filter({ hasText: 'Some events of this time were lost' })).toContainText('Not known')
})

test('the table has the numbers of the answer, and the chart shows the same with the keyboard', async ({ page }) => {
  await mockApi(page)
  const answered = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/v1/metrics')
  await page.goto('/analytics')
  const answer = (await (await answered).json()) as MetricAnswer
  const rows = table(page, 'Every point').getByRole('row')
  await expect(rows).toHaveCount(25)
  const points = answer.series[0]!.points.toReversed()
  const expected = points.map((p) => (p.value === null ? 'Not known' : p.value.toLocaleString('en-US')))
  const cells = await rows.evaluateAll((all) => all.slice(1).map((row) => row.querySelectorAll('[role=cell]')[1]?.lastElementChild?.textContent))
  expect(cells).toEqual(expected)
  await page.getByRole('application').focus()
  await page.keyboard.press('ArrowRight')
  await expect(page.locator('[data-chart-tooltip]')).toContainText(expected.at(-2)!)
})

test('the measure is in the address, and going back restores it', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics?group=account&measure=attempts')
  await expect(page).toHaveURL(/zone=.*project=|project=.*zone=/)
  await choose(page.getByLabel('Measure'), 'Delivery rate')
  await expect(page).toHaveURL(/measure=delivery_rate/)
  await expect(page).toHaveURL(/group=account/)
  await expect(page.getByRole('heading', { name: 'Delivery rate' })).toBeVisible()
  // Messages have no account yet when they are accepted, and the server refuses to group them by it.
  const request = page.waitForRequest((r) => r.url().includes('measure=accepted_messages'))
  await choose(page.getByLabel('Measure'), 'Accepted messages')
  expect(new URL((await request).url()).searchParams.has('group_by')).toBe(false)
  await page.goBack()
  await page.goBack()
  await expect(page.getByLabel('Measure')).toHaveText('Attempts')
  await expect(page.getByLabel('Group by')).toHaveText('Account')
  await expect(page.getByRole('heading', { name: 'Attempts' })).toBeVisible()
})

test('a change that an unfinished hour withholds can be had by leaving it out', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/metrics?*', (route) => {
    const answer = metrics(new URL(route.request().url()).searchParams)
    if (!route.request().url().includes('&to=')) answer.series[0]!.total.note = 'partial'
    return route.fulfill({ json: answer })
  })
  await page.goto('/analytics?compare=previous')
  await expect(table(page, 'Total')).toContainText('Not given. Incomplete')
  await page.getByRole('button', { name: 'Leave out the unfinished step' }).click()
  await expect(page).toHaveURL(/finished=yes/)
  await expect(table(page, 'Total')).toContainText('12.4% higher')
})

test('an export asks for what is on the screen', async ({ page }) => {
  await mockApi(page)
  const answered = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/v1/metrics')
  await page.goto('/analytics?measure=attempts&group=account&class=otp&zone=Europe/Berlin')
  const answer = (await (await answered).json()) as MetricAnswer
  for (const format of ['csv', 'json']) {
    const href = await page.getByRole('button', { name: `Export ${format.toUpperCase()}` }).or(page.getByRole('link', { name: `Export ${format.toUpperCase()}` })).getAttribute('href')
    const url = new URL(href!, 'http://localhost')
    expect(url.pathname).toBe('/api/v1/metrics/export')
    expect(Object.fromEntries(url.searchParams)).toEqual({ measure: 'attempts', project_id: id('prj', 1), environment: 'production', time_zone: 'Europe/Berlin', class: 'otp', from: answer.from, to: answer.to, step: '1h', group_by: 'account', format })
  }
})

test('a refused question shows what is wrong with it', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics?zone=Nowhere')
  await instead(page, '/metrics', { status: 422, json: { status: 422, code: 'validation_failed', detail: 'The request is not valid.', errors: [{ path: 'time_zone', code: 'invalid', message: 'There is no such time zone.' }] } })
  await expect(page.getByRole('alert')).toContainText('There is no such time zone.')
  await expect(page.getByRole('button', { name: 'Reset the view' }).or(page.getByRole('link', { name: 'Reset the view' }))).toBeVisible()
})

test('without the metrics database the page says that mail goes on', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics')
  await instead(page, '/metrics', down)
  const alert = page.getByRole('alert')
  await expect(alert).toContainText('Mail is not affected', { timeout: 15_000 })
  await expect(alert).toContainText('that does not mean zero')
})

test('someone without provider.read sees the overview without the hidden parts', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/session', (route) => route.fulfill({ json: { user: { id: id('usr', 2), email: 'support@example.com', display_name: 'Support' }, csrf_token: 'test', verified_at: new Date().toISOString(), second_factor: null, grants: [{ role: 'support', scope: { project_id: id('prj', 1) }, permissions: ['message.read', 'metrics.read'], expires_at: null }] } }))
  await page.route('**/api/v1/overview?*', (route) => route.fulfill({ json: { ...overview(), blocked_accounts: null, low_limits: null } }))
  let asked = false
  page.on('request', (r) => { asked ||= r.url().endsWith('/api/v1/accounts') })
  await page.goto('/overview')
  await expect(page.getByText('Your role does not include accounts and quotas')).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Accounts that cannot send' })).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Quotas nearly used up' })).toHaveCount(0)
  const accepted = table(page, 'Messages accepted in this period')
  await expect(accepted).toContainText('18,422')
  const delivered = accepted.getByRole('row').filter({ hasText: 'Delivered' })
  await expect(delivered.getByRole('cell')).toHaveText(['Delivered', '18,032', '17,515'])
  expect(asked).toBe(false)
  await page.goto('/analytics')
  await expect(table(page, 'Every point')).toBeVisible()
  await expect(page.getByText('Export CSV')).toHaveCount(0)
  await expect(page.getByRole('link', { name: 'Gateway load' })).toHaveCount(0)
})

test('trouble with an account leads to its messages, and the period is in the address', async ({ page }) => {
  await mockApi(page)
  await page.goto('/overview')
  await expect(page.getByRole('link', { name: 'Show messages of Brevo backup: Throttled' })).toHaveAttribute('href', new RegExp(`/messages\\?.*account_id=${id('acc', 2)}&outcome=throttled&attempt_from=.+&attempt_to=.+`))
  const request = page.waitForRequest((r) => r.url().includes('/overview?') && Date.now() - Date.parse(new URL(r.url()).searchParams.get('from') ?? '') > 6 * 86_400_000)
  await choose(page.getByLabel('Period', { exact: true }), 'Last 7 days')
  await request
  await expect(page).toHaveURL(/period=7d/)
})

test('the messages behind a number are those of its period, until the filters are cleared', async ({ page }) => {
  await mockApi(page)
  await page.goto('/overview')
  const asked = page.waitForRequest((r) => new URL(r.url()).searchParams.has('attempt_from'))
  await page.getByRole('link', { name: 'Show messages of Brevo backup: Throttled' }).click()
  const params = new URL((await asked).url()).searchParams
  expect([params.get('outcome'), params.has('attempt_to'), params.has('from')]).toEqual(['throttled', true, false])
  await expect(page.getByText(/^Attempts since .+ and before .+/)).toBeVisible()
  await page.getByRole('button', { name: 'Clear filters' }).click()
  await expect(page.getByText(/^Attempts since/)).toHaveCount(0)
  await expect(page).not.toHaveURL(/attempt_/)
})

test('merged groups are named beside the ones that are left out', async ({ page }) => {
  await mockApi(page)
  await page.goto('/analytics?group=class')
  await expect(page.getByText('some mail of this period is counted under “Other”')).toBeVisible()
  await expect(page.getByText('2 more groups are not shown')).toBeVisible()
})

test('mail that needs a decision never reads as all clear', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/incidents?*', (route) => route.fulfill({ json: none }))
  await page.route('**/api/v1/overview?*', (route) => route.fulfill({ json: { ...quiet(), messages: overview().messages } }))
  await page.goto('/overview')
  await expect(page.getByText('for 3 messages of this period')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Decide' })).toHaveAttribute('href', /view=unknown/)
  await expect(page.getByText(/^Nothing needs attention/)).toHaveCount(0)
})

test('incidents that cannot be loaded never read as all clear', async ({ page }) => {
  await mockApi(page)
  await page.route('**/api/v1/overview?*', (route) => route.fulfill({ json: quiet() }))
  await page.route('**/api/v1/incidents?*', (route) => route.fulfill({ status: 403, json: { status: 403, code: 'permission_denied', detail: 'No.' } }))
  await page.goto('/overview')
  await expect(page.getByText('Open incidents could not be loaded')).toBeVisible()
  await expect(page.getByText(/^Nothing needs attention/)).toHaveCount(0)
})

test('before the first message the overview leads to the setup', async ({ page }) => {
  await mockApi(page, { messages: 'none' })
  const empty = { ...quiet().messages, accepted: 0, delivered: 0, provider_accepted: 0, partial: 0, failed: 0, unknown: 0, waiting: 0, states: {} }
  await page.route('**/api/v1/overview?*', (route) => route.fulfill({ json: { ...quiet(), messages: empty, messages_before: empty } }))
  await page.goto('/overview')
  await expect(page.getByText('No messages yet')).toBeVisible()
  await expect(page.getByText('Set up sending')).toHaveAttribute('href', /\/setup/)
})
