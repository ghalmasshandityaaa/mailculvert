import { choose } from './choose'
import { expect, test } from '@playwright/test'
import { id, mockApi, unknownMessage } from './fixtures'
import { checkViews } from './views'

checkViews([
  { name: 'audit', path: '/audit', ready: (p) => expect(p.getByText('4,182 entries checked')).toBeVisible() },
  { name: 'logs', path: '/logs', ready: (p) => expect(p.getByText('12 events were dropped')).toBeVisible() },
  { name: 'domains', path: '/domains', ready: (p) => expect(p.getByText('There is no DMARC record.')).toBeVisible() },
  { name: 'developers', path: '/developers', ready: (p) => expect(p.getByLabel('API key')).toBeVisible() },
  { name: 'messages-filters', path: '/messages?outcome=throttled&domain=example.net', ready: (p) => expect(p.getByLabel('Recipient domain')).toHaveValue('example.net') },
  { name: 'message-content', path: `/messages/${unknownMessage}`, ready: async (p) => {
    await p.getByRole('button', { name: 'Show content' }).click()
    await expect(p.frameLocator('iframe').getByText('Your code is on its way.')).toBeVisible()
  } },
  { name: 'account-manage', path: '/accounts', ready: async (p) => {
    await p.getByRole('button', { name: 'Manage Brevo backup' }).click()
    await expect(p.getByRole('button', { name: 'Drain Brevo backup' })).toBeVisible()
  } },
])

test('a complete address is searched for without entering the address bar', async ({ page }) => {
  await mockApi(page)
  await page.goto('/messages')
  const request = page.waitForRequest((r) => r.url().includes('recipient='))
  await page.getByLabel('Search messages').fill('customer@example.net')
  await page.keyboard.press('Enter')
  expect(new URL((await request).url()).searchParams.get('recipient')).toBe('customer@example.net')
  expect(page.url()).not.toContain('customer')
})

test('a saved search is applied, and the address of the view can be shared', async ({ page }) => {
  await mockApi(page)
  await page.goto('/messages')
  await choose(page.getByLabel('Saved search'), 'Throttled today')
  await expect(page).toHaveURL(/outcome=throttled/)
  await expect(page.getByLabel('Attempt outcome')).toHaveText('Throttled')
})

test('message content cannot run scripts or reach the dashboard', async ({ page }) => {
  await mockApi(page)
  await page.route('**/content', (route) => route.fulfill({ json: { subject: 'x', headers: [], text: null, html: '<p>shown</p><script>parent.document.title = "taken"</script><img src="https://tracker.example/pixel">', blocked_images: 1, attachments: [], truncated: false } }))
  const outside: string[] = []
  page.on('request', (r) => { if (r.url().includes('tracker.example')) outside.push(r.url()) })
  await page.goto(`/messages/${unknownMessage}`)
  await page.getByRole('button', { name: 'Show content' }).click()
  const frame = page.locator('iframe')
  await expect(page.frameLocator('iframe').getByText('shown')).toBeVisible()
  await expect(frame).toHaveAttribute('sandbox', '')
  expect(await page.title()).not.toBe('taken')
})

test('disabling the last account needs a second, informed step', async ({ page }) => {
  await mockApi(page)
  const acknowledged: boolean[] = []
  await page.route('**/state', (route) => {
    const body = route.request().postDataJSON() as { acknowledge_last_account: boolean }
    acknowledged.push(body.acknowledge_last_account)
    return body.acknowledge_last_account ? route.fulfill({ json: {} }) : route.fulfill({ status: 409, contentType: 'application/problem+json', json: { status: 409, code: 'last_account', detail: 'This is the last account that can send.' } })
  })
  await page.goto('/accounts')
  await page.getByRole('button', { name: 'Manage Primary SES' }).click()
  await page.getByRole('button', { name: 'Disable Primary SES' }).click()
  await page.getByRole('button', { name: 'Disable', exact: true }).click()
  await expect(page.getByText('it waits until another account is enabled')).toBeVisible()
  await page.getByRole('button', { name: 'Disable the last account' }).click()
  await expect(page.getByText('Primary SES: disabled')).toBeVisible()
  expect(acknowledged).toEqual([false, true])
})

test('a new secret is shown once, with the time the old one still works', async ({ page }) => {
  await mockApi(page)
  await page.goto('/credentials')
  await page.getByRole('button', { name: 'New secret for Shop backend' }).click()
  const request = page.waitForRequest((r) => r.url().endsWith(`/credentials/${id('key', 1)}/rotate`))
  await page.getByRole('button', { name: 'Create new secret' }).click()
  expect((await request).postDataJSON()).toEqual({ overlap_seconds: 86_400 })
  const dialog = page.getByRole('dialog', { name: 'New secret for Shop backend' })
  await expect(dialog.getByText('the-new-secret')).toBeVisible()
  await expect(dialog).toContainText('The old one works until')
})

test('a broken audit trail is said clearly after a check', async ({ page }) => {
  await mockApi(page)
  await page.goto('/audit')
  await page.getByRole('button', { name: 'Check now' }).click()
  await page.getByRole('button', { name: 'Check', exact: true }).click()
  await expect(page.getByText('The audit trail is broken')).toBeVisible()
})
