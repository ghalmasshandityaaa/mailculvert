import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'
import { mockApi, unknownMessage, type Options } from './fixtures'

const sizes = { phone: [390, 844], tablet: [820, 1180], desktop: [1440, 900] } as const
const views: { name: string; path: string; ready: (page: Page) => Promise<void>; options?: Options }[] = [
  { name: 'admin', path: '/', options: { setup: 'needs_admin', signedIn: false }, ready: (p) => expect(p.getByLabel('Setup code')).toBeVisible() },
  { name: 'sign-in', path: '/', options: { signedIn: false }, ready: (p) => expect(p.getByLabel('Email')).toBeVisible() },
  { name: 'setup', path: '/setup', options: { setup: 'needs_account', accounts: [] }, ready: (p) => expect(p.getByLabel('Host', { exact: true })).toBeVisible() },
  { name: 'messages', path: '/messages', ready: (p) => expect(p.getByRole('row').nth(3)).toBeVisible() },
  { name: 'messages-empty', path: '/messages', options: { messages: 'none', setup: 'needs_account' }, ready: (p) => expect(p.getByText('No messages yet')).toBeVisible() },
  { name: 'messages-denied', path: '/messages', options: { messages: 'denied' }, ready: (p) => expect(p.getByText('You do not have access to this')).toBeVisible() },
  { name: 'message', path: `/messages/${unknownMessage}`, ready: (p) => expect(p.getByText('Moved to Brevo backup')).toBeVisible() },
  { name: 'accounts', path: '/accounts', ready: (p) => expect(p.getByText('Primary SES').first()).toBeVisible() },
]

for (const [size, [width, height]] of Object.entries(sizes)) {
  for (const theme of ['light', 'dark'] as const) {
    for (const view of views) {
      test(`${view.name} ${size} ${theme}`, async ({ page }) => {
        await page.setViewportSize({ width, height })
        await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' })
        await mockApi(page, view.options)
        await page.goto(view.path)
        await view.ready(page)
        await page.evaluate(() => document.fonts.ready)
        await page.screenshot({ path: `node_modules/.tmp/shots/${view.name}-${size}-${theme}.png` })
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
        expect(overflow, 'horizontal overflow').toBeLessThanOrEqual(0)
        const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
        expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(' | ')}`)).toEqual([])
      })
    }
  }
}

test('messages can be opened, filtered and searched with the keyboard alone', async ({ page }) => {
  await mockApi(page)
  await page.goto('/messages')
  await expect(page.getByRole('row').nth(3)).toBeVisible()
  await page.locator('body').press('/')
  await expect(page.getByLabel('Search messages')).toBeFocused()
  await page.keyboard.type('msg_1')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/q=msg_1/)
  await page.locator('[data-row="0"]').focus()
  await page.keyboard.press('ArrowDown')
  await page.keyboard.press('j')
  await expect(page.locator('[data-row="2"]')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByText('Moved to Brevo backup')).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.keyboard.type('sending')
  await page.keyboard.press('Enter')
  await expect(page.getByRole('heading', { name: 'Sending accounts' })).toBeVisible()
})

test('a long list loads more pages and keeps few rows in the document', async ({ page }) => {
  await mockApi(page)
  await page.goto('/messages')
  const table = page.getByRole('table', { name: 'Messages' })
  await expect(page.locator('[data-row="0"]')).toBeVisible()
  await table.evaluate((node) => { node.scrollTop = 100 * 38 })
  await expect(page.locator('[data-row="110"]')).toBeAttached()
  expect(await page.locator('[data-row]').count()).toBeLessThan(60)
})

test('an unreachable gateway is explained and can be retried', async ({ page }) => {
  await mockApi(page, { messages: 'down' })
  await page.goto('/messages')
  await expect(page.getByText('The gateway did not answer. Check that it is running.')).toBeVisible({ timeout: 15_000 })
  await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible()
})

test('losing the event stream is announced, and the notice goes away on reconnection', async ({ page }) => {
  await mockApi(page)
  await page.goto('/messages')
  await expect(page.locator('[data-row="0"]')).toBeVisible()
  const notice = page.getByText('Live updates are disconnected.')
  await expect(notice).toBeHidden()
  await page.evaluate(() => (window as unknown as { eventSource: EventSource }).eventSource.onerror?.(new Event('error')))
  await expect(notice).toBeVisible()
  await page.evaluate(() => (window as unknown as { eventSource: EventSource }).eventSource.onopen?.(new Event('open')))
  await expect(notice).toBeHidden()
})

test('an action that needs a recent sign-in asks for the password and then continues', async ({ page }) => {
  await mockApi(page, { setup: 'needs_credential' })
  await page.goto('/setup')
  await page.getByLabel('Name', { exact: true }).fill('Shop')
  await page.getByLabel('May send as').fill('@example.com')
  await page.getByRole('button', { name: 'Create credential' }).click()
  const prompt = page.getByRole('dialog', { name: 'Confirm your password' })
  await prompt.getByLabel('Password').fill('wrong')
  await page.keyboard.press('Enter')
  await expect(prompt.getByText('The password is wrong.')).toBeVisible()
  await prompt.getByLabel('Password').fill('correct horse battery')
  await page.keyboard.press('Enter')
  await expect(page.getByText('shown-once')).toBeVisible()
  await expect(prompt).toBeHidden()
})

test('cancelling the password prompt leaves the form filled in', async ({ page }) => {
  await mockApi(page, { setup: 'needs_credential' })
  await page.goto('/setup')
  await page.getByLabel('Name', { exact: true }).fill('Shop')
  await page.getByLabel('May send as').fill('@example.com')
  await page.getByRole('button', { name: 'Create credential' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByText('Confirm your password to continue.')).toBeVisible()
  await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Shop')
})
