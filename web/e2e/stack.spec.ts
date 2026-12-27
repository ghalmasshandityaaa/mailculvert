import { choose } from './choose'
import { execFileSync } from 'node:child_process'
import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'

// Runs against a fresh, real installation:
//   docker compose --profile sandbox up -d
//   MAILCULVERT_URL=http://127.0.0.1:8080 MAILPIT_URL=http://127.0.0.1:8026 pnpm e2e stack
const gateway = process.env.MAILCULVERT_URL
const mailpit = process.env.MAILPIT_URL

test.skip(!gateway || !mailpit, 'needs a running installation')

test('a fresh installation sends its first message from the browser', async ({ page }) => {
  const problems: string[] = []
  page.on('pageerror', (error) => problems.push(error.message))
  page.on('console', (message) => {
    if (message.type() === 'error' && !message.text().includes('401')) problems.push(message.text())
  })
  const code = execFileSync('docker', ['compose', 'exec', '-T', 'mailculvert', 'mailculvert', 'setup-code'], { cwd: '..', encoding: 'utf8' }).match(/mc_\S+/)?.[0]
  expect(code, 'setup code').toBeTruthy()

  await page.goto(gateway ?? '')
  await page.getByLabel('Setup code').fill(code ?? '')
  await page.getByLabel('Your name').fill('Ada Operator')
  await page.getByLabel('Email').fill('ada@example.com')
  await page.getByLabel('Password').fill('correct horse battery staple')
  await page.getByRole('button', { name: 'Create administrator' }).click()

  await page.getByRole('link', { name: 'Continue setup' }).click()
  await choose(page.getByLabel('Provider'), /Mailpit/i)
  await page.getByLabel('Allowed senders').fill('@example.com')
  await page.getByRole('checkbox', { name: /Allow a private network address/ }).click()
  await page.getByRole('button', { name: 'Save account' }).click()
  await page.getByRole('button', { name: 'Test connection' }).click()
  await page.getByRole('button', { name: 'Enable account' }).click()

  await page.getByLabel('Name', { exact: true }).fill('First application')
  await page.getByLabel('May send as').fill('@example.com')
  await page.getByRole('button', { name: 'Create credential' }).click()
  await expect(page.getByText('Copy the secret now.')).toBeVisible()
  await page.getByRole('button', { name: 'I have saved it' }).click()

  await page.getByLabel('To', { exact: true }).fill('first@example.net')
  await page.getByRole('button', { name: 'Send test message' }).click()
  await expect(page.getByRole('heading', { name: 'Timeline' })).toBeVisible()
  // No reload: the change has to arrive over the event stream.
  await expect(page.getByText('Accepted by provider').first()).toBeVisible({ timeout: 15_000 })
  await page.getByText('Why this account').click()
  await page.screenshot({ path: 'node_modules/.tmp/shots/stack-message.png', fullPage: true })
  const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(violations.map((violation) => violation.id)).toEqual([])

  const captured = await (await fetch(`${mailpit}/api/v1/messages`)).json()
  expect(captured.messages.map((m: { To: { Address: string }[] }) => m.To[0]?.Address)).toEqual(['first@example.net'])

  await page.getByRole('link', { name: 'Messages' }).click()
  await expect(page.locator('[data-row="0"]')).toContainText('Accepted by provider')
  expect(problems).toEqual([])
})
