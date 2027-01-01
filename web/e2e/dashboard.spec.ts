import { choose } from './choose'
import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'
import { mockApi, unknownMessage } from './fixtures'
import { checkViews } from './views'

checkViews([
  { name: 'admin', path: '/', options: { setup: 'needs_admin', signedIn: false }, ready: (p) => expect(p.getByLabel('Setup code')).toBeVisible() },
  { name: 'sign-in', path: '/', options: { signedIn: false }, ready: (p) => expect(p.getByRole('button', { name: 'Continue with Example SSO' })).toBeVisible() },
  { name: 'invitation', path: '/invitation#mc_invite_example', options: { signedIn: false }, ready: (p) => expect(p.getByRole('button', { name: 'Create my account' })).toBeVisible() },
  { name: 'recovery', path: '/recovery', options: { signedIn: false }, ready: (p) => expect(p.getByLabel('Recovery code')).toBeVisible() },
  { name: 'account', path: '/account', ready: (p) => expect(p.getByText('Firefox on Linux')).toBeVisible() },
  { name: 'members', path: '/members', ready: (p) => expect(p.getByText('Budi Santoso').first()).toBeVisible() },
  { name: 'roles', path: '/members?view=roles', ready: (p) => expect(p.getByText('Support').first()).toBeVisible() },
  { name: 'programs', path: '/members?view=programs', ready: (p) => expect(p.getByText('Deployment').first()).toBeVisible() },
  { name: 'data', path: '/data', options: { restored: true }, ready: (p) => expect(p.getByText('42 messages were not finished')).toBeVisible() },
  { name: 'settings', path: '/settings', ready: (p) => expect(p.getByText('https://sso.example.com/realms/main')).toBeVisible() },
  { name: 'setup', path: '/setup', options: { setup: 'needs_account', accounts: [] }, ready: (p) => expect(p.getByLabel('Host', { exact: true })).toBeVisible() },
  { name: 'messages', path: '/messages', ready: (p) => expect(p.getByRole('row').nth(3)).toBeVisible() },
  { name: 'messages-empty', path: '/messages', options: { messages: 'none', setup: 'needs_account' }, ready: (p) => expect(p.getByText('No messages yet')).toBeVisible() },
  { name: 'messages-denied', path: '/messages', options: { messages: 'denied' }, ready: (p) => expect(p.getByText('You do not have access to this')).toBeVisible() },
  { name: 'message', path: `/messages/${unknownMessage}`, ready: (p) => expect(p.getByText('Moved to Brevo backup')).toBeVisible() },
  { name: 'accounts', path: '/accounts', ready: (p) => expect(p.getByText('Primary SES').first()).toBeVisible() },
  { name: 'queue', path: '/queue', ready: (p) => expect(p.getByText('Waiting for the new footer')).toBeVisible() },
  { name: 'unknown', path: '/queue?view=unknown', ready: (p) => expect(p.getByRole('button', { name: /Decide/ })).toBeVisible() },
  { name: 'dead', path: '/queue?view=dead', ready: (p) => expect(p.getByRole('cell').filter({ hasText: 'Attempts exhausted' }).first()).toBeVisible() },
  { name: 'routing', path: '/routing', ready: (p) => expect(p.getByText('Try a message')).toBeVisible() },
  { name: 'quotas', path: '/quotas', ready: (p) => expect(p.getByText('9,200 left of 50,000')).toBeVisible() },
  { name: 'suppressions', path: '/suppressions', ready: (p) => expect(p.getByText('j***@example.net').first()).toBeVisible() },
  { name: 'credentials', path: '/credentials', ready: (p) => expect(p.getByText('Shop backend').first()).toBeVisible() },
])

test('the command menu works with the sidebar collapsed and returns keyboard focus', async ({ page }) => {
  await mockApi(page)
  await page.goto('/overview')
  await page.getByRole('button', { name: 'Toggle navigation' }).click()
  const search = page.getByRole('button', { name: 'Command menu' })
  await search.press('Enter')
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(search).toBeFocused()
  await page.keyboard.press('Control+k')
  await page.getByRole('dialog').getByRole('combobox').fill('Routing')
  await page.keyboard.press('Enter')
  await expect(page.getByRole('heading', { name: 'Routing', exact: true })).toBeVisible()
})

test('the content and the menu scroll by themselves, and the page around them does not', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 420 })
  await mockApi(page)
  const top = (selector: string) => page.locator(selector).evaluate((node) => node.scrollTop)
  for (const path of ['/overview', '/quotas', '/accounts', '/messages']) {
    await page.goto(path)
    await expect(page.getByRole('row').or(page.getByRole('listitem')).nth(3)).toBeAttached()
    expect(await page.evaluate(() => document.documentElement.scrollHeight - innerHeight), path).toBe(0)
  }
  await page.goto('/quotas')
  await expect(page.getByText('9,200 left of 50,000')).toBeVisible()
  await page.mouse.move(800, 300)
  await page.mouse.wheel(0, 9000)
  await expect.poll(() => top('.scroller')).toBeGreaterThan(0)
  expect(await top('.rail-links')).toBe(0)
  const content = await top('.scroller')
  await page.mouse.move(100, 300)
  await page.mouse.wheel(0, 9000)
  await expect.poll(() => top('.rail-links')).toBeGreaterThan(0)
  await page.mouse.wheel(0, 9000)
  expect(await top('.scroller')).toBe(content)
  expect(await page.evaluate(() => scrollY)).toBe(0)
})

test('dismiss a dropdown without changing scope, then choose with the keyboard', async ({ page }) => {
  await mockApi(page)
  await page.goto('/messages')
  const field = page.getByRole('combobox', { name: 'Environment' })
  await expect(field).toHaveText('Production')
  await field.press('Enter')
  await expect(page.getByRole('option', { name: 'Production' })).toBeFocused()
  // The content policy of the gateway blocks styles that a component inserts.
  await expect(page.locator('style[data-href*="base-ui"]')).toHaveCount(0)
  await page.keyboard.press('Home')
  await expect(page.getByRole('option', { name: 'Development' })).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(field).toBeFocused()
  await expect(field).toHaveText('Production')
  await field.press('Enter')
  await expect(page.getByRole('option', { name: 'Production' })).toBeFocused()
  await page.keyboard.press('Home')
  await expect(page.getByRole('option', { name: 'Development' })).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/env=development/)
})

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
  const prompt = page.getByRole('dialog', { name: 'Confirm that it is you' })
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

test('sending an unknown outcome again needs the duplicate risk to be accepted', async ({ page }) => {
  await mockApi(page)
  await page.goto('/queue?view=unknown')
  await page.getByRole('button', { name: /Decide/ }).click()
  await page.getByLabel('No, send it again').check()
  await page.getByLabel('Reason').fill('Not in the Brevo log')
  await page.getByRole('button', { name: 'Send again' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.getByLabel(/may get this message twice/).check()
  const request = page.waitForRequest((r) => r.url().endsWith('/resolve'))
  await page.getByRole('button', { name: 'Send again' }).click()
  expect((await request).postDataJSON()).toEqual({ resolution: 'resend', acknowledge_duplicate_risk: true, reason: 'Not in the Brevo log' })
  await expect(page.getByText('The message is queued again')).toBeVisible()
})

test('a replay is checked first and says what it did', async ({ page }) => {
  await mockApi(page)
  await page.goto('/queue?view=dead')
  const boxes = page.getByRole('checkbox', { name: /Select/ })
  await expect(boxes.nth(1)).toBeDisabled()
  await boxes.nth(0).click()
  await boxes.nth(2).click()
  await page.getByRole('button', { name: 'Replay 2 selected' }).click()
  await page.getByRole('button', { name: 'Check first' }).click()
  await expect(page.getByText('1 of 2 can be replayed.')).toBeVisible()
  await expect(page.getByText('A one-time message cannot be sent late')).toBeVisible()
  await page.getByLabel('Reason').fill('Provider is back')
  await page.getByRole('button', { name: 'Replay', exact: true }).click()
  await expect(page.getByText('1 of 2 replayed')).toBeVisible()
})

test('a policy is edited, tried unsaved, and shows what the server refuses', async ({ page }) => {
  await mockApi(page)
  await page.goto('/routing')
  await page.getByRole('button', { name: 'Edit' }).click()
  await choose(page.getByLabel('Strategy of Urgent'), 'Round robin')
  await expect(page.getByText('Edit this condition in the document view.')).toBeVisible()
  await page.getByLabel('From').fill('billing@example.com')
  const request = page.waitForRequest((r) => r.url().endsWith('/simulate'))
  await page.getByRole('button', { name: 'Show the route' }).click()
  const sent = (await request).postDataJSON()
  expect(sent.draft.pools[0].strategy).toBe('round_robin')
  expect(sent.draft.rules[1].when).toEqual({ any: [{ class: 'marketing' }, { recipient_domain: 'example.org' }] })
  await expect(page.getByText('Sent through Primary SES')).toBeVisible()
  await expect(page.getByText('Resend: account not enabled')).toBeVisible()
  await page.getByRole('button', { name: 'Save and activate' }).click()
  await expect(page.getByRole('alert')).toContainText('A pool needs a member.')
  const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => `${n.html} ${n.failureSummary}`).join(' | ')}`)).toEqual([])
  await page.screenshot({ path: 'node_modules/.tmp/shots/routing-edit.png', fullPage: true })
})

test('a required second factor leads to its setup and then shows the recovery codes once', async ({ page }) => {
  await mockApi(page, { secondFactor: 'enroll' })
  await page.goto('/messages')
  await expect(page).toHaveURL(/\/account/)
  await expect(page.getByText('Your administrator requires a second factor.')).toBeVisible()
  await page.getByRole('button', { name: 'Set up authenticator app' }).click()
  await expect(page.getByRole('img', { name: /QR code/ })).toBeVisible()
  await expect(page.getByText('JBSWY3DPEHPK3PXP')).toBeVisible()
  await page.getByLabel('Code', { exact: true }).fill('123456')
  await page.getByRole('button', { name: 'Turn on' }).click()
  const codes = page.getByRole('dialog', { name: 'Save your recovery codes' })
  await expect(codes.getByRole('listitem')).toHaveCount(10)
  await codes.getByRole('button', { name: 'I have saved them' }).click()
  await expect(codes).toBeHidden()
})

test('a session that still needs its second factor shows nothing else', async ({ page }) => {
  await mockApi(page, { secondFactor: 'verify' })
  await page.goto('/messages')
  await expect(page.getByRole('heading', { name: 'Confirm your second factor' })).toBeVisible()
  await expect(page.getByRole('navigation')).toHaveCount(0)
})

test('an invitation shows its link once', async ({ page }) => {
  await mockApi(page)
  await page.goto('/members')
  await page.getByRole('button', { name: 'Invite' }).click()
  await page.getByLabel('Email').fill('new@example.com')
  await choose(page.getByLabel('Applies to'), 'Storefront, production only')
  const request = page.waitForRequest((r) => r.method() === 'POST' && r.url().endsWith('/invitations'))
  await page.getByRole('button', { name: 'Create invitation' }).click()
  expect((await request).postDataJSON()).toMatchObject({ email: 'new@example.com', role: 'viewer', environment: 'production', grant_expires_at: null })
  await expect(page.getByText('https://mail.example.com/invitation#mc_invite_example')).toBeVisible()
})

test('a refused return from a provider says so and leads back', async ({ page }) => {
  await mockApi(page, { signedIn: false })
  const request = page.waitForRequest((r) => r.url().endsWith('/session/oidc/complete'))
  await page.goto('/sign-in/oidc/idp_example?state=s&code=c&iss=https%3A%2F%2Fsso.example.com')
  expect((await request).postDataJSON()).toEqual({ identity_provider_id: 'idp_example', state: 's', code: 'c', iss: 'https://sso.example.com' })
  await expect(page.getByText('This sign-in was not accepted.')).toBeVisible()
  await page.getByRole('link', { name: 'Back to sign in' }).click()
  await expect(page.getByLabel('Email')).toBeVisible()
})

test('every identity provider shows its own redirect address', async ({ page }) => {
  await mockApi(page)
  await page.goto('/settings')
  await page.getByRole('button', { name: 'Edit Example SSO' }).click()
  await expect(page.getByRole('dialog')).toContainText(/\/sign-in\/oidc\/idp_/)
})

test('after a restore nothing is sent without accepting the duplicate risk', async ({ page }) => {
  await mockApi(page, { restored: true })
  await page.goto('/data')
  await page.getByRole('button', { name: 'Send them' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Reason').fill('Host lost its disk')
  await dialog.getByRole('button', { name: 'Send them' }).click()
  await expect(dialog).toBeVisible()
  await dialog.getByLabel(/may get a message twice/).check()
  const request = page.waitForRequest((r) => r.url().endsWith('/restoration/decide'))
  await dialog.getByRole('button', { name: 'Send them' }).click()
  expect((await request).postDataJSON()).toEqual({ decision: 'release', acknowledge_duplicate_risk: true, reason: 'Host lost its disk' })
  await expect(page.getByText('42 messages released')).toBeVisible()
})

test('the switch to another database says how long mail pauses and that there is no way back', async ({ page }) => {
  await mockApi(page)
  await page.goto('/data')
  await page.getByRole('button', { name: 'Switch over' }).click()
  await expect(page.getByRole('dialog')).toContainText('about 7.4 s')
  await expect(page.getByRole('dialog')).toContainText('going back means moving everything again')
  await page.getByRole('dialog').getByRole('button', { name: 'Switch over' }).click()
  await expect(page.getByText('The switch begins as soon as the copy is ready')).toBeVisible()
})

for (const path of ['/sources', '/quotas', '/incidents', '/settings', '/members', '/queue']) {
  test(`${path} can be left from each of its views`, async ({ page }) => {
    await mockApi(page)
    await page.goto(path)
    const views = page.locator('main nav a')
    await expect(views.first()).toBeVisible()
    for (let n = 0; n < (await views.count()); n++) await views.nth(n).click()
    await page.getByRole('link', { name: 'Overview' }).click()
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  })
}
