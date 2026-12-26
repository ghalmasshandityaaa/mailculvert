import { expect, test, type Page, type Request } from '@playwright/test'
import { at, id, mockApi } from './fixtures'
import { limit, projects, sharedAccount } from './fixtures-tenancy'
import { checkViews } from './views'

const several = { several: true }
const settled = (page: Page) => page.getByRole('dialog').last().evaluate((node) => Promise.all(node.getAnimations().map((a) => a.finished)))
async function manage(page: Page, name: string) {
  await page.getByRole('button', { name: `Manage ${name}` }).click()
  await expect(page.getByRole('heading', { name })).toBeVisible()
  await settled(page)
}

checkViews([
  { name: 'workspaces', path: '/workspaces', options: several, ready: (p) => expect(p.getByRole('heading', { name: 'Former customer' })).toBeVisible() },
  { name: 'project-archive', path: '/workspaces', options: several, ready: async (p) => { await p.getByRole('button', { name: 'Archive Storefront' }).first().click(); await settled(p) } },
  { name: 'project-edit', path: '/workspaces', options: several, ready: async (p) => { await p.getByRole('button', { name: 'Edit Storefront' }).first().click(); await expect(p.getByLabel('Staging')).toBeChecked(); await settled(p) } },
  { name: 'tenancy-accounts', path: '/accounts', options: several, ready: (p) => expect(p.getByText(/only for Globex/)).toBeVisible() },
  { name: 'account-sharing', path: '/accounts', options: several, ready: async (p) => { await manage(p, 'Main relay'); await p.getByRole('button', { name: 'Change sharing' }).scrollIntoViewIfNeeded() } },
  { name: 'account-sharing-edit', path: '/accounts', options: several, ready: async (p) => { await manage(p, 'Main relay'); await p.getByRole('button', { name: 'Change sharing' }).click(); await expect(p.getByRole('dialog', { name: 'Share Main relay' })).toBeVisible(); await settled(p) } },
  { name: 'account-edit', path: '/accounts', options: several, ready: async (p) => { await manage(p, 'Main relay'); await p.getByRole('button', { name: 'Edit Main relay' }).click(); await expect(p.getByLabel('Host', { exact: true })).toHaveValue('smtp.example.com'); await settled(p) } },
  { name: 'quota-groups', path: '/quotas', options: several, ready: (p) => expect(p.getByText('No limit yet, so it holds nothing back')).toBeVisible() },
  { name: 'quota-group-edit', path: '/quotas', options: several, ready: async (p) => { await p.getByRole('button', { name: 'Edit Acme at Brevo' }).click(); await expect(p.getByLabel('Brevo receipts')).toBeChecked(); await settled(p) } },
  { name: 'credentials-archived', path: `/credentials?project=${id('prj', 2)}`, options: several, ready: (p) => expect(p.getByText('every credential here is refused')).toBeVisible() },
  { name: 'credentials-unused', path: `/credentials?project=${id('prj', 3)}&env=staging`, options: several, ready: (p) => expect(p.getByText('does not use staging')).toBeVisible() },
])

const problem = (status: number, code: string, detail: string) => ({ status, contentType: 'application/problem+json', json: { status, code, detail, request_id: id('req', 1) } })
const isCall = (method: string, path: string) => (r: Request) => r.method() === method && r.url().endsWith(`/api/v1${path}`)

test('a project is archived only after a choice about its waiting mail, and the last one only when that is known', async ({ page }) => {
  await mockApi(page, several)
  const sent: unknown[] = []
  await page.route(`**/projects/${id('prj', 1)}/archive`, (route) => {
    const body = route.request().postDataJSON() as { acknowledge_last_project: boolean }
    sent.push(body)
    return route.fulfill(body.acknowledge_last_project ? { json: projects()[0] } : problem(409, 'last_project', 'Nothing here could take mail any more.'))
  })
  await page.goto('/workspaces')
  await page.getByRole('table', { name: 'Projects in Acme' }).getByRole('button', { name: 'Archive Storefront' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('radio', { checked: true })).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Archive', exact: true }).click()
  await expect(dialog).toBeVisible()
  expect(sent).toEqual([])
  await dialog.getByLabel('Cancel it').check()
  await dialog.getByRole('button', { name: 'Archive', exact: true }).click()
  await expect(dialog.getByText('This is the last project in use in Acme.')).toBeVisible()
  await dialog.getByRole('button', { name: 'Archive the last one in use' }).click()
  await expect(page.getByText('Storefront archived')).toBeVisible()
  expect(sent).toEqual([{ waiting_mail: 'cancel', acknowledge_last_project: false }, { waiting_mail: 'cancel', acknowledge_last_project: true }])
})

test('what is archived with its workspace comes back only with it', async ({ page }) => {
  await mockApi(page, several)
  await page.goto('/workspaces')
  await expect(page.getByRole('button', { name: 'Bring back Newsletter' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Bring back Former customer' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Bring back Old shop' })).toHaveCount(0)
})

test('a new host asks for the password at its field, before anything is sent', async ({ page }) => {
  await mockApi(page, several)
  const sent: Request[] = []
  page.on('request', (r) => { if (r.method() === 'PUT') sent.push(r) })
  await page.goto('/accounts')
  await manage(page, 'Main relay')
  await page.getByRole('button', { name: 'Edit Main relay' }).click()
  const dialog = page.getByRole('dialog', { name: 'Change Main relay' })
  await expect(dialog).toContainText('Until the test has passed, mail goes on with the old settings.')
  await dialog.getByLabel('Host', { exact: true }).fill('smtp.other.example')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog.getByLabel('Password (optional)', { exact: true })).toBeFocused()
  await expect(dialog.getByLabel('Password (optional)', { exact: true })).toHaveAccessibleDescription(/enter this again/)
  expect(sent).toHaveLength(0)
  await dialog.getByLabel('Password (optional)', { exact: true }).fill('new password')
  await page.route(`**/accounts/${id('acc', 1)}`, (route) => route.fulfill(problem(422, 'account_test_failed', 'Nothing was changed, and the account goes on with its old settings. sign_in: refused')))
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog.getByRole('alert')).toContainText('the account goes on with its old settings')
  expect(sent[0]?.headers()['if-match']).toBe('"6"')
  expect(sent[0]?.postDataJSON()).toEqual({
    name: 'Main relay', settings: { host: 'smtp.other.example', port: 465, tls: 'implicit', username: 'relay' }, secrets: { password: 'new password' }, senders: ['@acme.example', 'news@globex.example'], max_concurrency: 5, allow_internal_destination: true })
})

test('only the fields of the chosen connection are asked for and sent', async ({ page }) => {
  await mockApi(page, several)
  await page.goto('/accounts')
  await page.getByRole('button', { name: 'Add account' }).click()
  await page.getByLabel('Provider').selectOption('brevo')
  await expect(page.getByLabel('API key')).toBeVisible()
  await page.getByLabel('Connection', { exact: true }).selectOption('smtp')
  await expect(page.getByLabel('API key')).toHaveCount(0)
  await page.getByLabel('Belongs to').selectOption('Only the workspace Globex')
  await page.getByLabel('SMTP login').fill('globex')
  await page.getByLabel('SMTP key').fill('key')
  await page.getByLabel('Allowed senders').fill('@globex.example')
  const request = page.waitForRequest(isCall('POST', '/accounts'))
  await page.route('**/api/v1/accounts', (route) => (route.request().method() === 'POST' ? route.fulfill(problem(422, 'validation_failed', 'No.')) : route.fallback()))
  await page.getByRole('button', { name: 'Save account' }).click()
  expect((await request).postDataJSON()).toMatchObject({ provider: 'brevo', workspace_id: id('wsp', 2), settings: { transport: 'smtp', username: 'globex' }, secrets: { smtp_key: 'key' } })
})

test('a change on top of somebody else is refused, and asks to look at the new state', async ({ page }) => {
  await mockApi(page, several)
  await page.route(`**/workspaces/${id('wsp', 2)}`, (route) => route.fulfill(problem(412, 'conflict', 'Somebody changed this.')))
  await page.goto('/workspaces')
  await page.getByRole('button', { name: 'Rename Globex' }).click()
  await page.getByLabel('Name', { exact: true }).fill('Globex Ltd')
  const request = page.waitForRequest(isCall('PUT', `/workspaces/${id('wsp', 2)}`))
  await page.getByRole('dialog').getByRole('button', { name: 'Rename' }).click()
  expect((await request).headers()['if-match']).toBe('"2"')
  await expect(page.getByRole('alert')).toContainText('Somebody else changed this while the dialog was open, so nothing was saved.')
  await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Globex Ltd')
})

test('a workspace that loses an account loses its senders there, and the last account needs a second step', async ({ page }) => {
  await mockApi(page, several)
  const sent: unknown[] = []
  await page.route(`**/accounts/${id('acc', 1)}/access`, (route) => {
    if (route.request().method() !== 'PUT') return route.fallback()
    const body = route.request().postDataJSON() as { acknowledge_last_account: boolean }
    sent.push(body)
    return route.fulfill(body.acknowledge_last_account ? { json: { everybody: false, workspace_ids: [], senders: [], version: 7 } } : problem(409, 'last_account', 'No other account can send mail.'))
  })
  await page.goto('/accounts')
  await manage(page, 'Main relay')
  await expect(page.getByText('Without a sender, Globex cannot send through this account.')).toBeVisible()
  await page.getByRole('button', { name: 'Change sharing' }).click()
  const dialog = page.getByRole('dialog', { name: 'Share Main relay' })
  await dialog.getByRole('group', { name: 'news@globex.example' }).getByLabel('Globex').check()
  await dialog.getByRole('group', { name: 'Who may use it' }).getByLabel('Acme').uncheck()
  await dialog.getByRole('button', { name: 'Save' }).click()
  await dialog.getByRole('button', { name: 'Save and leave a workspace without an account' }).click()
  await expect(page.getByText('Sharing saved')).toBeVisible()
  const body = { everybody: false, workspace_ids: [id('wsp', 2)], senders: [{ pattern: '@acme.example', workspace_ids: [] }, { pattern: 'news@globex.example', workspace_ids: [id('wsp', 2)] }] }
  expect(sent).toEqual([{ ...body, acknowledge_last_account: false }, { ...body, acknowledge_last_account: true }])
})

test('an account that is removed says whether it was deleted or archived, and closes its panel', async ({ page }) => {
  await mockApi(page, several)
  await page.goto('/accounts')
  await manage(page, 'Main relay')
  await expect(page.getByText('Disable it first.')).toBeVisible()
  await page.keyboard.press('Escape')
  await manage(page, 'Brevo receipts')
  await page.route(`**/accounts/${id('acc', 3)}`, (route) => route.fulfill({ json: { outcome: 'archived' } }))
  await page.getByRole('button', { name: 'Delete Brevo receipts' }).click()
  await page.getByRole('dialog', { name: 'Delete Brevo receipts' }).getByRole('button', { name: 'Delete' }).click()
  await expect(page.getByText('Brevo receipts archived.')).toBeVisible()
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('the picker tells projects of the same name apart, and an archived one can be read', async ({ page }) => {
  await mockApi(page, several)
  await page.goto('/messages')
  const picker = page.getByLabel('Project', { exact: true })
  await expect(picker).toHaveValue(id('prj', 1))
  await expect(page.getByText('in Acme')).toBeVisible()
  await page.getByLabel('Environment').selectOption('staging')
  await picker.selectOption(id('prj', 3))
  await expect(page.getByText('in Globex')).toBeVisible()
  await expect(page).toHaveURL(/env=production/)
  await picker.selectOption({ label: 'Newsletter (archived)' })
  await expect(page.getByText('Newsletter is archived and takes no new mail.')).toBeVisible()
  await expect(page.locator('[data-row="0"]')).toBeVisible()
})

test('a quota group gets one limit for all its accounts', async ({ page }) => {
  await mockApi(page, several)
  await page.goto('/quotas')
  await page.getByRole('button', { name: 'Add group' }).click()
  await page.getByLabel('Provider').selectOption('brevo')
  await expect(page.getByLabel('Brevo marketing')).toBeDisabled()
  await expect(page.getByText('Already in Acme at Brevo').first()).toBeVisible()
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Add limit for Relay contract' }).click()
  await page.getByLabel('Amount').fill('1000')
  const request = page.waitForRequest(isCall('POST', '/limits'))
  await page.route('**/api/v1/limits', (route) => (route.request().method() === 'POST' ? route.fulfill({ status: 201, json: limit(9, 'quota_group', id('qgr', 2)) }) : route.fallback()))
  await page.getByRole('button', { name: 'Add', exact: true }).click()
  expect((await request).postDataJSON()).toMatchObject({ owner: { kind: 'quota_group', id: id('qgr', 2) }, cap: 1000, unit: 'recipients' })
  await expect(page.getByText('Limit added')).toBeVisible()
})

test('a member of one workspace sees what a shared account has left, and nothing of the others', async ({ page }) => {
  await mockApi(page)
  const scope = { workspace_id: id('wsp', 1) }
  await page.route('**/api/v1/session', (route) => route.fulfill({ json: { user: { id: id('usr', 2), email: 'admin@acme.example', display_name: 'Budi' }, csrf_token: 'test', verified_at: at(10), second_factor: null,
    grants: [{ role: 'admin', scope, permissions: ['message.read', 'provider.read', 'provider.manage', 'project.manage', 'quota.read', 'quota.manage'], expires_at: null }] } }))
  await page.route('**/api/v1/accounts', (route) => route.fulfill({ json: { items: [sharedAccount()], next_cursor: null } }))
  await page.route('**/api/v1/limits*', (route) => route.fulfill({ json: { items: [limit(1, 'account', id('acc', 1), { is_shared: true, consumed: null, reserved: null })], next_cursor: null } }))
  const refused: string[] = []
  page.on('request', (r) => { if (/quota-groups|\/access$|\/events$/.test(new URL(r.url()).pathname.replace('/api/v1/events', ''))) refused.push(r.url()) })
  await page.goto('/accounts')
  await expect(page.getByText(/shared by the installation/)).toBeVisible()
  await expect(page.getByRole('button', { name: /Manage/ })).toHaveCount(0)
  await page.getByRole('button', { name: 'Details Main relay' }).click()
  const panel = page.getByRole('dialog')
  await expect(panel).toContainText('12,000 left of 50,000')
  await expect(panel).toContainText('@acme.example')
  await settled(page)
  await page.screenshot({ path: 'node_modules/.tmp/shots/shared-account.png' })
  await page.goto('/quotas')
  await expect(page.getByText('Shared with others')).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Quota groups' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /Edit|Delete/ })).toHaveCount(0)
  await page.goto('/workspaces')
  await expect(page.getByRole('button', { name: 'Rename Acme' })).toBeVisible()
  await expect(page.getByRole('button', { name: /Create workspace|Archive Acme/ })).toHaveCount(0)
  expect(refused).toEqual([])
})
