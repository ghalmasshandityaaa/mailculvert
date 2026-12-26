import type { Locator } from '@playwright/test'

export async function choose(field: Locator, name: string | RegExp, group?: string) {
  await field.click()
  const list = field.page().getByRole('listbox')
  const scope = group ? list.getByRole('group', { name: group }) : list
  await scope.getByRole('option', { name, exact: true }).click()
}
