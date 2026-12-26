import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'
import { mockApi, type Options } from './fixtures'

const sizes = { phone: [390, 844], tablet: [820, 1180], desktop: [1440, 900] } as const
export type View = { name: string; path: string; ready: (page: Page) => Promise<void>; options?: Options }

/** Every view at three widths and in both themes: a screenshot, no sideways scrolling, and WCAG 2.2 AA. */
export function checkViews(views: View[]) {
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
}
