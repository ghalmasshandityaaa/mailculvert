// Every link of the built site to itself must lead to a page, and every fragment to an element.
import { existsSync, globSync, readFileSync } from 'node:fs'

const origin = 'https://ghalmasshandityaaa.github.io'
const base = '/mailculvert/'
const dist = new URL('../dist/', import.meta.url)
const read = (path) => readFileSync(new URL(path, dist), 'utf8')
const ids = new Map()
const wrong = []

const pages = globSync('**/*.html', { cwd: dist })
for (const page of pages) {
  const here = new URL(page.replace(/index\.html$/, ''), origin + base)
  for (const [, href] of read(page).matchAll(/<(?:a|link|script|img|source)\b[^>]*?\s(?:href|src)="([^"]*)"/g)) {
    const to = new URL(href.replaceAll('&amp;', '&'), here)
    if (to.origin !== origin) continue
    const path = decodeURIComponent(to.pathname)
    const file = path.slice(base.length) + (path.endsWith('/') ? 'index.html' : '')
    if (!path.startsWith(base) || !existsSync(new URL(file, dist))) wrong.push(`${page}: ${href}`)
    else if (to.hash.length > 1 && file.endsWith('.html')) {
      if (!ids.has(file)) ids.set(file, new Set([...read(file).matchAll(/\sid="([^"]*)"/g)].map((match) => match[1])))
      if (!ids.get(file).has(decodeURIComponent(to.hash.slice(1)))) wrong.push(`${page}: ${href}`)
    }
  }
}
if (!pages.length || wrong.length) {
  console.error(pages.length ? `Links that lead nowhere:\n${[...new Set(wrong)].join('\n')}` : 'No pages in dist')
  process.exit(1)
}
console.log(`Links of ${pages.length} pages are good`)
