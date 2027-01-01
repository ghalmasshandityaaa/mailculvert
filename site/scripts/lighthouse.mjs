// Every page of the built site must score 100 in every category of Lighthouse, as a phone on a slow connection.
//   pnpm lighthouse                 all pages
//   pnpm lighthouse docs/send/      only those whose address begins with this
import { globSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { extname, join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { launch } from 'chrome-launcher'
import lighthouse from 'lighthouse'

const TRIES = 3
const base = '/mailculvert/'
const dist = new URL('../dist/', import.meta.url)
const types = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml', '.txt': 'text/plain',
  '.xml': 'application/xml', '.png': 'image/png', '.webp': 'image/webp', '.avif': 'image/avif', '.woff2': 'font/woff2',
}

// Like GitHub Pages: with compression, and with the same time in the cache.
const files = new Map()
const server = createServer((request, response) => {
  const path = decodeURIComponent(new URL(request.url, 'http://localhost').pathname)
  const name = path.slice(base.length) + (path.endsWith('/') ? 'index.html' : '')
  const type = types[extname(name)]
  try {
    if (!files.has(name)) {
      const plain = readFileSync(new URL(name, dist))
      files.set(name, /text|json|xml/.test(type) ? [gzipSync(plain), { 'Content-Encoding': 'gzip' }] : [plain, {}])
    }
    const [body, headers] = files.get(name)
    response.writeHead(200, { ...headers, 'Content-Type': type ?? 'application/octet-stream', 'Cache-Control': 'max-age=600' }).end(body)
  } catch {
    response.writeHead(404).end()
  }
})
await new Promise((done) => server.listen(0, '127.0.0.1', done))

// Without 404.html, which search engines must not list.
const wanted = process.argv[2] ?? ''
const pages = globSync('**/index.html', { cwd: dist }).map((file) => file.slice(0, -'index.html'.length)).filter((page) => page.startsWith(wanted)).sort()
const folder = mkdtempSync(join(tmpdir(), 'lighthouse-'))
// Under WSL the launcher turns the folder into a path of Windows, which Chrome for Linux creates right here. The flag after it wins.
const chrome = await launch({ chromeFlags: ['--headless=new', '--no-sandbox', `--user-data-dir=${folder}`], userDataDir: folder })
const failed = []
try {
  for (const page of pages) {
    let scores, report
    // A busy machine makes a page slower and never faster, so one good run is enough.
    for (let run = 0; run < TRIES && !scores?.every(([, score]) => score === 100); run++) {
      report = (await lighthouse(`http://127.0.0.1:${server.address().port}${base}${page}`, { port: chrome.port, logLevel: 'error' })).lhr
      if (report.runtimeError) throw new Error(`/${page}: ${report.runtimeError.message}`)
      scores = Object.values(report.categories).map(({ title, score }) => [title, Math.round(score * 100)])
    }
    const low = scores.filter(([, score]) => score < 100)
    console.log(`${low.length ? 'low ' : 'good'} /${page}${low.map(([title, score]) => `  ${title} ${score}`).join('')}`)
    if (!low.length) continue
    failed.push(page)
    for (const { auditRefs, score } of Object.values(report.categories))
      if (score < 1)
        for (const { id, weight } of auditRefs) {
          const audit = report.audits[id]
          if (weight && audit.score !== null && audit.score < 1) console.log(`       ${audit.title} ${audit.displayValue ?? ''} ${(audit.details?.items ?? []).slice(0, 3).map((item) => item.node?.snippet ?? item.url ?? item.href ?? '').join(' ')}`)
        }
  }
} finally {
  chrome.kill()
  server.close()
  rmSync(folder, { recursive: true, force: true, maxRetries: 5 })
}
console.log(pages.length ? `${pages.length - failed.length} of ${pages.length} pages score 100 everywhere` : 'No pages in dist')
process.exit(!pages.length || failed.length ? 1 : 0)
