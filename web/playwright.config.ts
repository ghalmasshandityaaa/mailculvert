import { defineConfig } from '@playwright/test'

// Two people can test two builds at once: E2E_PORT=4174 E2E_DIST=node_modules/.tmp/dist-b pnpm e2e
const port = process.env.E2E_PORT ?? '4173'
const url = `http://127.0.0.1:${port}`

export default defineConfig({
  testDir: 'e2e',
  outputDir: `node_modules/.tmp/playwright-${port}`,
  reporter: 'list',
  use: { baseURL: url, contextOptions: { reducedMotion: 'reduce' } },
  // Rust builds share this machine.
  workers: 4,
  fullyParallel: true,
  webServer: { command: `pnpm vite preview --host 127.0.0.1 --port ${port} --strictPort --bypass-lock --outDir ${process.env.E2E_DIST ?? 'dist'}`, url, reuseExistingServer: false },
})
