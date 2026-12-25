import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: 'e2e',
  outputDir: 'node_modules/.tmp/playwright',
  reporter: 'list',
  use: { baseURL: 'http://127.0.0.1:4173', contextOptions: { reducedMotion: 'reduce' } },
  // Rust builds share this machine.
  workers: 4,
  fullyParallel: true,
  webServer: { command: 'pnpm vite preview --host 127.0.0.1 --port 4173 --strictPort', url: 'http://127.0.0.1:4173', reuseExistingServer: false },
})
