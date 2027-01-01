import { readFile } from 'node:fs/promises'
import starlight from '@astrojs/starlight'
import { defineConfig } from 'astro/config'

const repository = 'https://github.com/ghalmasshandityaaa/mailculvert'
const docs = (label, ...pages) => ({ label, items: pages.map((page) => ({ slug: page ? `docs/${page}` : 'docs' })) })

// The search index exists only in a build. `astro dev` serves the one of the last build.
const searchIndex = {
  name: 'search-index',
  configureServer: ({ middlewares }) => {
    // Astro has already taken the base off the address.
    middlewares.use('/pagefind', async (request, response) => {
      const [path] = request.url.split('?')
      // Only names that Pagefind gives, so no path leaves the folder.
      const file = /^\/((fragment|index)\/)?\w[\w.-]*$/.test(path) && (await readFile(new URL(`dist/pagefind${path}`, import.meta.url)).catch(() => null))
      if (!file) response.statusCode = 404
      response.setHeader('Content-Type', path.endsWith('.js') ? 'text/javascript' : 'application/octet-stream')
      response.end(file || undefined)
    })
  },
}

// The colors of the GitHub themes by what they mark, in the colors of the site.
const code = {
  dark: {
    '#ff7b72': '#8ab7ff', // keywords
    '#79c0ff': '#6fd6d0', // constants and options
    '#a5d6ff': '#9be88d', // strings
    '#7ee787': '#8ab7ff', // names of properties and tags
    '#ffa657': '#f5f5f3', // variables
    '#d2a8ff': '#f5f5f3', // functions
    '#ffa198': '#ff8e87', // errors
    '#9198a1': '#adada7', // comments
  },
  light: {
    '#cf222e': '#215bbe',
    '#0550ae': '#0b6b73',
    '#0a3069': '#12750a',
    '#116329': '#215bbe',
    '#953800': '#1b1c1b',
    '#6639ba': '#1b1c1b',
    '#8250df': '#1b1c1b',
    '#82071e': '#bc2e39',
    '#59636e': '#646561',
  },
}

export default defineConfig({
  site: 'https://ghalmasshandityaaa.github.io',
  base: '/mailculvert',
  trailingSlash: 'always',
  vite: { plugins: [searchIndex] },
  integrations: [
    starlight({
      title: 'Mailculvert',
      description: 'Documentation of the self-hosted gateway for the email that your applications send.',
      favicon: '/favicon.svg',
      social: [{ icon: 'github', label: 'GitHub', href: repository }],
      editLink: { baseUrl: `${repository}/edit/main/site/` },
      disable404Route: true,
      components: {
        Head: './src/components/docs/Head.astro',
        SiteTitle: './src/components/SiteTitle.astro',
        ThemeSelect: './src/components/ThemeSwitch.astro',
        Search: './src/components/docs/Search.astro',
        Sidebar: './src/components/docs/Sidebar.astro',
        MarkdownContent: './src/components/docs/MarkdownContent.astro',
      },
      customCss: ['./src/styles/tokens.css', './src/styles/docs.css'],
      expressiveCode: {
        themes: ['github-dark-default', 'github-light-default'],
        // Commands look like any other code, without the window of a terminal.
        defaultProps: { overridesByLang: { 'bash,sh,shell,console': { frame: 'code' } } },
        customizeTheme: (theme) => {
          for (const { settings } of theme.settings) settings.foreground = code[theme.type][settings.foreground?.toLowerCase()] ?? settings.foreground
        },
        styleOverrides: {
          borderRadius: '20px',
          borderWidth: '0px',
          codeBackground: 'var(--muted)',
          codePaddingBlock: '1.125rem',
          codePaddingInline: '1.375rem',
          frames: {
            frameBoxShadowCssValue: 'var(--hair)',
            editorTabBarBackground: 'var(--muted)',
            editorActiveTabBackground: 'transparent',
            editorActiveTabForeground: 'var(--muted-foreground)',
            tooltipSuccessBackground: 'var(--post)',
            tooltipSuccessForeground: 'var(--post-ink)',
          },
        },
      },
      sidebar: [
        docs('Start', '', 'start/quickstart', 'start/installation', 'start/first-message', 'start/how-it-works'),
        docs('Send mail', 'send/smtp', 'send/rest', 'send/attachments', 'send/idempotency', 'send/classes', 'send/sources', 'send/outcomes'),
        docs('Libraries', 'libraries', 'libraries/node', 'libraries/nestjs', 'libraries/python', 'libraries/go', 'libraries/rust'),
        docs('Route and limit', 'route/accounts', 'route/routing', 'route/strategies', 'route/quotas', 'route/budgets', 'route/suppressions', 'reference/deliverability'),
        docs('Dashboard', 'dashboard', 'dashboard/messages', 'dashboard/queue', 'dashboard/analytics', 'dashboard/incidents', 'dashboard/audit-and-log', 'dashboard/workspaces'),
        docs('Run it', 'run/production', 'run/configuration', 'run/cli', 'reference/operations', 'reference/backup', 'reference/storage', 'reference/identity', 'reference/metrics', 'reference/alerts', 'reference/privacy'),
        docs('Reference', 'states', 'errors', 'reference/api', 'reference/providers', 'reference/architecture', 'reference/threat-model', 'reference/versioning', 'reference/changelog'),
        docs('Contribute', 'reference/add-a-source', 'reference/add-a-provider'),
      ].map((group) => (['Reference', 'Contribute'].includes(group.label) ? { ...group, collapsed: true } : group)),
    }),
  ],
})
