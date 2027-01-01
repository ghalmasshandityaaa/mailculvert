import { type Field, startField } from './field'

const one = <T extends HTMLElement>(selector: string, root: ParentNode = document) => root.querySelector<T>(selector)
const each = <T extends HTMLElement>(selector: string, root: ParentNode = document) => [...root.querySelectorAll<T>(selector)]
const calm = matchMedia('(prefers-reduced-motion: reduce)')
let field: Field | null = null

// Tabs
for (const list of each('[role=tablist]')) {
  const tabs = each('[role=tab]', list)
  const select = (tab: HTMLElement) => {
    const before = tabs.find((other) => other.ariaSelected === 'true')!
    for (const other of tabs) {
      const chosen = other === tab
      other.ariaSelected = String(chosen)
      other.tabIndex = chosen ? 0 : -1
      document.getElementById(other.getAttribute('aria-controls')!)!.toggleAttribute('data-on', chosen)
    }
    if (!calm.matches)
      tab.animate({ translate: [`${before.offsetLeft - tab.offsetLeft}px`, '0px'], width: [`${before.offsetWidth}px`, `${tab.offsetWidth}px`] }, { pseudoElement: '::before', duration: 380, easing: 'cubic-bezier(.2, .8, .3, 1)' })
    list.scrollTo({ left: tab.offsetLeft - (list.clientWidth - tab.offsetWidth) / 2, behavior: calm.matches ? 'auto' : 'smooth' })
    list.dispatchEvent(new Event('tabchange'))
  }
  list.addEventListener('click', (event) => {
    const tab = (event.target as Element).closest<HTMLElement>('[role=tab]')
    if (tab) select(tab)
  })
  list.addEventListener('keydown', (event) => {
    const at = tabs.indexOf(document.activeElement as HTMLElement)
    const next = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[event.key]
    if (at < 0 || next === undefined) return
    event.preventDefault()
    const tab = tabs[(next + tabs.length) % tabs.length]!
    tab.focus()
    select(tab)
  })
}

// Accounts that can be switched off
const accounts = each<HTMLButtonElement>('[data-lane]')
const verdict = one('#verdict')
const names = new Intl.ListFormat('en')
for (const account of accounts)
  account.addEventListener('click', () => {
    account.ariaChecked = String(account.ariaChecked !== 'true')
    const on = accounts.map((each) => each.ariaChecked === 'true')
    const off = accounts.filter((_, i) => !on[i]).map((each) => each.textContent!.trim())
    const left = accounts.length - off.length
    verdict!.textContent = !off.length
      ? 'All 12 accounts are on.'
      : !left
        ? 'No account is left. The mail stays stored and waits for one.'
        : `${off.length > 3 ? `${off.length} accounts are` : `${names.format(off)} ${off.length > 1 ? 'are' : 'is'}`} off. ${left > 1 ? `The other ${left} accounts send` : 'The last account sends'} the mail.`
    field?.lanes(on)
  })

// The timeline of a message, step by step
const cases = one('.cases')
if (cases) {
  let timer = 0
  const play = () => {
    clearTimeout(timer)
    for (const step of each('.steps li', cases)) step.classList.remove('shown', 'now')
    const panel = one('[data-on]', cases)!
    const steps = each('.steps li', panel)
    const show = (at: number) => {
      const step = steps[at]
      if (!step) return
      steps[at - 1]?.classList.remove('now')
      step.classList.add('shown', 'now')
      field?.follow(one('i', step), at === steps.length - 1 && panel.id === 'case-2')
      if (calm.matches) show(at + 1)
      else timer = window.setTimeout(show, at === steps.length - 2 ? 700 : 1150, at + 1)
    }
    show(0)
  }
  one('.message [role=tablist]')!.addEventListener('tabchange', play)
  new IntersectionObserver(([entry], observer) => {
    if (!entry!.isIntersecting) return
    observer.disconnect()
    play()
  }, { threshold: 0.35 }).observe(cases)
}

// Copy
for (const button of each('[data-copy]'))
  button.addEventListener('click', async () => {
    const code = one('code', button.parentElement!)!
    let said = 'Copied'
    try {
      await navigator.clipboard.writeText(code.textContent!)
    } catch {
      getSelection()!.selectAllChildren(code)
      said = 'Press Ctrl+C'
    }
    button.dataset.said = said
    one('#copied')!.textContent = `${said}.`
    setTimeout(() => {
      delete button.dataset.said
      one('#copied')!.textContent = ''
    }, 2400)
  })

// Where the browser cannot tie an animation to the scroll position
if (!CSS.supports('animation-timeline: view()')) {
  const seen = new IntersectionObserver((entries) => {
    for (const entry of entries) if (entry.isIntersecting) entry.target.classList.add('seen')
  }, { rootMargin: '0px 0px -12% 0px' })
  for (const el of each('.mask')) seen.observe(el)
}

// The letters come after the words
const start = async () => {
  field = await startField(one<HTMLCanvasElement>('#field')!)
  if (field && accounts.some((each) => each.ariaChecked !== 'true')) field.lanes(accounts.map((each) => each.ariaChecked === 'true'))
}
if ('field' in document.documentElement.dataset) requestAnimationFrame(() => ('requestIdleCallback' in window ? requestIdleCallback(start, { timeout: 600 }) : setTimeout(start, 60)))
