import { useEffect, useRef } from 'react'
import { Link } from '@tanstack/react-router'

/** The parts of a page. Each is a link, so a copied address opens the same part. */
export function ViewLinks({ label, to, views, current }: { label: string; to: '/sources' | '/incidents' | '/quotas' | '/settings'; views: (readonly [string, string])[]; current: string }) {
  const nav = useRef<HTMLElement>(null)
  // On a phone the current part can lie outside the row.
  // In braces: newer browsers return a promise here, which React would call as the clean-up.
  useEffect(() => { nav.current?.querySelector('[aria-current=page]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' }) }, [current])
  return (
    <nav ref={nav} aria-label={label} className="flex gap-1 overflow-x-auto border-b px-3 md:px-5">
      {views.map(([value, text]) => (
        <Link key={value} to={to} search={{ view: value }} aria-current={current === value ? 'page' : undefined} className="shrink-0 border-b-2 border-transparent px-2 py-2 text-sm text-muted-foreground hover:text-foreground aria-[current=page]:border-primary aria-[current=page]:font-medium aria-[current=page]:text-foreground">{text}</Link>
      ))}
    </nav>
  )
}
