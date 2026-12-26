import type { ReactNode } from 'react'

/** Names and values. What has no value here is left out. */
export function Facts({ items }: { items: Record<string, ReactNode> }) {
  return (
    <dl className="divide-y text-sm">
      {Object.entries(items).map(([name, value]) => value !== undefined && value !== null && value !== false && value !== '' && (
        <div key={name} className="gap-4 py-1.5 sm:flex"><dt className="w-56 shrink-0 text-muted-foreground">{name}</dt><dd className="min-w-0 flex-1 break-words">{value}</dd></div>
      ))}
    </dl>
  )
}
