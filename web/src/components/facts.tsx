import type { ReactNode } from 'react'

/** Names and values. What has no value here is left out. */
export function Facts({ items }: { items: Record<string, ReactNode> }) {
  return (
    <dl className="facts">
      {Object.entries(items).map(([name, value]) => value !== undefined && value !== null && value !== false && value !== '' && (
        <div key={name}><dt>{name}</dt><dd>{value}</dd></div>
      ))}
    </dl>
  )
}
