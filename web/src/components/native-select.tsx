import type { ComponentProps } from 'react'
import { cn } from '@/lib/utils'

/** The platform's own select: full keyboard and touch support, and it works inside FormData. */
export function NativeSelect({ className, ...props }: ComponentProps<'select'>) {
  return <select className={cn('h-8 w-full rounded-md border border-input bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring', className)} {...props} />
}
