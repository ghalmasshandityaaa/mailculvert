import { Children, Fragment, isValidElement, type ComponentProps, type ReactNode } from 'react'
import { Select, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectTrigger, SelectValue } from '@/components/ui/select'
import { cn } from '@/lib/utils'

type Props = Pick<ComponentProps<'select'>, 'id' | 'name' | 'className' | 'required' | 'disabled' | 'aria-label' | 'aria-invalid' | 'aria-describedby' | 'children'> & {
  value?: string
  defaultValue?: string | number
  onValueChange?: (value: string) => void
}

/** Options are declarations only. Base UI owns keyboard navigation, typeahead and form submission. */
export function ChoiceField({ children, name, value, defaultValue, required, disabled, className, onValueChange, ...trigger }: Props) {
  const items: { value: string; label: string; disabled?: boolean }[] = []
  function options(nodes: ReactNode): ReactNode {
    return Children.map(nodes, (node) => {
      if (!isValidElement<ComponentProps<'option'>>(node)) return null
      const props = node.props
      if (node.type === Fragment) return options(props.children)
      if (node.type === 'optgroup') return <SelectGroup><SelectLabel>{props.label}</SelectLabel>{options(props.children)}</SelectGroup>
      const item = { value: String(props.value), label: Children.toArray(props.children).join(''), disabled: props.disabled }
      items.push(item)
      return <SelectItem {...item}>{item.label}</SelectItem>
    })
  }
  const choices = options(children)
  const initial = items.find((item) => item.value === String(defaultValue)) ?? items.find((item) => !item.disabled)
  return (
    <Select<string> items={items} name={name} required={required} disabled={disabled || !items.length}
      value={value} defaultValue={value === undefined ? initial?.value : undefined} onValueChange={(next) => { if (next !== null) onValueChange?.(next) }}>
      <SelectTrigger {...trigger} className={cn('w-full', className)}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent align="start" alignItemWithTrigger={false} className="w-max min-w-(--anchor-width) max-w-[min(26rem,calc(100vw-2rem))] p-1">
        {choices}
      </SelectContent>
    </Select>
  )
}
