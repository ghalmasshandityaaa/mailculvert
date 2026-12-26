import { useState, type ComponentProps } from 'react'
import { CalendarDays, ChevronLeft, ChevronRight, Clock } from 'lucide-react'
import { ChoiceField } from '@/components/choice-field'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from '@/components/ui/popover'
import { cn } from '@/lib/utils'

type Props = Pick<ComponentProps<'input'>, 'id' | 'name' | 'required' | 'disabled' | 'defaultValue' | 'step' | 'className' | 'aria-describedby' | 'aria-invalid'> & {
  type: 'date' | 'time' | 'datetime-local'
  onCommit?: (value: string) => void
}

const pad = (n: number) => String(n).padStart(2, '0')
const monthOf = (d: Date) => `${String(d.getFullYear()).padStart(4, '0')}-${pad(d.getMonth() + 1)}`
const dayOf = (d: Date) => `${monthOf(d)}-${pad(d.getDate())}`

// Keep the local clock string intact; the calling form owns its time zone.
function valid(value: string, type: Props['type'], seconds: boolean) {
  if (!value) return true
  const [date, time] = value.split('T')
  if (type !== 'time') {
    if (!date || !/^\d{4}-\d\d-\d\d$/.test(date) || date.startsWith('0000')) return false
    const parsed = new Date(`${date}T00:00Z`)
    if (isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== date) return false
    if (type === 'date') return value === date
  }
  const clock = type === 'time' ? value : time
  return !!clock && value.lastIndexOf('T') === value.indexOf('T') && /^(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?$/.test(clock) && (seconds || clock.length === 5)
}

export function DateField({ type, defaultValue, onCommit, step, className, ...input }: Props) {
  const [text, setText] = useState(String(defaultValue ?? ''))
  const [open, setOpen] = useState(false)
  const [month, setMonth] = useState(() => new Date())
  const [draft, setDraft] = useState('')
  const seconds = step === 'any'
  const format = type === 'date' ? 'YYYY-MM-DD' : type === 'time' ? (seconds ? 'HH:mm:ss' : 'HH:mm') : 'YYYY-MM-DDTHH:mm'
  const isValid = valid(text, type, seconds)
  const date = draft.slice(0, 10)
  const clock = draft.slice(11).split(':')
  const first = new Date(month.getFullYear(), month.getMonth(), 1)
  const days = new Date(month.getFullYear(), month.getMonth() + 1, 0).getDate()
  const commit = (value: string) => {
    setText(value)
    setOpen(false)
    if (value !== (defaultValue ?? '')) onCommit?.(value)
  }
  function toggle(next: boolean) {
    if (next) {
      const today = new Date()
      const current = isValid && text ? text : ''
      const day = type === 'time' || !current ? dayOf(today) : current.slice(0, 10)
      const time = (type === 'time' ? current : current.slice(11)) || '00:00'
      setMonth(new Date(day + 'T12:00'))
      setDraft(`${day}T${time}${seconds && time.length === 5 ? ':00' : ''}`)
    }
    setOpen(next)
  }
  return (
    <span className={cn('relative block min-w-0', type === 'datetime-local' ? 'w-52 max-w-full' : 'w-40 max-w-full', className)}>
      <Input {...input} value={text} autoComplete="off" placeholder={format} className="pr-9 tabular-nums"
        ref={(field) => { field?.setCustomValidity(isValid ? '' : `Enter a valid ${format}.`) }}
        aria-invalid={!isValid || input['aria-invalid']} onChange={(e) => setText(e.target.value)}
        onBlur={() => { if (isValid && onCommit) commit(text) }}
        onKeyDown={(e) => { if (e.key === 'Enter' && onCommit) e.currentTarget.blur() }} />
      <Popover open={open} onOpenChange={toggle}>
        <PopoverTrigger aria-label={type === 'time' ? 'Choose time' : 'Choose date'} disabled={input.disabled} className="absolute inset-y-0 right-0 grid w-9 place-items-center rounded-md text-muted-foreground hover:text-primary">
          {type === 'time' ? <Clock aria-hidden size={16} /> : <CalendarDays aria-hidden size={16} />}
        </PopoverTrigger>
        <PopoverContent className="max-h-(--available-height) overflow-y-auto p-3">
          <PopoverTitle className="sr-only">{format}</PopoverTitle>
          {type !== 'time' && <>
            <div className="flex items-center justify-between">
              <Button size="icon" variant="ghost" aria-label="Previous month" onClick={() => setMonth(new Date(first.getFullYear(), first.getMonth() - 1, 1))}><ChevronLeft /></Button>
              <strong aria-live="polite">{month.toLocaleDateString(undefined, { month: 'long', year: 'numeric' })}</strong>
              <Button size="icon" variant="ghost" aria-label="Next month" onClick={() => setMonth(new Date(first.getFullYear(), first.getMonth() + 1, 1))}><ChevronRight /></Button>
            </div>
            <div className="grid grid-cols-7 text-center">
              {['Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa', 'Su'].map((day) => <span key={day} className="py-1 text-xs text-muted-foreground">{day}</span>)}
              {Array.from({ length: days }, (_, i) => {
                const day = `${monthOf(month)}-${pad(i + 1)}`
                return <button type="button" key={day} aria-pressed={date === day} aria-label={day} style={i === 0 ? { gridColumnStart: (first.getDay() + 6) % 7 + 1 } : undefined}
                  className="h-9 rounded-md hover:bg-accent aria-pressed:bg-primary aria-pressed:text-primary-foreground"
                  onClick={() => type === 'date' ? commit(day) : setDraft(day + draft.slice(10))}>{i + 1}</button>
              })}
            </div>
          </>}
          {type !== 'date' && <div className="flex items-center gap-2">
            {['Hour', 'Minute', 'Second'].slice(0, seconds ? 3 : 2).map((part, i) => <ChoiceField key={part} aria-label={part} value={clock[i]} onValueChange={(v) => setDraft(date + 'T' + clock.with(i, v).join(':'))}>
              {Array.from({ length: i ? 60 : 24 }, (_, n) => <option key={n} value={pad(n)}>{pad(n)}</option>)}
            </ChoiceField>)}
          </div>}
          <div className="flex justify-between gap-2">
            <Button variant="ghost" onClick={() => commit('')}>Clear</Button>
            {type === 'date' ? <Button onClick={() => commit(dayOf(new Date()))}>Today</Button> : <Button onClick={() => commit(type === 'time' ? draft.slice(11) : draft)}>Apply</Button>}
          </div>
        </PopoverContent>
      </Popover>
    </span>
  )
}
