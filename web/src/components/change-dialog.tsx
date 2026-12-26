import { createContext, useContext, useEffect, useState, type ComponentProps, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { Field } from '@/components/page'
import { api, ApiError, type FieldError } from '@/lib/api'
import { fieldOf } from '@/lib/forms'
import type { Alerting, Inputs } from '@/lib/types'

const Problems = createContext<FieldError[]>([])

function useProblem(name: string): string | undefined {
  const messages = useContext(Problems).filter((p) => fieldOf(p.path) === name).map((p) => p.message)
  return messages.length > 0 ? [...new Set(messages)].join(' ') : undefined
}

type Control = { id: string; name: string; 'aria-invalid'?: true; 'aria-describedby'?: string }

/** A labelled control that shows what the server says about it. Its name is the path in the request. */
export function FormField({ name, label, hint, children }: { name: string; label: string; hint?: ReactNode; children: (control: Control) => ReactNode }) {
  const id = `field-${name}`
  const problem = useProblem(name)
  const described = [hint && `${id}-hint`, problem && `${id}-problem`].filter(Boolean).join(' ')
  return (
    <Field id={id} label={label} hint={hint}>
      {children({ id, name, 'aria-invalid': problem ? true : undefined, 'aria-describedby': described || undefined })}
      {problem && <p id={`${id}-problem`} className="text-xs text-destructive">{problem}</p>}
    </Field>
  )
}

export function FormGroup({ name, label, hint, children }: { name: string; label: string; hint?: ReactNode; children: ReactNode }) {
  const problem = useProblem(name)
  return (
    <fieldset name={name} className="min-w-0 space-y-1.5">
      <legend className="text-sm font-medium">{label}</legend>
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
      {children}
      {problem && <p className="text-xs text-destructive">{problem}</p>}
    </fieldset>
  )
}

export function CheckField({ name, label, hint, ...input }: { name: string; label: ReactNode; hint?: ReactNode } & Omit<ComponentProps<'input'>, 'name' | 'type'>) {
  const problem = useProblem(name)
  return (
    <label className="flex items-start gap-2 text-sm">
      <input type="checkbox" name={name} aria-invalid={problem ? true : undefined} className="mt-1 accent-primary" {...input} />
      <span className="min-w-0">{label}{hint && <span className="block text-xs text-muted-foreground">{hint}</span>}{problem && <span className="block text-xs text-destructive">{problem}</span>}</span>
    </label>
  )
}

/** One choice that the person has to make. Nothing is chosen for them. */
export function Choices({ name, label, options }: { name: string; label: string; options: { value: string; label: string; hint: string }[] }) {
  return (
    <FormGroup name={name} label={label}>
      {options.map((o) => (
        <label key={o.value} className="flex items-start gap-2 text-sm">
          <input type="radio" name={name} value={o.value} required className="mt-1 accent-primary" />
          <span className="min-w-0">{o.label}<span className="block text-xs text-muted-foreground">{o.hint}</span></span>
        </label>
      ))}
    </FormGroup>
  )
}

/** Keeps the version from when the dialog opened, although the page behind it goes on refreshing. */
function Opened({ version, onOpen, children }: { version: number | undefined; onOpen: () => void; children: ReactNode }) {
  const [opened] = useState(version)
  useEffect(onOpen, [onOpen])
  return <>{opened !== undefined && <input type="hidden" name="version" value={opened} />}{children}</>
}

function explain(error: unknown): unknown {
  if (!(error instanceof ApiError)) return error
  const say = (message: string) => new ApiError(error.status, error.code, message, error.requestId)
  if (error.status === 412) return say('Somebody else changed this while the dialog was open, so nothing was saved. Close it, look at the new state, and then make your change.')
  if (error.code === 'last_input') return say('Nothing was changed. This would turn off the last enabled input, and no application could hand over mail any more. Turn on another one in the same step.')
  if (error.errors.length === 0) return error
  const elsewhere = error.errors.filter((e) => document.getElementsByName(fieldOf(e.path)).length === 0)
  return say(['Nothing was saved.', ...(elsewhere.length < error.errors.length ? ['Correct the marked fields.'] : []), ...new Set(elsewhere.map((e) => e.message))].join(' '))
}

type FormProps<T> = Omit<ComponentProps<typeof ActionDialog<T>>, 'reason'> & {
  /** For a change of something that has one. It is what `run` puts into If-Match. */
  version?: number
}

/** A form that marks the fields the server refuses, and never saves over what somebody else changed meanwhile. */
export function FormDialog<T>({ version, run, children, ...dialog }: FormProps<T>) {
  const client = useQueryClient()
  const [problems, setProblems] = useState<FieldError[]>([])
  const [clear] = useState(() => () => setProblems([]))
  useEffect(() => {
    if (problems.length > 0) document.querySelector<HTMLElement>('[role="dialog"] [aria-invalid="true"]')?.focus()
  }, [problems])
  async function attempt(form: FormData): Promise<T> {
    setProblems([])
    try {
      if (version !== undefined && Number(form.get('version')) !== version) throw new ApiError(412, 'conflict', '', null)
      return await run(form)
    } catch (error) {
      if (error instanceof ApiError) {
        setProblems(error.errors)
        if (error.status === 412) void client.invalidateQueries()
      }
      throw explain(error)
    }
  }
  return (
    <ActionDialog<T> {...dialog} run={attempt}>
      <Problems value={problems}><Opened version={version} onOpen={clear}>{children}</Opened></Problems>
    </ActionDialog>
  )
}

type Props<T> = Omit<FormProps<T>, 'run' | 'version'> & {
  version: number
  changes: (form: FormData) => Record<string, unknown>[]
}

/** A change of the inputs or of the alerts. Both are sets with one version, changed as a whole or not at all. */
function ChangeDialog<T>({ set, version, changes, ...dialog }: Props<T> & { set: 'inputs' | 'alerts' }) {
  return (
    <FormDialog<T> {...dialog} version={version} run={(form) => {
      const list = changes(form)
      if (list.length === 0) throw new ApiError(422, 'validation_failed', 'Nothing is different yet. Change something first.', null)
      return api<T>(`/${set}`, { method: 'PATCH', ifMatch: version, body: { changes: list } })
    }} />
  )
}

export const InputsDialog = (props: Props<Inputs>) => <ChangeDialog set="inputs" {...props} />
export const AlertsDialog = (props: Props<Alerting>) => <ChangeDialog set="alerts" {...props} />
