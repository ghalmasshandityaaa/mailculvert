import { createContext, useContext, useEffect, useState, type ComponentProps, type ReactNode } from 'react'
import { flushSync } from 'react-dom'
import { useQueryClient } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { Field } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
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

/** The reason that goes into the audit trail. */
export function ReasonField() {
  return <FormField name="reason" label="Reason" hint="Kept in the audit trail. Do not include an email address.">{(c) => <Input {...c} required maxLength={190} autoComplete="off" />}</FormField>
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

type FormProps<T, R = never> = Omit<ComponentProps<typeof ActionDialog<T>>, 'reason' | 'prepare' | 'run'> & {
  /** For a change of something that has one. It is what `run` puts into If-Match. */
  version?: number
  /** A step before the change: the server says what it would do, and the person gives the reason. */
  review?: { confirm: string; ask: (form: FormData) => Promise<R>; show: (answer: R) => ReactNode }
  run: (form: FormData, reviewed?: R) => Promise<T>
}

const focus = (node: HTMLElement | null) => node?.focus()

/** A form that marks the fields the server refuses, and never saves over what somebody else changed meanwhile. */
export function FormDialog<T, R = never>({ version, review, run, confirm, children, ...dialog }: FormProps<T, R>) {
  const client = useQueryClient()
  const [problems, setProblems] = useState<FieldError[]>([])
  const [reviewed, setReviewed] = useState<{ answer: R }>()
  const [clear] = useState(() => () => { setProblems([]); setReviewed(undefined) })
  useEffect(() => {
    if (problems.length > 0) document.querySelector<HTMLElement>('[role="dialog"] [aria-invalid="true"]')?.focus()
  }, [problems])
  async function attempt<V>(form: FormData, step: (form: FormData) => Promise<V>): Promise<V> {
    setProblems([])
    try {
      if (version !== undefined && Number(form.get('version')) !== version) throw new ApiError(412, 'conflict', '', null)
      return await step(form)
    } catch (error) {
      if (error instanceof ApiError) {
        setProblems(error.errors)
        // What is wrong has to be corrected in the form.
        if (error.errors.some((e) => fieldOf(e.path) !== 'reason')) setReviewed(undefined)
        if (error.status === 412) void client.invalidateQueries()
      }
      throw explain(error)
    }
  }
  return (
    <ActionDialog<T> {...dialog} confirm={review && !reviewed ? review.confirm : confirm} run={(form) => attempt(form, () => run(form, reviewed?.answer))}
      prepare={review && !reviewed ? (form) => attempt(form, async () => setReviewed({ answer: await review.ask(form) })) : undefined}>
      <Problems value={problems}>
        <Opened version={version} onOpen={clear}>{review ? <div hidden={reviewed !== undefined} className="space-y-4">{children}</div> : children}</Opened>
        {review && reviewed && (
          <>
            <div ref={focus} tabIndex={-1} role="group" aria-label="What this does" className="space-y-3 outline-none">{review.show(reviewed.answer)}</div>
            <ReasonField />
            {children && <Button type="button" variant="outline" className="mr-2" onClick={({ currentTarget: { form } }) => {
              flushSync(() => setReviewed(undefined))
              form?.querySelector<HTMLElement>('input:not([type=hidden], [aria-hidden=true]), [role=combobox]')?.focus()
            }}>Back</Button>}
          </>
        )}
      </Problems>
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
