import { useState, type FormEvent, type ReactNode } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Field, FormError } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'

type Props<T> = {
  trigger: ReactNode
  /** Names the subject for screen readers when the visible label repeats in a list. */
  about?: string
  title: string
  description: ReactNode
  confirm: string
  destructive?: boolean
  size?: 'sm' | 'default'
  /** For long forms. */
  wide?: boolean
  /** Asks for the reason that goes into the audit trail. */
  reason?: boolean
  children?: ReactNode
  /** While it is given, it runs instead of the change, and the dialog stays open. */
  prepare?: (form: FormData) => Promise<void>
  run: (form: FormData) => Promise<T>
  done: (result: T) => string
}

/** Every change an operator makes: what will happen, the reason, and what did happen. */
export function ActionDialog<T>({ trigger, about, title, description, confirm, destructive, size = 'sm', wide, reason, children, prepare, run, done }: Props<T>) {
  const [open, setOpen] = useState(false)
  const client = useQueryClient()
  const action = useMutation({
    mutationFn: async (form: FormData) => (prepare ? void (await prepare(form)) : { result: await run(form) }),
    onSuccess: async (changed) => {
      if (!changed) return
      setOpen(false)
      toast.success(done(changed.result))
      await client.invalidateQueries()
    },
  })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    event.stopPropagation()
    action.mutate(new FormData(event.currentTarget))
  }
  return (
    <Dialog open={open} onOpenChange={(next) => { setOpen(next); if (next) action.reset() }}>
      <DialogTrigger render={<Button variant="outline" size={size} />}>
        {trigger}{about && <span className="sr-only"> {about}</span>}
      </DialogTrigger>
      <DialogContent className={wide ? 'max-h-[90dvh] overflow-y-auto sm:max-w-xl' : 'max-h-[90dvh] overflow-y-auto'}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-4">
          {children}
          {reason && (
            <Field id="reason" label="Reason" hint="Kept in the audit trail. Do not include an email address.">
              <Input id="reason" name="reason" required maxLength={200} autoComplete="off" aria-describedby="reason-hint" />
            </Field>
          )}
          <FormError error={action.error} />
          <Button type="submit" variant={destructive ? 'destructive' : 'default'} disabled={action.isPending}>{action.isPending ? 'Working' : confirm}</Button>
        </form>
      </DialogContent>
    </Dialog>
  )
}
