import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Field, FormError } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { api, handleVerification } from '@/lib/api'

/** Asks for the password when the server wants a recent verification; the refused request is then sent again. */
export function VerifyPrompt() {
  const [open, setOpen] = useState(false)
  const answer = useRef<(verified: boolean) => void>(undefined)
  const verify = useMutation({
    mutationFn: (password: string) => api('/session/verify', { method: 'POST', body: { password } }),
    onSuccess: () => finish(true),
  })
  const { reset } = verify

  useEffect(
    () =>
      handleVerification(
        () =>
          new Promise((resolve) => {
            answer.current = resolve
            reset()
            setOpen(true)
          }),
      ),
    [reset],
  )

  function finish(verified: boolean) {
    setOpen(false)
    answer.current?.(verified)
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    // The form is rendered in a portal, but React still bubbles its events to the form behind it.
    event.stopPropagation()
    verify.mutate(String(new FormData(event.currentTarget).get('current-password')))
  }
  return (
    <Dialog open={open} onOpenChange={(next) => !next && finish(false)}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Confirm your password</DialogTitle>
          <DialogDescription>This action needs a sign-in from the last 10 minutes.</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-4">
          <Field id="current-password" label="Password">
            <Input id="current-password" name="current-password" type="password" autoComplete="current-password" required autoFocus />
          </Field>
          <FormError error={verify.error} />
          <Button type="submit" disabled={verify.isPending}>Confirm</Button>
        </form>
      </DialogContent>
    </Dialog>
  )
}
