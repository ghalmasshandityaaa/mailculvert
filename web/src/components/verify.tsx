import { useEffect, useRef, useState } from 'react'
import { Verification } from '@/components/verification'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { handleVerification } from '@/lib/api'

/** Opens when the server wants a recent verification; the refused request is then sent again. */
export function VerifyPrompt() {
  const [open, setOpen] = useState(false)
  const answer = useRef<(verified: boolean) => void>(undefined)
  useEffect(() => handleVerification(() => new Promise((resolve) => { answer.current = resolve; setOpen(true) })), [])
  function finish(verified: boolean) {
    setOpen(false)
    answer.current?.(verified)
  }
  return (
    <Dialog open={open} onOpenChange={(next) => !next && finish(false)}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Confirm that it is you</DialogTitle>
          <DialogDescription>This action needs a sign-in from the last 10 minutes.</DialogDescription>
        </DialogHeader>
        <Verification onVerified={() => finish(true)} />
      </DialogContent>
    </Dialog>
  )
}
