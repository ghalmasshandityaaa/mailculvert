import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Verification } from '@/components/verification'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { Entry } from '@/pages/sign-in'

export function Unlock() {
  const client = useQueryClient()
  const signOut = useMutation({ mutationFn: () => api('/session', { method: 'DELETE' }), onSuccess: () => client.resetQueries() })
  return (
    <Entry title="Confirm your second factor">
      <Verification onVerified={() => void client.resetQueries()} />
      <Button variant="link" className="mt-4 self-start px-0" onClick={() => signOut.mutate()}>Sign out</Button>
    </Entry>
  )
}
