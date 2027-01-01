import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { KeyRound } from 'lucide-react'
import { Brand } from '@/components/brand'
import { ErrorState, Field, FormError, RowsSkeleton } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { askPasskey, passkeysSupported } from '@/lib/passkey'
import { sessionQuery } from '@/lib/queries'
import type { SignInOptions } from '@/lib/types'

export function Entry({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="entry">
      <div className="stationery">
        <Brand />
        <svg className="postmark" aria-hidden viewBox="0 0 144 94" fill="none">
          <g transform="rotate(9 97 47)">
            <path d="M62 11h70v72H62z" stroke="var(--post)" strokeDasharray="3 3" strokeWidth="4" />
            <path fill="var(--post)" d="M62 11h70v72H62z" />
            <path stroke="var(--post-ink)" d="M67 16h60v62H67z" />
            <path stroke="var(--post-ink)" strokeWidth="2" strokeLinejoin="round" d="m76 46 41-17-12 36-10-9-7 6v-11L117 29M95 56l-7-5" />
          </g>
          <g stroke="currentColor" strokeWidth="1.5" opacity=".7">
            <circle cx="55" cy="58" r="26" /><circle cx="55" cy="58" r="21" />
            <path d="M2 46c16-8 29 8 46 0s31 8 46 0M2 54c16-8 29 8 46 0s31 8 46 0M2 62c16-8 29 8 46 0s31 8 46 0M2 70c16-8 29 8 46 0s31 8 46 0" />
          </g>
        </svg>
        <section>
          <h1>{title}</h1>
          {children}
        </section>
      </div>
    </main>
  )
}

/** Sends a form as JSON and loads everything again under the new session. */
function useEntry(path: string, extra?: Record<string, unknown>, then?: () => void) {
  const client = useQueryClient()
  const entry = useMutation({
    mutationFn: (body: Record<string, unknown>) => api(path, { method: 'POST', body: { ...body, ...extra } }),
    onSuccess: async () => {
      await client.resetQueries()
      then?.()
    },
  })
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    entry.mutate(Object.fromEntries([...new FormData(event.currentTarget)].map(([key, value]) => [key, value === '' ? null : value])))
  }
  return { entry, submit }
}

function Providers({ invitation }: { invitation?: string }) {
  const options = useQuery({ queryKey: ['sign-in-options'], queryFn: () => api<SignInOptions>('/session/options') })
  const begin = useMutation({
    mutationFn: (id: string) => api<{ authorization_url: string }>('/session/oidc', { method: 'POST', body: { identity_provider_id: id, invitation: invitation ?? null } }),
    onSuccess: ({ authorization_url }) => window.location.assign(authorization_url),
  })
  return (
    <div className="space-y-2">
      {options.data?.identity_providers.map((provider) => (
        <Button key={provider.id} variant="outline" className="w-full" disabled={begin.isPending} onClick={() => begin.mutate(provider.id)}>Continue with {provider.name}</Button>
      ))}
      <FormError error={begin.error} />
    </div>
  )
}

export function SignIn() {
  const client = useQueryClient()
  const options = useQuery({ queryKey: ['sign-in-options'], queryFn: () => api<SignInOptions>('/session/options') })
  const { entry, submit } = useEntry('/session')
  const passkey = useMutation({
    mutationFn: async () => api('/session/passkey', { method: 'POST', body: await askPasskey() }),
    onSuccess: () => client.resetQueries(),
  })
  if (options.isPending) return <RowsSkeleton rows={3} />
  if (options.isError) return <ErrorState error={options.error} retry={() => void options.refetch()} />
  const other = (options.data.passkeys && passkeysSupported()) || options.data.identity_providers.length > 0
  return (
    <Entry title="Sign in">
      {options.data.password && (
        <form onSubmit={submit} className="space-y-4">
          <Field id="email" label="Email"><Input id="email" name="email" type="email" autoComplete="username" required autoFocus /></Field>
          <Field id="password" label="Password"><Input id="password" name="password" type="password" autoComplete="current-password" required /></Field>
          <Field id="code" label="Second factor code" hint="Only if you set one up. A recovery code works too."><Input id="code" name="code" autoComplete="one-time-code" spellCheck={false} aria-describedby="code-hint" /></Field>
          <FormError error={entry.error} />
          <Button type="submit" className="w-full" disabled={entry.isPending}>Sign in</Button>
        </form>
      )}
      {other && (
        <div className={options.data.password ? 'mt-6 space-y-2 border-t pt-6' : 'space-y-2'}>
          {options.data.passkeys && passkeysSupported() && <Button variant="outline" className="w-full" disabled={passkey.isPending} onClick={() => passkey.mutate()}><KeyRound aria-hidden /> Use a passkey</Button>}
          <FormError error={passkey.error} />
          <Providers />
        </div>
      )}
      <p className="mt-6 text-sm text-muted-foreground">Cannot sign in? <Link to="/recovery" className="text-primary underline underline-offset-2">Use a recovery code from the server</Link></p>
    </Entry>
  )
}

function NewPassword() {
  return (
    <Field id="password" label="Password" hint="At least 12 characters.">
      <Input id="password" name="password" type="password" autoComplete="new-password" minLength={12} required aria-describedby="password-hint" />
    </Field>
  )
}
const YourName = () => <Field id="display_name" label="Your name"><Input id="display_name" name="display_name" autoComplete="name" required maxLength={80} /></Field>

export function CreateAdmin() {
  const { entry, submit } = useEntry('/setup/admin')
  return (
    <Entry title="Create the first administrator">
      <p className="text-sm">Run this on the server to get a setup code. It works once and expires after 15 minutes.</p>
      <pre className="mt-2 mb-5 rounded border bg-muted px-3 py-2 text-xs whitespace-pre-wrap"><code>docker compose exec mailculvert mailculvert setup-code</code></pre>
      <form onSubmit={submit} className="space-y-4">
        <Field id="code" label="Setup code"><Input id="code" name="code" className="font-mono" autoComplete="off" spellCheck={false} required autoFocus /></Field>
        <YourName />
        <Field id="email" label="Email"><Input id="email" name="email" type="email" autoComplete="username" required /></Field>
        <NewPassword />
        <FormError error={entry.error} />
        <Button type="submit" className="w-full" disabled={entry.isPending}>Create administrator</Button>
      </form>
    </Entry>
  )
}

export function Recovery() {
  const navigate = useNavigate()
  const { entry, submit } = useEntry('/recovery', undefined, () => void navigate({ to: '/account' }))
  return (
    <Entry title="Recover an administrator">
      <p className="text-sm">Run this on the server with the address of a super administrator. The code works once and expires after 15 minutes.</p>
      <pre className="mt-2 mb-3 rounded border bg-muted px-3 py-2 text-xs whitespace-pre-wrap"><code>docker compose exec mailculvert mailculvert recover-admin you@example.com</code></pre>
      <p className="mb-5 text-sm text-muted-foreground">This sets a new password and removes the second factor and linked sign-ins of that person.</p>
      <form onSubmit={submit} className="space-y-4">
        <Field id="code" label="Recovery code"><Input id="code" name="code" className="font-mono" autoComplete="off" spellCheck={false} required autoFocus /></Field>
        <YourName />
        <NewPassword />
        <FormError error={entry.error} />
        <Button type="submit" className="w-full" disabled={entry.isPending}>Set the new password</Button>
      </form>
      <p className="mt-6 text-sm"><Link to="/" className="text-primary underline underline-offset-2">Back to sign in</Link></p>
    </Entry>
  )
}

export function Invited() {
  // The token is in the fragment, which browsers do not send to any server.
  const [token] = useState(() => window.location.hash.slice(1))
  const session = useQuery(sessionQuery)
  const navigate = useNavigate()
  const home = () => void navigate({ to: '/', hash: '' })
  const { entry, submit } = useEntry('/invitations/accept', { token }, home)
  const join = useEntry('/invitations/join', { token }, home).entry
  if (!token) return <Entry title="This link is incomplete"><p className="text-sm">Open the whole link, including the part after the # sign.</p></Entry>
  if (session.isPending) return <RowsSkeleton rows={3} />
  if (session.data) {
    return (
      <Entry title="Accept the invitation">
        <p className="mb-4 text-sm">You are signed in as {session.data.user.email}. The invitation works only for the address it was made for.</p>
        <FormError error={join.error} />
        <Button className="mt-2 w-full" disabled={join.isPending} onClick={() => join.mutate({})}>Accept as {session.data.user.display_name}</Button>
      </Entry>
    )
  }
  return (
    <Entry title="Join Mailculvert">
      <form onSubmit={submit} className="space-y-4">
        <YourName />
        <NewPassword />
        <FormError error={entry.error} />
        <Button type="submit" className="w-full" disabled={entry.isPending}>Create my account</Button>
      </form>
      <div className="mt-6 border-t pt-6"><Providers invitation={token} /></div>
      <p className="mt-6 text-sm text-muted-foreground">Already have an account? <Link to="/" className="text-primary underline underline-offset-2">Sign in</Link>, then open this link again.</p>
    </Entry>
  )
}

export function ProviderReturn() {
  // Each provider has its own return address, so an answer cannot pass for that of another one.
  const { providerId } = useParams({ strict: false })
  const client = useQueryClient()
  const navigate = useNavigate()
  const session = useQuery(sessionQuery)
  const finish = useMutation({
    mutationFn: (linking: boolean) => {
      const query = new URLSearchParams(window.location.search)
      const [state, code] = [query.get('state'), query.get('code')]
      if (!state || !code) throw new Error('Your identity provider did not sign you in.')
      return api(linking ? '/session/identities/complete' : '/session/oidc/complete', { method: 'POST', body: { identity_provider_id: providerId, state, code, iss: query.get('iss') } })
    },
    onSuccess: async (_, linking) => {
      await client.resetQueries()
      await navigate({ to: linking ? '/account' : '/', replace: true })
    },
  })
  const { mutate } = finish
  const started = useRef(false)
  const linking = session.data !== undefined
  useEffect(() => {
    // The code works once, also when React runs effects twice in development.
    if (session.isPending || started.current) return
    started.current = true
    mutate(linking)
  }, [session.isPending, linking, mutate])
  return (
    <Entry title={finish.isError ? 'Sign-in did not work' : 'Signing you in'}>
      {finish.isError ? <><FormError error={finish.error} /><p className="mt-4 text-sm"><Link to="/" className="text-primary underline underline-offset-2">Back to sign in</Link></p></> : <p role="status" className="text-sm text-muted-foreground">One moment.</p>}
    </Entry>
  )
}
