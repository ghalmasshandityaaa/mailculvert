import type { FormEvent, ReactNode } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Field, FormError } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'

export function Entry({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-sm flex-col justify-center px-5 py-10">
      <p className="text-sm font-semibold text-primary">Mailculvert</p>
      <h1 className="mt-1 mb-6 text-xl font-semibold">{title}</h1>
      {children}
    </main>
  )
}

export function SignIn() {
  const client = useQueryClient()
  const signIn = useMutation({
    mutationFn: (body: unknown) => api('/session', { method: 'POST', body }),
    onSuccess: () => client.resetQueries(),
  })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    signIn.mutate(Object.fromEntries(new FormData(event.currentTarget)))
  }
  return (
    <Entry title="Sign in">
      <form onSubmit={submit} className="space-y-4">
        <Field id="email" label="Email"><Input id="email" name="email" type="email" autoComplete="username" required autoFocus /></Field>
        <Field id="password" label="Password"><Input id="password" name="password" type="password" autoComplete="current-password" required /></Field>
        <FormError error={signIn.error} />
        <Button type="submit" className="w-full" disabled={signIn.isPending}>Sign in</Button>
      </form>
    </Entry>
  )
}

export function CreateAdmin() {
  const client = useQueryClient()
  const create = useMutation({
    mutationFn: (body: unknown) => api('/setup/admin', { method: 'POST', body }),
    onSuccess: () => client.resetQueries(),
  })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    create.mutate(Object.fromEntries(new FormData(event.currentTarget)))
  }
  return (
    <Entry title="Create the first administrator">
      <p className="text-sm">Run this on the server to get a setup code. It works once and expires after 15 minutes.</p>
      <pre className="mt-2 mb-5 rounded border bg-muted px-3 py-2 text-xs whitespace-pre-wrap"><code>docker compose exec mailculvert mailculvert setup-code</code></pre>
      <form onSubmit={submit} className="space-y-4">
        <Field id="code" label="Setup code"><Input id="code" name="code" className="font-mono" autoComplete="off" spellCheck={false} required autoFocus /></Field>
        <Field id="display_name" label="Your name"><Input id="display_name" name="display_name" autoComplete="name" required maxLength={80} /></Field>
        <Field id="email" label="Email"><Input id="email" name="email" type="email" autoComplete="username" required /></Field>
        <Field id="password" label="Password" hint="At least 12 characters.">
          <Input id="password" name="password" type="password" autoComplete="new-password" minLength={12} required aria-describedby="password-hint" />
        </Field>
        <FormError error={create.error} />
        <Button type="submit" className="w-full" disabled={create.isPending}>Create administrator</Button>
      </form>
    </Entry>
  )
}
