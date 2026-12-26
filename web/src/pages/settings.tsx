import type { ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { NativeSelect } from '@/components/native-select'
import { ErrorState, Field, PageHeader, RowsSkeleton } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { api } from '@/lib/api'
import { builtinRoles } from '@/lib/roles'
import type { IdentityProvider, Page, Security } from '@/lib/types'

export function SettingsSection({ title, text, action, children }: { title: string; text?: ReactNode; action?: ReactNode; children?: ReactNode }) {
  return (
    <section className="border-b px-4 py-5 last:border-0 md:px-6">
      <div className="flex max-w-3xl flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 basis-72"><h2 className="text-sm font-semibold">{title}</h2>{text && <p className="mt-0.5 text-sm text-muted-foreground">{text}</p>}</div>
        {action}
      </div>
      {children && <div className="mt-3 max-w-3xl">{children}</div>}
    </section>
  )
}

const check = 'flex items-start gap-2 text-sm'

function ProviderDialog({ provider }: { provider?: IdentityProvider }) {
  // Rules for one group or place are kept as they are; the form edits the rule for everybody.
  const everybody = provider?.rules.find((r) => r.group === null)
  const others = provider?.rules.filter((r) => r !== everybody) ?? []
  return (
    <ActionDialog size={provider ? 'sm' : 'default'} trigger={provider ? 'Edit' : 'Add provider'} about={provider?.name} title={provider ? `Change ${provider.name}` : 'Add an identity provider'} confirm="Save"
      description={provider
        ? <>Redirect address to register there: <code className="text-xs break-all">{window.location.origin}/sign-in/oidc/{provider.id}</code></>
        : 'Register a web client there first. After you save, open Edit to see the redirect address that it needs.'}
      run={(form) => {
        const role = form.get('role')
        const secret = form.get('client_secret')
        const body = {
          name: form.get('name'), issuer: form.get('issuer'), client_id: form.get('client_id'), client_secret: secret === '' ? null : secret, groups_claim: form.get('groups_claim'),
          domains: String(form.get('domains')).split(/[\s,]+/).filter(Boolean),
          rules: [...others, ...(role ? [{ group: null, role, workspace_id: everybody?.workspace_id ?? null, project_id: everybody?.project_id ?? null, environment: everybody?.environment ?? null }] : [])],
          satisfies_second_factor: form.has('second'), allow_internal_destination: form.has('internal'), enabled: form.has('enabled'),
        }
        return provider ? api(`/identity-providers/${provider.id}`, { method: 'PUT', ifMatch: provider.version, body }) : api('/identity-providers', { method: 'POST', body })
      }} done={() => 'Identity provider saved'}>
      <Field id="name" label="Name" hint="Shown on the sign-in page."><Input id="name" name="name" required maxLength={80} defaultValue={provider?.name} aria-describedby="name-hint" /></Field>
      <Field id="issuer" label="Issuer" hint="Exactly as the provider writes it, including a trailing slash."><Input id="issuer" name="issuer" type="url" required defaultValue={provider?.issuer} aria-describedby="issuer-hint" /></Field>
      <Field id="client_id" label="Client ID"><Input id="client_id" name="client_id" required defaultValue={provider?.client_id} autoComplete="off" /></Field>
      <Field id="client_secret" label="Client secret" hint={provider?.client_secret_set ? 'Leave empty to keep the one that is set.' : undefined}><Input id="client_secret" name="client_secret" type="password" required={!provider} autoComplete="new-password" /></Field>
      <Field id="domains" label="Let in new people with addresses in (optional)" hint="Domains such as example.com. Without one, only invited or linked members get in."><Textarea id="domains" name="domains" rows={2} defaultValue={provider?.domains.join('\n')} aria-describedby="domains-hint" /></Field>
      <Field id="role" label="Everyone from this provider gets"><NativeSelect id="role" name="role" defaultValue={everybody?.role ?? ''}><option value="">No access until somebody gives it</option>{builtinRoles.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}{everybody && !builtinRoles.some((r) => r.value === everybody.role) && <option value={everybody.role}>The role that is set now</option>}</NativeSelect></Field>
      {others.length > 0 && <p className="text-sm text-muted-foreground">{others.length} rules for groups are kept. Change them through the API.</p>}
      <Field id="groups_claim" label="Name of the groups claim"><Input id="groups_claim" name="groups_claim" required defaultValue={provider?.groups_claim ?? 'groups'} /></Field>
      <label className={check}><input type="checkbox" name="second" defaultChecked={provider?.satisfies_second_factor} className="mt-1 accent-primary" /> This provider already checks a second factor</label>
      <label className={check}><input type="checkbox" name="internal" defaultChecked={provider?.allow_internal_destination} className="mt-1 accent-primary" /> It runs in a private network</label>
      <label className={check}><input type="checkbox" name="enabled" defaultChecked={provider?.enabled ?? true} className="mt-1 accent-primary" /> Offer it on the sign-in page</label>
    </ActionDialog>
  )
}

function SignInSettings() {
  const security = useQuery({ queryKey: ['security'], queryFn: () => api<Security>('/security') })
  const providers = useQuery({ queryKey: ['identity-providers'], queryFn: () => api<Page<IdentityProvider>>('/identity-providers') })
  if (security.isPending) return <RowsSkeleton rows={4} />
  if (security.isError) return <ErrorState error={security.error} retry={() => void security.refetch()} />
  const s = security.data
  const save = (change: Partial<Security>) => () => api('/security', { method: 'PUT', ifMatch: s.version, body: { require_second_factor: s.require_second_factor, password_sign_in: s.password_sign_in, ...change } })
  return (
    <>
      <SettingsSection title="Second factor for everyone" text={s.require_second_factor ? 'Required. Members without one can sign in but have no access until they set one up.' : 'Not required. Members can set one up in their own account.'}
        action={s.require_second_factor
          ? <ActionDialog trigger="Stop requiring" title="Stop requiring a second factor" confirm="Stop requiring" destructive description="Members keep the one they have, but can remove it." run={save({ require_second_factor: false })} done={() => 'A second factor is no longer required'} />
          : <ActionDialog trigger="Require it" title="Require a second factor" confirm="Require it" description="Members without one lose access at once, until they set one up. Set up your own first." run={save({ require_second_factor: true })} done={() => 'A second factor is now required'} />} />
      <SettingsSection title="Sign-in with a password" text={s.password_sign_in ? 'Allowed.' : 'Turned off. Members use a passkey or an identity provider.'}
        action={s.password_sign_in
          ? <ActionDialog trigger="Turn off" title="Turn off sign-in with a password" confirm="Turn off" destructive description="Members who have no passkey and no linked sign-in can no longer get in. If nobody can, use recovery on the server." run={save({ password_sign_in: false })} done={() => 'Sign-in with a password is off'} />
          : <ActionDialog trigger="Allow" title="Allow sign-in with a password" confirm="Allow" description="Members can use their password again." run={save({ password_sign_in: true })} done={() => 'Sign-in with a password is allowed'} />} />
      <SettingsSection title="Identity providers" text="Members can sign in with the account they have at your company, over OpenID Connect." action={<ProviderDialog />}>
        <ul className="divide-y text-sm">
          {providers.data?.items.map((p) => (
            <li key={p.id} className="flex flex-wrap items-center justify-between gap-3 py-2">
              <span className="min-w-0"><span className="font-medium">{p.name}</span><span className="block text-xs break-all text-muted-foreground">{p.issuer}</span></span>
              <span className="flex items-center gap-1.5"><StateLabel state={p.enabled ? 'enabled' : 'disabled'} /><ProviderDialog provider={p} />
                <ActionDialog trigger="Delete" about={p.name} title={`Delete ${p.name}`} confirm="Delete" destructive description="Nobody can sign in through it any more, and all links to it are removed." run={() => api(`/identity-providers/${p.id}`, { method: 'DELETE' })} done={() => `${p.name} deleted`} /></span>
            </li>
          ))}
        </ul>
      </SettingsSection>
    </>
  )
}

export function Settings() {
  return (
    <>
      <PageHeader title="Settings" />
      <SignInSettings />
    </>
  )
}
