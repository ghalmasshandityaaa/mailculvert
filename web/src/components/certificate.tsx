import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { Facts } from '@/components/facts'
import { ErrorState, RowsSkeleton, StaleNotice } from '@/components/page'
import { StateLabel } from '@/components/state'
import { api, ApiError } from '@/lib/api'
import { formatAge, formatDateTime } from '@/lib/format'
import type { TlsCertificate } from '@/lib/types'
import { SettingsSection } from '@/pages/settings'

const sources: Record<TlsCertificate['source'], string> = {
  generated: 'Made by this gateway itself. Applications have to be told to trust it.',
  files: 'Your own files, named by tls_certificate and tls_private_key. They are read again when they change.',
  managed: 'From the certificate authority below. It is renewed automatically.',
}
const moment = (iso: string) => <>{formatDateTime(iso)} <span className="text-muted-foreground">({formatAge(iso)})</span></>

export function Certificate() {
  // An order goes on by itself, without an event.
  const certificate = useQuery({ queryKey: ['certificate'], queryFn: () => api<TlsCertificate>('/certificate'), refetchInterval: (q) => (q.state.data?.managed ? 5000 : false) })
  if (certificate.isPending) return <RowsSkeleton rows={4} />
  if (certificate.isLoadingError) return <ErrorState error={certificate.error} retry={() => void certificate.refetch()} />
  const { source, names, expires_at, managed: m } = certificate.data
  return (
    <>
      <StaleNotice query={certificate} />
      <SettingsSection title="In use" text="SMTP and, where it is turned on, HTTPS of this gateway show this certificate.">
        <Facts items={{
          Origin: sources[source],
          Names: names.join(', ') || 'Not known. The certificate names no host.',
          Expires: expires_at === null ? 'Not known. The certificate cannot be read.' : <>{moment(expires_at)}{Date.parse(expires_at) < certificate.dataUpdatedAt && <StateLabel state="expired" className="ml-2" />}</>,
        }} />
      </SettingsSection>
      {m ? (
        <SettingsSection title="From a certificate authority" text="The gateway orders the certificate and renews it before it expires. The authority checks each name on port 80, which must lead to this gateway."
          action={m.state !== 'ordering' && <ActionDialog trigger="Renew now" title="Order a new certificate now" confirm="Renew now" description="The certificate in use stays until the new one is there. Authorities limit how often you can order, so renew only when something has changed."
            run={() => api('/certificate/renew', { method: 'POST' }).catch((error: unknown) => {
              throw error instanceof ApiError && error.status === 429 ? new ApiError(429, error.code, `The authority takes no new order yet. The next attempt is at ${formatDateTime(m.next_attempt_at)}.`, error.requestId) : error
            })} done={() => 'The order begins within seconds'} />}>
          <Facts items={{
            State: <StateLabel state={m.state} />,
            'Last error': m.state === 'failing' && <>{m.last_error ?? 'Not known. The authority gave no reason.'}{m.failed_at && <span className="block text-muted-foreground">{formatDateTime(m.failed_at)}</span>}</>,
            'Next attempt': m.state === 'ordering' ? 'Going on now' : moment(m.next_attempt_at),
            'Names to order': m.names.join(', '),
            Authority: m.authority,
          }} />
        </SettingsSection>
      ) : (
        <SettingsSection title="From a certificate authority" text="Off. The gateway can order a certificate, from Let's Encrypt for example, and renew it by itself.">
          <p className="text-sm">To turn it on, set these start-up values and restart the gateway. Port 80 of each name must lead to it.</p>
          <Facts items={{
            MAILCULVERT_ACME_NAMES: 'The names, separated by commas, such as mail.example.com',
            MAILCULVERT_ACME_CONTACT: 'An email address, which the authority receives',
            MAILCULVERT_ACME_ACCEPT_TERMS: 'true, once you have read the terms of the authority',
          }} />
          {source === 'files' && <p className="mt-2 text-sm">Remove tls_certificate and tls_private_key then. The gateway does not start with both.</p>}
        </SettingsSection>
      )}
    </>
  )
}
