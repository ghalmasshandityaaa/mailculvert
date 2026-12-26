import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { CopyValue } from '@/components/copy'
import { EmptyState, ErrorState, Field, PageHeader, RowsSkeleton } from '@/components/page'
import { StateLabel } from '@/components/state'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { formatDateTime, humanize } from '@/lib/format'
import type { DnsRecord, Page, SendingDomain } from '@/lib/types'

function Records({ record }: { record: DnsRecord }) {
  return (
    <div className="my-2 space-y-1 rounded border p-2">
      <CopyValue label={`${record.kind} name`} value={record.name} />
      {record.value && <CopyValue label="Value" value={record.value} />}
      {record.note && <p className="text-xs text-muted-foreground">{record.note}</p>}
    </div>
  )
}

function Domain({ domain: d }: { domain: SendingDomain }) {
  const { report } = d
  return (
    <section className="panel mb-4 p-5 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold break-all">{d.domain}</h2>
          <p className="text-sm text-muted-foreground">Sent through {d.providers.map(humanize).join(', ')}. {report ? `Checked ${formatDateTime(report.checked_at)}.` : 'Not checked yet.'}</p>
        </div>
        <ActionDialog trigger="Check DNS" about={d.domain} title={`Check ${d.domain}`} confirm="Check" description="Looks up SPF, DKIM, DMARC and MX records. It changes nothing and sends no mail."
          run={(form) => api('/domains/diagnose', { method: 'POST', body: { workspace_id: d.workspace_id, domain: d.domain, selectors: String(form.get('selectors')).split(/[\s,]+/).filter(Boolean) } })} done={() => `${d.domain} checked`}>
          <Field id="selectors" label="DKIM selectors" hint="Your provider shows them, for example s1 or resend. Without one, DKIM cannot be found by name."><Input id="selectors" name="selectors" autoComplete="off" defaultValue={report?.selectors.join(' ')} aria-describedby="selectors-hint" /></Field>
        </ActionDialog>
      </div>
      {report && (
        <ul className="mt-5 grid gap-3 text-[13px] sm:grid-cols-2 [&>li]:min-w-0 [&>li]:space-y-2 [&>li]:rounded-lg [&>li]:bg-muted [&>li]:p-4">
          {report.findings.map((f) => (
            <li key={`${f.code}-${f.name}`} className="py-2">
              <div className="flex flex-wrap items-center gap-x-3"><span className="font-medium">{f.check.toUpperCase().replace('_', ' ')}</span><StateLabel state={`dns_${f.status}`} /></div>
              <p>{f.message}</p>
              {f.record && <p className="mt-1 font-mono text-xs break-all text-muted-foreground">{f.name}: {f.record}</p>}
              {f.publish && <><p className="mt-1">Publish this record:</p><Records record={f.publish} /></>}
            </li>
          ))}
          {report.setup.map((s) => (
            <li key={s.provider} className="py-2">
              <details><summary className="cursor-pointer">What {humanize(s.provider)} asks for</summary>
                {s.records.map((r) => <Records key={r.name + r.kind} record={r} />)}
                {s.sources.map((source) => <a key={source} href={source} rel="noreferrer" target="_blank" className="block text-xs break-all text-primary underline underline-offset-2">{source}</a>)}
              </details>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

export function Domains() {
  const domains = useQuery({ queryKey: ['domains'], queryFn: () => api<Page<SendingDomain>>('/domains') })
  return (
    <>
      <PageHeader title="Sending domains" description="The domains your accounts may send for, and whether receivers can check your mail." />
      {domains.isPending ? <RowsSkeleton /> : domains.isError ? <ErrorState error={domains.error} retry={() => void domains.refetch()} /> : domains.data.items.length === 0
        ? <EmptyState title="No sending domains">They come from the senders that you allow for each sending account.</EmptyState>
        : domains.data.items.map((d) => <Domain key={`${d.workspace_id}-${d.domain}`} domain={d} />)}
    </>
  )
}
