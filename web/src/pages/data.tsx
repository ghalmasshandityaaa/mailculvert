import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ActionDialog } from '@/components/action-dialog'
import { ChoiceField } from '@/components/choice-field'
import { ErrorState, Field, FormError, PageHeader, RowsSkeleton } from '@/components/page'
import { StateLabel } from '@/components/state'
import { TestSteps } from '@/components/test-steps'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { api, ApiError } from '@/lib/api'
import { formatAge, formatBytes, formatDateTime, formatDuration, humanize } from '@/lib/format'
import { useCan } from '@/lib/queries'
import { SettingsSection } from '@/pages/settings'
import type { AccountTest, Backups, MasterKeys, MetricsDatabase, Restoration, Storage, StorageMove, StorageTarget } from '@/lib/types'

const problems: Record<string, string> = {
  target_unavailable: 'The new database does not answer.',
  source_unavailable: 'The database in use does not answer.',
  target_full: 'The disk of the new database is full.',
  source_full: 'The disk of the database in use is full.',
  target_not_empty: 'The new database holds other data.',
  target_in_use: 'The new database already serves a gateway.',
  target_schema: 'The tables cannot be created in the new database.',
  target_conflict: 'Something else changed the new database. Empty it and begin again.',
  target_damaged: 'The copy is damaged. Empty the new database and begin again.',
  copy_differs: 'The copy differs from the original. Empty the new database and begin again.',
  source_damaged: 'The database in use has damaged rows. Clear that up first.',
  audit_chain: 'The audit trail does not verify. Clear that up first.',
  abandoned_jobs: 'A gateway that stopped still holds messages, so the switch did not begin. They are released within minutes. Then ask for the switch again.',
  still_sending: 'Deliveries did not end in time, so mail flows again. Ask for the switch again.',
}
const running = (move: StorageMove) => ['copying', 'ready', 'draining', 'finishing'].includes(move.state)

function readTarget(form: FormData): StorageTarget {
  if (form.get('kind') === 'sqlite') return { kind: 'sqlite' }
  return {
    kind: 'server', engine: form.get('engine') as 'postgres' | 'mysql', host: String(form.get('host')), port: Number(form.get('port')), database: String(form.get('database')),
    username: String(form.get('username')), password: String(form.get('password')), tls: form.has('tls'), allow_internal_destination: form.has('internal'),
    certificate_authorities: String(form.get('authorities')).trim() || null,
  }
}

/** Where data goes. `sqlite` names the file, when one is possible. `check` answers with steps, or with nothing when all is well. */
function TargetFields({ sqlite, database, check: ask }: { sqlite?: string; database: string; check: (target: StorageTarget) => Promise<AccountTest | undefined> }) {
  const [kind, setKind] = useState('server')
  const [engine, setEngine] = useState('postgres')
  const [check, setCheck] = useState<{ steps?: AccountTest['steps'] }>()
  const [failure, setFailure] = useState<unknown>()
  async function test(form: HTMLFormElement | null) {
    if (!form?.reportValidity()) return
    setFailure(undefined)
    try {
      setCheck((await ask(readTarget(new FormData(form)))) ?? {})
    } catch (error) {
      setCheck(undefined)
      setFailure(error)
    }
  }
  return (
    <>
      {sqlite && <Field id="kind" label="Move to"><ChoiceField id="kind" name="kind" value={kind} onValueChange={(selected) => { setKind(selected); setCheck(undefined) }}><option value="server">A database server</option><option value="sqlite">{sqlite}</option></ChoiceField></Field>}
      {kind === 'server' && (
        <>
          <div className="grid grid-cols-2 gap-3">
            <Field id="engine" label="Database"><ChoiceField id="engine" name="engine" value={engine} onValueChange={(selected) => setEngine(selected)}><option value="postgres">PostgreSQL</option><option value="mysql">MySQL</option></ChoiceField></Field>
            <Field id="port" label="Port"><Input key={engine} id="port" name="port" type="number" min={1} max={65535} required defaultValue={engine === 'mysql' ? 3306 : 5432} /></Field>
          </div>
          <Field id="host" label="Host"><Input id="host" name="host" required autoComplete="off" /></Field>
          <Field id="database" label="Database name" hint={engine === 'mysql' ? 'It must be empty and use the character set utf8mb4.' : 'It must be empty.'}><Input id="database" name="database" required autoComplete="off" defaultValue={database} aria-describedby="database-hint" /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="username" label="User"><Input id="username" name="username" required autoComplete="off" /></Field>
            <Field id="password" label="Password"><Input id="password" name="password" type="password" required autoComplete="new-password" /></Field>
          </div>
          <label className="flex items-start gap-2 text-sm"><input type="checkbox" name="tls" defaultChecked className="mt-1 accent-primary" /> Require TLS and check the certificate</label>
          <label className="flex items-start gap-2 text-sm"><input type="checkbox" name="internal" className="mt-1 accent-primary" /> It is in a private network</label>
          <details className="text-sm"><summary className="cursor-pointer text-muted-foreground">Own certificate authority</summary><Textarea aria-label="Certificate authorities in PEM format" name="authorities" rows={4} className="mt-2 font-mono text-xs" /></details>
        </>
      )}
      <Button type="button" variant="outline" className="mr-2" onClick={(event) => void test(event.currentTarget.form)}>Check first</Button>
      {check && (check.steps ? <TestSteps steps={check.steps} /> : <p role="status" className="text-sm text-success">It can be used.</p>)}
      <FormError error={failure} />
    </>
  )
}

function NewMove({ active }: { active: string }) {
  return (
    <ActionDialog trigger="Move to another database" size="default" title="Move to another database" confirm="Start copying" description="Mail flows while the gateway copies. Nothing changes over until you ask for the switch."
      run={(form) => api('/storage/moves', { method: 'POST', body: { target: readTarget(form) } })} done={() => 'Copying has started'}>
      <TargetFields sqlite={active === 'sqlite' ? undefined : 'SQLite in the data directory'} database="mailculvert" check={(target) => api<AccountTest>('/storage/check', { method: 'POST', body: { target } })} />
    </ActionDialog>
  )
}

function Copied({ done, total }: { done: number; total: number }) {
  const share = total === 0 ? 0 : Math.min(100, Math.floor((done / total) * 100))
  return <div><progress className="h-1.5 w-full max-w-md accent-primary" max={100} value={share} aria-label="Rows copied" /><p className="text-xs text-muted-foreground tabular-nums">{done.toLocaleString()} of {total.toLocaleString()} rows</p></div>
}

function Move({ move, latest }: { move: StorageMove; latest: boolean }) {
  return (
    <li className="space-y-1.5 py-3 text-sm">
      <div className="flex flex-wrap items-center gap-x-3"><span className="font-medium">From {move.source} to {move.target}</span><StateLabel state={move.state} /><span className="text-xs text-muted-foreground">{formatDateTime(move.started_at)}</span></div>
      {move.state === 'copying' && <Copied done={move.rows_done} total={move.rows_total} />}
      {move.state === 'ready' && <p>The copy is up to date. The switch will pause mail for about {formatDuration(move.expected_pause_ms ?? 0)}. Senders get a temporary error and try again.</p>}
      {(move.state === 'draining' || move.state === 'finishing') && <p>Mail is paused{move.pause_started_at && ` since ${formatDateTime(move.pause_started_at)}`}. Everything is compared once more, then the new database takes over.</p>}
      {move.state === 'done' && <p className="text-muted-foreground">Mail was paused for {formatDuration(move.pause_ms ?? 0)}. {move.source_deleted_at ? 'The old data has been deleted.' : 'The old database is kept, and refuses every change.'}</p>}
      {move.bodies_missing ? <p className="text-warning">{move.bodies_missing} message bodies were already lost or damaged before the move.</p> : null}
      {move.problem && <p className="text-destructive">{problems[move.problem] ?? humanize(move.problem)}</p>}
      <div className="flex flex-wrap gap-2 empty:hidden">
        {(move.state === 'ready' || move.state === 'copying') && !move.switch_requested_at && <ActionDialog trigger="Switch over" title={`Switch to ${move.target}`} confirm="Switch over" description={<>Mail pauses for about {formatDuration(move.expected_pause_ms ?? 0)} while the last changes are copied and everything is compared. <strong>Once the new database has taken mail, going back means moving everything again.</strong></>} run={() => api(`/storage/moves/${move.id}/switch`, { method: 'POST' })} done={() => 'The switch begins as soon as the copy is ready'} />}
        {running(move) && move.state !== 'finishing' && <ActionDialog trigger="Cancel" about="the move" title="Cancel the move" confirm="Cancel the move" destructive description="The database in use stays in use. Empty the new one before you try again." run={() => api(`/storage/moves/${move.id}/cancel`, { method: 'POST' })} done={() => 'The move is being cancelled'} />}
        {move.state === 'done' && !move.source_deleted_at && <ActionDialog trigger="Delete the old data" title={`Delete the data in ${move.source}`} confirm="Delete" destructive description="Everything the old database holds of this installation is deleted. Make sure that you have a backup." run={() => api(`/storage/moves/${move.id}/source`, { method: 'DELETE' })} done={() => 'The old data is deleted'} />}
        {latest && move.state === 'done' && !move.source_deleted_at && <ActionDialog trigger="Move back" title={`Move back to ${move.source}`} confirm="Start copying" description="This is a new move in the other direction, because the old database does not have the mail that came since. The gateway empties it and copies everything." run={() => api('/storage/moves', { method: 'POST', body: { target: { kind: 'previous', move_id: move.id } } })} done={() => 'Copying has started'} />}
      </div>
    </li>
  )
}

function StorageSettings() {
  const storage = useQuery({ queryKey: ['storage'], queryFn: () => api<Storage>('/storage'), refetchInterval: (q) => (q.state.data?.moves.some(running) ? 2000 : false) })
  if (storage.isPending) return <RowsSkeleton rows={3} />
  if (storage.isError) return <ErrorState error={storage.error} retry={() => void storage.refetch()} />
  const { active, is_configured, moves } = storage.data
  return (
    <SettingsSection title="Database" text={<>In use: {active}. SQLite serves one gateway; several gateways need PostgreSQL or MySQL.{!is_configured && ' The configuration still names the database from before the last move. Name the new one there, because the start goes through the old one until then.'}</>} action={!moves.some(running) && <NewMove active={active} />}>
      {moves.length > 0 && <ul className="divide-y">{moves.map((m, i) => <Move key={m.id} move={m} latest={i === 0} />)}</ul>}
    </SettingsSection>
  )
}

function MetricsStorage() {
  const metrics = useQuery({ queryKey: ['metrics-database'], queryFn: () => api<MetricsDatabase>('/metrics/database'), refetchInterval: (q) => (q.state.data?.latest_move?.state === 'running' ? 2000 : false) })
  if (metrics.isPending) return <RowsSkeleton rows={2} />
  if (metrics.isError) return <ErrorState error={metrics.error} retry={() => void metrics.refetch()} />
  const { problem, waiting_events, oldest_waiting_at, latest_move: move } = metrics.data
  const fields = <TargetFields sqlite="A new SQLite file in the data directory" database="mailculvert_metrics" check={(target) => api<undefined>('/metrics/database/check', { method: 'POST', body: { target } })} />
  const tables = 'Checking a server already creates the empty tables there.'
  return (
    <SettingsSection title="Metrics database" text="Holds the numbers for the overview and the analytics. Mail does not depend on it: while it moves or does not answer, mail is accepted and sent as usual."
      action={problem ? (
        <ActionDialog trigger="Start over" about="with an empty metrics database" size="default" title="Start the metrics over" confirm="Give up the old numbers" destructive
          description={`This begins with an empty database. All numbers so far are given up, except those of events that still wait. If you can bring the old database back, do that instead. ${tables}`}
          run={(form) => api('/metrics/database/start-over', { method: 'POST', body: { target: readTarget(form) } })} done={() => 'The metrics begin again in the new database'}>{fields}</ActionDialog>
      ) : move?.state !== 'running' && (
        <ActionDialog trigger="Move the metrics" size="default" title="Move the metrics to another database" confirm="Move" description={`The gateway copies all numbers and then changes over by itself. Mail does not notice. The old database is left as it is. ${tables}`}
          run={(form) => api('/metrics/database/move', { method: 'POST', body: { target: readTarget(form) } })} done={() => 'The metrics are being moved'}>{fields}</ActionDialog>
      )}>
      <div className="space-y-2 text-sm empty:hidden">
        {problem && <p role="status" className="rounded border border-destructive/40 bg-destructive/10 px-3 py-2">Since {formatDateTime(problem.since)}: {problem.detail}</p>}
        {waiting_events > 0 && <p className="text-muted-foreground">{waiting_events.toLocaleString()} events are not counted yet{oldest_waiting_at && `, the oldest from ${formatDateTime(oldest_waiting_at)}`}.</p>}
        {move && (
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-x-3"><span className="font-medium">Move to {move.target}</span><StateLabel state={move.state} /><span className="text-xs text-muted-foreground">{formatDateTime(move.started_at)}</span></div>
            {move.state === 'running' && <Copied done={move.rows_done} total={move.rows_total} />}
            {move.problem && <p className="text-destructive">{move.problem} The metrics stay where they are.</p>}
          </div>
        )}
      </div>
    </SettingsSection>
  )
}

function BackupSettings() {
  const backups = useQuery({ queryKey: ['backups'], queryFn: () => api<Backups>('/backups'), refetchInterval: (q) => (q.state.data?.backups.some((b) => b.state === 'running') ? 2000 : false) })
  if (backups.isPending) return <RowsSkeleton rows={3} />
  if (backups.isError) return <ErrorState error={backups.error} retry={() => void backups.refetch()} />
  const b = backups.data
  return (
    <SettingsSection title="Backups" text={<>{b.every_hours ? `Every ${b.every_hours} hours, the last ${b.keep} are kept` : 'No schedule'}, in {b.directory}. Copy them to another machine. They are encrypted, and <strong>they do not contain the master keys</strong>: keep a copy of the key volume elsewhere, or no backup can be opened.</>}
      action={<span className="flex gap-2">
        <ActionDialog trigger="Schedule" title="Schedule backups" confirm="Save" description="Older files are deleted once a newer backup is complete." run={(form) => api('/backups/settings', { method: 'PUT', ifMatch: b.version, body: { every_hours: Number(form.get('every')) || null, keep: Number(form.get('keep')) } })} done={() => 'Schedule saved'}>
          <Field id="every" label="How often"><ChoiceField id="every" name="every" defaultValue={String(b.every_hours ?? 0)}><option value="0">Never</option>{[...new Set([1, 6, 12, 24, 168, ...(b.every_hours ? [b.every_hours] : [])])].sort((x, y) => x - y).map((h) => <option key={h} value={h}>Every {h === 168 ? 'week' : h === 24 ? 'day' : h === 1 ? 'hour' : `${h} hours`}</option>)}</ChoiceField></Field>
          <Field id="keep" label="How many to keep"><Input id="keep" name="keep" type="number" min={1} max={1000} required defaultValue={b.keep} /></Field>
        </ActionDialog>
        <ActionDialog trigger="Back up now" title="Back up now" confirm="Back up" description="The gateway keeps running." run={() => api('/backups', { method: 'POST' })} done={() => 'The backup has started'} />
      </span>}>
      {(b.failed || b.overdue) && <p role="status" className="mb-2 rounded border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm">{b.failed ? `The last backup failed: ${humanize(b.failed).toLowerCase()}.` : 'The next backup is overdue.'} {b.last_done_at ? `The newest complete one is from ${formatDateTime(b.last_done_at)}.` : 'There is no complete backup.'}</p>}
      {b.backups.length === 0 ? <p className="text-sm text-muted-foreground">There is no backup yet.</p> : (
        <ul className="divide-y text-sm">
          {b.backups.map((item) => <li key={item.id} className="py-2"><div className="flex flex-wrap items-center justify-between gap-x-4"><StateLabel state={item.state} /><time dateTime={item.started_at} title={formatDateTime(item.started_at)} className="text-muted-foreground">{formatAge(item.started_at)}</time></div>
            {item.file && <p className="text-xs break-all text-muted-foreground">{item.file}{item.bytes !== null && `, ${formatBytes(item.bytes)}`}{item.messages !== null && `, ${item.messages.toLocaleString()} messages`}</p>}
            {item.problem && <p className="text-xs text-destructive">{humanize(item.problem)}</p>}{item.bodies_missing ? <p className="text-xs text-warning">{item.bodies_missing} message bodies were missing</p> : null}</li>)}
        </ul>
      )}
    </SettingsSection>
  )
}

function RestorationNotice() {
  const restoration = useQuery({ queryKey: ['restoration'], retry: false, queryFn: () => api<Restoration>('/restoration').catch((error: unknown) => { if (error instanceof ApiError && error.status === 404) return null; throw error }) })
  const r = restoration.data
  if (!r) return <FormError error={restoration.error} />
  const waiting = r.paused + r.held
  return (
    <SettingsSection title="Restored from a backup" text={`On ${formatDateTime(r.restored_at)}, with the state of ${formatDateTime(r.backup_at)}.`}>
      {!r.decided_at && waiting > 0 && (
        <div className="rounded border border-warning/50 bg-warning/10 p-3 text-sm">
          <p>{waiting.toLocaleString()} messages were not finished when the backup was made. They may have been sent since then, so none is sent until you decide.</p>
          <div className="mt-3 flex flex-wrap gap-2">
            <ActionDialog trigger="Send them" title="Send the waiting messages" confirm="Send them" destructive reason description="Recipients who already got their message get it twice." run={(form) => api<{ messages: number }>('/restoration/decide', { method: 'POST', body: { decision: 'release', acknowledge_duplicate_risk: form.has('risk'), reason: form.get('reason') } })} done={({ messages }) => `${messages} messages released`}>
              <label className="flex gap-2 text-sm"><input type="checkbox" name="risk" required className="mt-1 accent-primary" /> I accept that recipients may get a message twice.</label>
            </ActionDialog>
            <ActionDialog trigger="Cancel them" title="Cancel the waiting messages" confirm="Cancel them" destructive reason description="They are not sent. Recipients who had not got their message never will." run={(form) => api<{ messages: number }>('/restoration/decide', { method: 'POST', body: { decision: 'cancel', acknowledge_duplicate_risk: false, reason: form.get('reason') } })} done={({ messages }) => `${messages} messages cancelled`} />
          </div>
        </div>
      )}
      {!r.quotas_marked_at && <div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-sm"><p className="min-w-0 flex-1 basis-72 text-muted-foreground">Nobody knows how much quota was used after the backup. Mark the current periods as used up to stay safely below the limits of your providers.</p><ActionDialog trigger="Mark quotas as used" title="Mark current quota periods as used" confirm="Mark as used" reason description="Mail that needs these quotas waits until the next period begins." run={(form) => api<{ limits: number }>('/restoration/quotas', { method: 'POST', body: { reason: form.get('reason') } })} done={({ limits }) => `${limits} quotas marked as used`} /></div>}
    </SettingsSection>
  )
}

function KeySettings() {
  const keys = useQuery({ queryKey: ['keys'], queryFn: () => api<MasterKeys>('/keys'), refetchInterval: (q) => ((q.state.data?.remaining ?? 0) > 0 ? 2000 : false) })
  if (keys.isPending) return <RowsSkeleton rows={2} />
  if (keys.isError) return <ErrorState error={keys.error} retry={() => void keys.refetch()} />
  const k = keys.data
  return (
    <SettingsSection title="Encryption keys" text="To change the key: create a version, copy the key volume to your safe place, use the new version, and retire the old one when nothing needs it any more."
      action={<ActionDialog trigger="Create version" title="Create a new key version" confirm="Create" description="It is not used until you say so. Copy the key volume first." run={() => api<{ version: number }>('/keys', { method: 'POST' })} done={({ version }) => `Version ${version} created`} />}>
      {k.unreadable > 0 && <p role="status" className="mb-2 text-sm text-destructive">{k.unreadable} values cannot be read with any key.</p>}
      {k.remaining > 0 && <p role="status" className="mb-2 text-sm">{k.remaining.toLocaleString()} values are still being encrypted with the active version.</p>}
      <ul className="divide-y text-sm">
        {k.versions.map((v) => (
          <li key={v.version} className="flex flex-wrap items-center justify-between gap-3 py-2">
            <span><span className="font-medium">Version {v.version}</span> <StateLabel state={v.state} className="ml-2" /><span className="block text-xs text-muted-foreground">{v.state === 'retired' ? 'Kept only to verify old audit entries' : `Needed by ${v.values.toLocaleString()} values, ${v.backups} backups and ${v.in_use_by} running gateways`}</span></span>
            {v.state === 'available' && <span className="flex gap-1.5">
              <ActionDialog trigger="Use" about={`version ${v.version}`} title={`Use version ${v.version}`} confirm="Use this version" description="Everything is encrypted again with it in the background. Make sure that you have a copy of the key volume." run={() => api(`/keys/${v.version}/activate`, { method: 'POST' })} done={() => `Version ${v.version} is in use`} />
              <ActionDialog trigger="Retire" about={`version ${v.version}`} title={`Retire version ${v.version}`} confirm="Retire" destructive description="The key is deleted from this installation. Backups made with it can then only be opened with your own copy." run={() => api(`/keys/${v.version}/retire`, { method: 'POST' })} done={() => `Version ${v.version} is retired`} /></span>}
          </li>
        ))}
      </ul>
    </SettingsSection>
  )
}

export function Data() {
  const [storage, backup, key] = [useCan('storage.manage'), useCan('backup.manage'), useCan('key.manage')]
  return (
    <>
      <PageHeader title="Data and recovery" />
      {backup && <RestorationNotice />}
      {storage && <StorageSettings />}
      {storage && <MetricsStorage />}
      {backup && <BackupSettings />}
      {key && <KeySettings />}
    </>
  )
}
