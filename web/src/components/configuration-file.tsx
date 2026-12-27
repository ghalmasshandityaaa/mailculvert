import { useEffect, useState, type ComponentProps } from 'react'
import { FileUp } from 'lucide-react'
import { ActionDialog } from '@/components/action-dialog'
import { FormDialog, FormField } from '@/components/change-dialog'
import { Differences, Effects } from '@/components/settings-change'
import { api, ApiError, type FieldError } from '@/lib/api'
import { saveJson } from '@/lib/download'
import { findSetting } from '@/lib/settings'
import type { ImportedConfiguration } from '@/lib/types'
import { SettingsSection } from '@/pages/settings'

/** A file from outside: only the parts that name its entries, and each may be missing. */
type Entry = { id?: string; name?: string; owner?: { id?: string } } | null
type File = { names?: Record<string, { name?: string }>; accounts?: Entry[]; policies?: Entry[]; limits?: Entry[] }
type Item = ImportedConfiguration['items'][number]

const maxBytes = 8 * 1024 ** 2
const refuse = (message: string) => new ApiError(422, 'validation_failed', '', null, [{ path: 'file', code: 'invalid', message }])

async function read(form: FormData): Promise<File> {
  const file = form.get('file') as Blob
  if (file.size > maxBytes) throw refuse('A configuration has at most 8 MiB. This is another file.')
  const text = await file.text().catch(() => { throw refuse('The file has changed since you chose it. Choose it again.') })
  try {
    return JSON.parse(text) as File
  } catch {
    throw refuse('This is not a configuration. Choose the JSON file that a gateway has exported.')
  }
}

/** Which entry a path such as `accounts[0].senders` is about. */
function placeOf(path: string, file: File): string {
  const [, list, index] = /^(accounts|policies|limits)\[(\d+)\]/.exec(path) ?? []
  if (!list) return findSetting(path.replace(/^settings\./, ''))?.label ?? (path.startsWith('settings') ? 'Settings' : 'Whole file')
  const entry = file[list as 'accounts' | 'policies' | 'limits']?.[Number(index)]
  const id = list === 'accounts' ? entry?.id : entry?.owner?.id
  const name = list === 'policies' ? entry?.name : file.names?.[id ?? '']?.name ?? (list === 'limits' ? id : undefined)
  return `${{ accounts: 'Account', policies: 'Routing policy', limits: 'Limit' }[list]} ${name ?? Number(index) + 1}`
}

type Wrong = { file: File; errors: FieldError[] }
function WrongEntries({ wrong, onClose }: { wrong: Wrong | undefined; onClose: (wrong: undefined) => void }) {
  useEffect(() => () => onClose(undefined), [onClose])
  return wrong && (
    <div className="border-t pt-3">
      <h3 className="font-medium">What is wrong</h3>
      <ul aria-label="Wrong entries" className="mt-1 divide-y">
        {wrong.errors.map((e, i) => <li key={i} className="py-1.5 break-words"><span className="font-medium">{placeOf(e.path, wrong.file)}</span> <code className="text-xs text-muted-foreground">{e.path}</code><span className="block">{e.message}</span></li>)}
      </ul>
    </div>
  )
}

const kinds: Record<Item['kind'], string> = { settings: 'Settings', account: 'Account', policy: 'Routing policy', limit: 'Limit' }
function Items({ title, items }: { title: string; items: Item[] }) {
  if (items.length === 0) return null
  const list = <ul className="mt-1 divide-y">{items.map((item, i) => <li key={i} className="py-1.5 break-words"><span className="text-muted-foreground">{kinds[item.kind]}</span> {item.name}{item.differences.length > 0 && <div className="mt-0.5 pl-3"><Differences items={item.differences} /></div>}</li>)}</ul>
  const heading = `${title} (${items.length})`
  return items[0]?.action === 'keep' ? <details><summary className="cursor-pointer font-medium">{heading}</summary>{list}</details> : <div><h3 className="font-medium">{heading}</h3>{list}</div>
}

function Plan({ plan }: { plan: ImportedConfiguration }) {
  const those = (action: Item['action']) => plan.items.filter((i) => i.action === action)
  const isNewAccount = those('create').some((i) => i.kind === 'account')
  return (
    <>
      <Items title="Created" items={those('create')} />
      {isNewAccount && <p>New accounts are drafts and send nothing yet. Enter their secrets, then test and enable them.</p>}
      <Items title="Changed" items={those('change')} />
      <Effects effects={plan.effects} differences={plan.items.find((i) => i.kind === 'settings')?.differences ?? []} />
      <Items title="Here already, not changed" items={those('keep')} />
    </>
  )
}

/** The real input lies invisibly on top, so that dropping a file, the keyboard and the required check stay native. */
function FileField({ onChoose, ...input }: ComponentProps<'input'> & { onChoose: () => void }) {
  const [name, setName] = useState<string>()
  return (
    <div className="relative flex items-center gap-3 rounded-lg border border-dashed border-input bg-muted/40 p-4 text-[13px] hover:bg-muted has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-ring has-aria-invalid:border-destructive">
      <FileUp aria-hidden className="size-5 shrink-0 text-muted-foreground" />
      <span aria-hidden className="min-w-0 truncate font-medium">{name ?? 'Choose a file or drop it here'}</span>
      {/* Emptied first, so that the same file can be chosen again after a correction. */}
      <input {...input} type="file" className="absolute inset-0 size-full cursor-pointer opacity-0"
        onClick={(e) => { e.currentTarget.value = ''; setName(undefined) }}
        onChange={(e) => { setName(e.target.files?.[0]?.name); onChoose() }} />
    </div>
  )
}

function ImportDialog() {
  const [wrong, setWrong] = useState<Wrong>()
  return (
    <FormDialog<ImportedConfiguration, { file: File; plan: ImportedConfiguration }> trigger="Import" title="Import a configuration" confirm="Import" wide
      description="The gateway checks the whole file first and shows what it would do. Then it takes all of it or nothing."
      review={{
        confirm: 'Check the file',
        ask: async (form) => {
          setWrong(undefined)
          const file = await read(form)
          try {
            const plan = await api<ImportedConfiguration>('/configuration/import/preview', { method: 'POST', body: { file } })
            if (plan.items.every((i) => i.action === 'keep')) throw refuse('There is nothing to import. Everything in the file is here already, and accounts that are here stay as they are.')
            return { file, plan }
          } catch (error) {
            if (!(error instanceof ApiError) || error.errors.length === 0 || error.errors[0]?.path === 'file') throw error
            setWrong({ file, errors: error.errors })
            throw refuse(`Nothing can be imported while ${error.errors.length === 1 ? 'one entry is' : `${error.errors.length} entries are`} wrong. Correct the file, or create here what it needs. Then choose it again.`)
          }
        },
        show: ({ plan }) => <Plan plan={plan} />,
      }}
      run={(form, reviewed) => api<ImportedConfiguration>('/configuration/import', { method: 'POST', body: { file: reviewed?.file, fingerprint: reviewed?.plan.fingerprint, reason: form.get('reason') } })}
      done={({ items }) => `Imported: ${items.filter((i) => i.action === 'create').length} created, ${items.filter((i) => i.action === 'change').length} changed`}>
      <FormField name="file" label="File" hint="The JSON file that a gateway has exported.">{(c) => <FileField {...c} accept=".json,application/json" required onChoose={() => setWrong(undefined)} />}</FormField>
      <WrongEntries wrong={wrong} onClose={setWrong} />
    </FormDialog>
  )
}

export function ConfigurationFile() {
  return (
    <>
      <SettingsSection title="Export" text="Saves the settings, the sending accounts, the routing policies and the limits as a file, for example to take them from staging to production."
        action={<ActionDialog trigger="Export" title="Export the configuration" confirm="Export" description="The file holds no passwords or keys, but it names your accounts, senders and workspaces."
          run={async () => saveJson('mailculvert-configuration.json', await api('/configuration/export'))} done={() => 'Configuration exported'} />}>
        <h3 className="text-sm font-medium">Not in the file</h3>
        <ul className="mt-1 list-disc pl-5 text-sm">
          <li>Passwords and keys of accounts. You enter them again after the import.</li>
          <li>Which project uses which routing policy, and who may use a shared account</li>
          <li>Budgets, quota groups and their limits</li>
          <li>Sources, alerts, suppressions, members and credentials</li>
          <li>Start-up values</li>
        </ul>
      </SettingsSection>
      <SettingsSection title="Import" text="Create the workspaces, projects and credentials that the file refers to first, with the same names. An account that is here already stays as it is. A routing policy of the same name is changed, and counts at once where it is in use."
        action={<ImportDialog />} />
    </>
  )
}
