import { useQuery } from '@tanstack/react-query'
import { getRouteApi } from '@tanstack/react-router'
import { Certificate } from '@/components/certificate'
import { ConfigurationFile } from '@/components/configuration-file'
import { DataList, PagedList, type Column } from '@/components/data-list'
import { Facts } from '@/components/facts'
import { EmptyState, ErrorState, PageHeader, RowsSkeleton, StaleNotice } from '@/components/page'
import { Differences, EditSettings, RestoreSettings } from '@/components/settings-change'
import { StateLabel } from '@/components/state'
import { ViewLinks } from '@/components/view-links'
import { api } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { useCan, useMay, usePaged } from '@/lib/queries'
import { findSetting, saySetting, settingGroups, settingOf, settingsQuery } from '@/lib/settings'
import type { Member, Page, SettingsVersion, StartupValue } from '@/lib/types'
import { SettingsSection, SignInSettings } from '@/pages/settings'

const route = getRouteApi('/settings')

function Operation() {
  const settings = useQuery(settingsQuery)
  if (settings.isPending) return <RowsSkeleton />
  if (settings.isLoadingError) return <ErrorState error={settings.error} retry={() => void settings.refetch()} />
  const current = settings.data
  return (
    <>
      <StaleNotice query={settings} />
      <p className="border-b px-4 py-2 text-sm text-muted-foreground md:px-6">{current.version === 0 ? 'Nobody has changed these settings yet, so all are the defaults.' : `Version ${current.version}${current.changed_at ? `, saved ${formatDateTime(current.changed_at)}` : ''}.`} The settings count for the whole installation, and a change needs no restart.</p>
      {settingGroups.map((group) => (
        <SettingsSection key={group.title} title={group.title} text={group.text} action={<EditSettings group={group} current={current} />}>
          <Facts items={Object.fromEntries(group.fields.map((field) => {
            const value = settingOf(current.settings, field.path)
            const pin = current.pinned.find((p) => p.path === field.path)
            return [field.label, <>
              {saySetting(field, value)}{value !== field.usual && <span className="text-muted-foreground"> (default: {saySetting(field, field.usual)})</span>}
              {pin && <span className="block"><StateLabel state="overridden" /> This gateway uses {saySetting(field, pin.value)}, because its start-up key <code className="text-xs">{pin.key}</code> goes before the stored value.</span>}
            </>]
          }))} />
        </SettingsSection>
      ))}
    </>
  )
}

function Versions() {
  const settings = useQuery(settingsQuery)
  const versions = usePaged<SettingsVersion>('settings', '/settings/versions', {})
  const members = useQuery({ queryKey: ['members', 'names'], enabled: useCan('member.manage'), queryFn: () => api<Page<Member>>('/members') })
  const current = settings.data?.version
  const columns: Column<SettingsVersion>[] = [
    { name: 'Version', width: '6rem', cell: (v) => <span className="font-medium">{v.version}</span> },
    { name: 'Saved', width: '12rem', cell: (v) => (v.changed_at ? formatDateTime(v.changed_at) : 'Not known') },
    { name: 'By', width: '10rem', cell: (v) => members.data?.items.find((m) => m.id === v.changed_by)?.display_name ?? <span className="font-mono text-xs break-all">{v.changed_by}</span> },
    { name: 'Reason', width: 'minmax(0,1fr)', cell: (v) => v.reason },
    { name: 'What changed', width: 'minmax(0,1.6fr)', cell: (v) => <Differences items={v.differences} /> },
    { name: 'Actions', width: '7rem', align: 'end', cell: (v) => (v.version === current ? <StateLabel state="active" /> : current !== undefined && <RestoreSettings version={v.version} current={current} />) },
  ]
  return (
    <>
      {current !== undefined && current > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-2 md:px-6">
          <p className="min-w-0 flex-1 basis-72 text-sm text-muted-foreground">Every change is kept. Going back makes a new version.</p>
          <RestoreSettings version={0} current={current} />
        </div>
      )}
      <PagedList query={versions} label="Versions of the settings" columns={columns} rowKey={(v) => String(v.version)} empty={{ title: 'No versions yet', text: 'Nobody has changed the settings, so the defaults are in use. Each change appears here with its author and reason.' }} />
    </>
  )
}

function StartupValues() {
  const settings = useQuery(settingsQuery)
  const startup = useQuery({ queryKey: ['settings', 'startup'], queryFn: () => api<Page<StartupValue>>('/settings/startup') })
  if (startup.isPending || settings.isPending) return <RowsSkeleton />
  const failed = [startup, settings].find((q) => q.isLoadingError)
  if (failed || !startup.data || !settings.data) return <ErrorState error={failed?.error} retry={() => { void startup.refetch(); void settings.refetch() }} />
  const { pinned, settings: stored } = settings.data
  const columns: Column<StartupValue>[] = [
    { name: 'Key', width: 'minmax(0,1fr)', cell: (s) => <code className="text-xs break-all">{s.key}</code> },
    { name: 'Value', width: 'minmax(0,2fr)', cell: (s) => {
      const pin = pinned.find((p) => p.key === s.key)
      const field = pin && findSetting(pin.path)
      return <>
        {s.value === null || s.value === '' ? <span className="text-muted-foreground">Not set</span> : s.value === 'set' ? 'Set. It can hold a secret, so it is not shown.' : <span className="break-all">{s.value}</span>}
        {pin && field && <span className="block"><StateLabel state="overridden" /> The stored setting “{field.label}” is {saySetting(field, settingOf(stored, pin.path))}, and does not count in this gateway.</span>}
      </>
    } },
    { name: 'Source', width: 'minmax(0,1.3fr)', cell: (s) => (s.source === 'variable' ? <>Variable <code className="text-xs break-all">MAILCULVERT_{s.key.toUpperCase()}</code></> : s.source === 'file' ? 'Configuration file' : 'Default') },
    { name: 'To change it', width: 'minmax(0,1.3fr)', cell: (s) => (s.change === 'restart' ? 'Restart' : 'Restart. In Docker, change the port mapping too.') },
  ]
  return (
    <>
      <StaleNotice query={startup.isRefetchError ? startup : settings} />
      <p className="border-b px-4 py-2 text-sm text-muted-foreground md:px-6">The gateway that answered was started with these values. They cannot be changed here. Set a key in its configuration file, or as a variable such as <code className="text-xs">MAILCULVERT_LOG_LEVEL</code>, which goes before the file. Then restart it.</p>
      <DataList label="Start-up values" columns={columns} rows={startup.data.items} rowKey={(s) => s.key} />
    </>
  )
}

export function Settings() {
  const { view } = route.useSearch()
  const canManage = useMay('settings.manage')({})
  const rights = [useMay('provider.manage')({}), useMay('route.manage')({}), useMay('quota.manage')({})]
  if (!canManage) return <><PageHeader title="Settings" /><EmptyState title="You do not have access to this">Only administrators of the whole installation can see and change its settings.</EmptyState></>
  const views = [
    ['sign-in', 'Sign-in', SignInSettings], ['operation', 'Operation', Operation], ['versions', 'Versions', Versions], ['startup', 'Start-up values', StartupValues],
    ...(rights.every(Boolean) ? [['file', 'Configuration file', ConfigurationFile] as const] : []), ['certificate', 'Certificate', Certificate],
  ] as const
  const [current, , View] = views.find(([name]) => name === view) ?? views[0]
  return (
    <>
      <PageHeader title="Settings" />
      <ViewLinks label="Settings views" to="/settings" current={current} views={views.map(([name, label]) => [name, label])} />
      <View />
    </>
  )
}
