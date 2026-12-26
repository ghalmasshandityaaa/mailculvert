export const builtinRoles = [
  { value: 'viewer', label: 'Viewer', hint: 'Sees messages with masked addresses, accounts, routing and quotas.' },
  { value: 'operator', label: 'Operator', hint: 'Also controls the queue, replays messages and decides unknown outcomes.' },
  { value: 'developer', label: 'Developer', hint: 'Also submits test mail and manages credentials.' },
  { value: 'admin', label: 'Admin', hint: 'Manages everything except the installation itself.' },
  { value: 'super_admin', label: 'Super admin', hint: 'Manages everything, including storage, backups and keys.' },
]

export const permissionGroups: { name: string; permissions: Record<string, string> }[] = [
  { name: 'Messages', permissions: { 'message.read': 'See messages, with masked addresses', 'message.read_sensitive': 'See full addresses and subjects', 'message.submit': 'Submit mail', 'message.test': 'Send test messages', 'message.replay': 'Replay failed messages', 'message.resolve_unknown': 'Decide unknown outcomes', 'queue.control': 'Pause, resume and cancel', 'class.high_priority': 'Use the urgent classes' } },
  { name: 'Sending', permissions: { 'provider.read': 'See accounts', 'provider.manage': 'Manage accounts', 'route.read': 'See routing', 'route.manage': 'Change routing', 'quota.read': 'See quotas', 'quota.manage': 'Change quotas', 'source.manage': 'Manage inputs', 'credential.manage': 'Manage credentials' } },
  { name: 'Oversight', permissions: { 'metrics.read': 'See metrics', 'alert.manage': 'Manage alerts', 'incident.acknowledge': 'Acknowledge incidents', 'audit.read': 'Read the audit trail', 'export.create': 'Export data' } },
  { name: 'Administration', permissions: { 'member.manage': 'Manage members', 'role.manage': 'Manage roles', 'project.manage': 'Manage projects', 'settings.manage': 'Change settings', 'personal_data.manage': 'Find, export and erase what is stored about a person', 'storage.manage': 'Change storage', 'backup.manage': 'Manage backups', 'key.manage': 'Manage encryption keys' } },
]

/** A scope as the server takes it, and as one value for a select. */
export type ScopeChoice = 'instance' | 'workspace' | 'project' | 'environment'
export function scopeBody(choice: string, here: { workspace_id: string; project_id: string; environment: string }) {
  return {
    workspace_id: choice === 'instance' ? null : here.workspace_id,
    project_id: choice === 'project' || choice === 'environment' ? here.project_id : null,
    environment: choice === 'environment' ? here.environment : null,
  }
}
