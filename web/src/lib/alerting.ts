import type { AlertCondition, AlertRule, AlertScope, AlertTarget, Alerting, MaintenanceWindow, Project, Weekday, Workspace } from './types'
import { humanize } from './format'
import { builtinRoles } from './roles'

/** With several workspaces, two projects can have the same name. */
export function placeName(scope: AlertScope, projects: Project[], workspaces: Workspace[]): string {
  const workspace = workspaces.length > 1 ? workspaces.find((w) => w.id === scope.workspace_id)?.name : undefined
  const project = (projects.find((p) => p.id === scope.project_id)?.name ?? 'another project') + (workspace ? ` in ${workspace}` : '')
  if (scope.environment) return `${project}, ${scope.environment}`
  if (scope.project_id) return project
  return scope.workspace_id ? (workspace ? `the workspace ${workspace}` : 'the whole workspace') : 'the whole installation'
}
export const sameScope = (a: AlertScope, b: AlertScope) => (['workspace_id', 'project_id', 'environment'] as const).every((key) => a[key] === b[key])

/** From the widest to the narrowest. */
export function scopesOf(here: { workspace_id: string; project_id: string; environment: string } | undefined): AlertScope[] {
  if (!here) return [{}]
  const { workspace_id, project_id, environment } = here
  return [{}, { workspace_id }, { workspace_id, project_id }, { workspace_id, project_id, environment }]
}

/** One number or choice of a condition. The form shows `number / scale`. */
export type ConditionField = { name: string; label: string; start: number | string; min?: number; max?: number; scale?: number; optional?: boolean; options?: [string, string][] }
type Kind = AlertCondition['kind']
type Meaning = { label: string; note?: string; fields: ConditionField[] }

const amount = (name: string, label: string, start: number, min = 1, max?: number): ConditionField => ({ name, label, start, min, max })
const classes = ['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing'].map((c): [string, string] => [c, humanize(c)])

export const conditions: Record<Kind, Meaning> = {
  quota_low: { label: 'A quota is running low', fields: [amount('remaining_percent', 'Percent that is left', 10, 0, 100), { ...amount('runs_out_within_minutes', 'Or it runs out within this many minutes (optional)', 60), optional: true }] },
  oldest_queued: { label: 'Mail waits too long', fields: [{ name: 'class', label: 'Class', start: 'otp', options: classes }, amount('seconds', 'The oldest message waits longer than, in seconds', 60)] },
  queue_depth: { label: 'The queue is too long', note: 'Counted for each class and environment.', fields: [amount('messages', 'More messages than', 10_000)] },
  account_unhealthy: { label: 'A sending account is unhealthy', fields: [] },
  no_eligible_route: { label: 'No account can take the mail', fields: [] },
  failure_rate: { label: 'Too many bounces or complaints', fields: [{ name: 'failure', label: 'Count', start: 'bounce', options: [['bounce', 'Bounces'], ['complaint', 'Complaints']] }, { ...amount('per_mille', 'Above this percentage', 50, 0, 999), scale: 10 }, amount('min_sample', 'Only from this many messages on', 200)] },
  unknown_outcomes: { label: 'Unknown outcomes wait for a decision', fields: [amount('waiting', 'At least this many', 1)] },
  dead_letters_growing: { label: 'Dead letters are growing', fields: [amount('per_hour', 'At least this many new ones in an hour', 10)] },
  connector_trouble: { label: 'An email source is down or behind', fields: [amount('lag', 'Or more messages wait there than', 10_000)] },
  disk_reserve_near: { label: 'The disk is almost full', note: 'With 50, it opens when the free space is at most 1.5 times the reserve.', fields: [amount('margin_percent', 'Margin above the reserve, in percent of it', 50, 0, 65_535)] },
  storage_unavailable: { label: 'The database does not answer', fields: [] },
  credential_trouble: { label: 'A credential ends soon or was refused', fields: [amount('days', 'Days before it ends', 14, 0, 65_535)] },
  audit_chain_broken: { label: 'The audit trail does not verify', fields: [] },
  metrics_gap: { label: 'Metrics are missing', fields: [amount('minutes', 'For longer than, in minutes', 15)] },
  budget_reached: { label: 'A budget is reached', note: 'There are no budgets yet, so this rule stays quiet.', fields: [amount('percent', 'Percent that is spent', 100, 1, 65_535)] },
  backup_trouble: { label: 'The latest backup failed or is overdue', fields: [] },
}

export function describeCondition(c: AlertCondition): string {
  const n = (value: number) => value.toLocaleString()
  switch (c.kind) {
    case 'quota_low': return `${c.remaining_percent}% or less of a quota is left${c.runs_out_within_minutes ? `, or it runs out within ${n(c.runs_out_within_minutes)} minutes` : ''}`
    case 'oldest_queued': return `The oldest message of class ${humanize(c.class)} waits longer than ${n(c.seconds)} seconds`
    case 'queue_depth': return `More than ${n(c.messages)} messages of one class wait`
    case 'failure_rate': return `More than ${c.per_mille / 10}% ${c.failure === 'bounce' ? 'bounces' : 'complaints'}, from ${n(c.min_sample)} messages on`
    case 'unknown_outcomes': return `${n(c.waiting)} or more unknown outcomes wait for a decision`
    case 'dead_letters_growing': return `${n(c.per_hour)} or more new dead letters within an hour`
    case 'connector_trouble': return `An email source is down, or more than ${n(c.lag)} messages wait there`
    case 'disk_reserve_near': return `The free space is at most ${1 + c.margin_percent / 100} times the reserve`
    case 'credential_trouble': return `A credential was refused or ends within ${n(c.days)} days`
    case 'metrics_gap': return `No metrics for ${n(c.minutes)} minutes`
    case 'budget_reached': return `${c.percent}% of a budget is spent`
    default: return conditions[c.kind].label
  }
}

export function readCondition(form: FormData): AlertCondition {
  const kind = form.get('condition') as Kind
  const values = conditions[kind].fields.map((field) => {
    const text = String(form.get(`condition.${field.name}`) ?? '')
    return [field.name, field.options ? text : text === '' ? null : Math.round(Number(text) * (field.scale ?? 1))]
  })
  return { kind, ...Object.fromEntries(values) } as AlertCondition
}

export type Role = Extract<AlertTarget, { kind: 'members' }>['role']
export const roleName = (role: Role) => ('builtin' in role ? builtinRoles.find((r) => r.value === role.builtin)?.label ?? humanize(role.builtin) : role.custom.name)

export function describeTarget(target: AlertTarget, channels: Alerting['channels']): string {
  if (target.kind === 'in_app') return 'the dashboard'
  const channel = channels.find((c) => c.id === target.channel)?.name ?? 'a removed channel'
  if (target.kind === 'channel') return channel
  return `${target.kind === 'contact' ? target.address : `everybody with the role ${roleName(target.role)}`} through ${channel}`
}

/** The rule as a change takes it. */
export const putRule = ({ scope, ...rule }: AlertRule) => ({ action: 'put_rule', ...rule, ...scope })

const days: Weekday[] = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']
export const weekdays = days
export function describeSchedule({ schedule: s, zone }: MaintenanceWindow): string {
  // Local times of the zone of the window: not moments, so they are not converted.
  if (s.repeats === 'once') return `Once, from ${s.from.slice(0, 16).replace('T', ' ')} to ${s.to.slice(0, 16).replace('T', ' ')}, ${zone} time`
  const on = s.days.length === 7 ? 'Every day' : days.filter((d) => s.days.includes(d)).map(humanize).join(', ')
  return `${on}, ${s.from.slice(0, 5)} to ${s.to.slice(0, 5)}${s.to <= s.from ? ' on the next day' : ''}, ${zone} time`
}
