import { humanize } from './format'
import type { PolicyDocument, RuleAction, RuleCondition } from './types'

export type Pool = PolicyDocument['pools'][number]

export const strategies: { value: Pool['strategy']; label: string; hint: string }[] = [
  { value: 'priority', label: 'Priority', hint: 'The lowest number first, the next one only when that cannot send.' },
  { value: 'round_robin', label: 'Round robin', hint: 'Takes turns.' },
  { value: 'weighted_round_robin', label: 'Weighted round robin', hint: 'Takes turns in proportion to the weights.' },
  { value: 'random', label: 'Random', hint: 'Picks by chance.' },
  { value: 'weighted_random', label: 'Weighted random', hint: 'Picks by chance, in proportion to the weights.' },
  { value: 'least_used', label: 'Least used', hint: 'The fewest messages in the last 24 hours.' },
  { value: 'least_active', label: 'Least active', hint: 'The fewest messages being sent right now.' },
  { value: 'most_remaining_quota', label: 'Most remaining quota', hint: 'The largest share of its quota left.' },
  { value: 'lowest_latency', label: 'Lowest latency', hint: 'The fastest recently.' },
  { value: 'highest_success_rate', label: 'Highest success rate', hint: 'The most reliable recently.' },
  { value: 'cost_based', label: 'Lowest cost', hint: 'The cheapest for this message.' },
  { value: 'free_tier_first', label: 'Free tier first', hint: 'Uses up free allowances before paid ones.' },
  { value: 'adaptive', label: 'Adaptive', hint: 'Balances success, speed, load and quota.' },
]

export const fallbackOutcomes = ['pre_submission_failure', 'transient_rejection', 'throttled', 'quota_exhausted', 'auth_failure']

export type SimpleField = 'class' | 'recipient_domain' | 'sender' | 'size_above' | 'recipients_above'
export const simpleFields: { value: SimpleField; label: string }[] = [
  { value: 'class', label: 'Class is' },
  { value: 'recipient_domain', label: 'Recipient domain is' },
  { value: 'sender', label: 'Sender is' },
  { value: 'size_above', label: 'Size in bytes is above' },
  { value: 'recipients_above', label: 'Recipients are more than' },
]

/** The parts of a condition the form can edit, or null when it needs the document view. */
export function toSimple(condition: RuleCondition): { field: SimpleField; value: string }[] | null {
  if (condition === 'always') return []
  if ('all' in condition) {
    const parts = condition.all.map(toSimple)
    return parts.every((p) => p?.length === 1) ? parts.flatMap((p) => p ?? []) : null
  }
  const entry = Object.entries(condition)[0]
  if (!entry || !simpleFields.some((f) => f.value === entry[0])) return null
  return [{ field: entry[0] as SimpleField, value: String(entry[1]) }]
}

export function fromSimple(parts: { field: SimpleField; value: string }[]): RuleCondition {
  const conditions = parts.map(({ field, value }) => ({ [field]: field.endsWith('_above') ? Number(value) : value }) as RuleCondition)
  return conditions.length === 0 ? 'always' : conditions.length === 1 && conditions[0] ? conditions[0] : { all: conditions }
}

export function describeAction(action: RuleAction, document: PolicyDocument): string {
  if (action === 'deny') return 'Refuse the message'
  if (action === 'capture') return 'Keep it without sending'
  return `Send through ${document.pools.find((p) => p.id === action.use_pool)?.name ?? action.use_pool}`
}

export function describeCondition(condition: RuleCondition): string {
  if (condition === 'always') return 'every message'
  if ('all' in condition) return condition.all.map(describeCondition).join(' and ')
  if ('any' in condition) return `(${condition.any.map(describeCondition).join(' or ')})`
  if ('not' in condition) return `not (${describeCondition(condition.not)})`
  const [field, value] = Object.entries(condition)[0] ?? ['', '']
  const known = simpleFields.find((f) => f.value === field)
  return `${(known?.label ?? humanize(field)).toLowerCase()} ${typeof value === 'object' ? Object.values(value as object).map((v) => (typeof v === 'object' ? JSON.stringify(v) : v)).join(' ') : field === 'class' ? humanize(String(value)) : value}`
}

const alphabet = '0123456789abcdefghjkmnpqrstvwxyz'
/** An ID in the gateway's format: a UUIDv7 as 26 Crockford base32 characters. */
export function newPoolId(now = Date.now(), random = crypto.getRandomValues(new Uint8Array(10))): string {
  let bits = BigInt(now) << 80n
  random.forEach((byte, i) => { bits |= BigInt(byte) << BigInt(72 - 8 * i) })
  bits = (bits & ~(0xfn << 76n)) | (0x7n << 76n)
  bits = (bits & ~(0x3n << 62n)) | (0x2n << 62n)
  return `pol_${Array.from({ length: 26 }, (_, i) => alphabet[Number((bits >> BigInt(5 * (25 - i))) & 31n)]).join('')}`
}

/** Pools used by nothing are refused by the server, so deleting one also removes what points to it. */
export function removePool(document: PolicyDocument, id: string): PolicyDocument {
  const uses = (action: RuleAction) => typeof action === 'object' && action.use_pool === id
  return {
    ...document,
    default: uses(document.default) ? 'deny' : document.default,
    rules: document.rules.filter((rule) => !uses(rule.action)),
    pools: document.pools
      .filter((pool) => pool.id !== id)
      .map((pool) => ({ ...pool, members: pool.members.filter((m) => m.target !== id), fallback: pool.fallback?.filter((f) => f.pool !== id) })),
  }
}
