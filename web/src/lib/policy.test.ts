import { expect, test } from 'vitest'
import { fromSimple, newPoolId, removePool, toSimple, type Pool } from './policy'
import type { RuleCondition } from './types'

test('conditions the form can show survive a round trip', () => {
  const conditions: RuleCondition[] = ['always', { class: 'otp' }, { all: [{ recipient_domain: 'example.com' }, { size_above: 1000 }] }]
  for (const condition of conditions) expect(fromSimple(toSimple(condition) ?? [])).toEqual(condition)
})

test('conditions the form would lose are left to the document view', () => {
  expect(toSimple({ any: [{ class: 'otp' }, { class: 'reset' }] })).toBeNull()
  expect(toSimple({ not: { class: 'otp' } })).toBeNull()
  expect(toSimple({ all: [{ class: 'otp' }, { any: [] }] })).toBeNull()
})

test('pool IDs have the layout the server checks', () => {
  // The same vector as crates/mailculvert-domain/src/id.rs: 0x0123456789ab7fffbfffffffffffffff.
  const id = newPoolId(0x0123456789ab, new Uint8Array(10).fill(0xff))
  const bits = [...id.slice(4)].reduce((sum, c) => (sum << 5n) | BigInt('0123456789abcdefghjkmnpqrstvwxyz'.indexOf(c)), 0n)
  expect(bits).toBe(0x0123456789ab7fffbfffffffffffffffn)
})

test('removing a pool leaves nothing that points to it', () => {
  const pool = (id: string, members: string[], fallback: string[] = []): Pool => ({ id, name: id, strategy: 'priority', members: members.map((target) => ({ target })), fallback: fallback.map((p) => ({ pool: p, on: ['throttled'] })) })
  const document = { rules: [{ name: 'codes', when: { class: 'otp' as const }, action: { use_pool: 'b' } }], default: { use_pool: 'a' }, pools: [pool('a', ['b', 'acc_1'], ['b']), pool('b', ['acc_2'])], limits: { max_attempts: 5, max_elapsed_seconds: 60, cooldown_seconds: 60 } }
  expect(JSON.stringify(removePool(document, 'b'))).not.toContain('"b"')
  expect(removePool(document, 'a').default).toBe('deny')
})
