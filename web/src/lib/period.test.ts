import { expect, test } from 'vitest'
import { fromLocal, latest, toLocal } from './period'

const day = 86_400_000

test('local times survive the way there and back, also around a change of the clocks', () => {
  for (const moment of ['2026-03-29T00:30:00Z', '2026-03-29T01:30:00Z', '2026-07-01T12:00:00Z', '2026-10-25T03:00:00Z']) {
    expect(fromLocal(toLocal(Date.parse(moment), 'Europe/Berlin'), 'Europe/Berlin')).toBe(Date.parse(moment))
  }
})

test('finished days begin and end at local midnight, also when one of them had 23 hours', () => {
  const now = Date.parse('2026-03-31T10:00:00Z')
  expect(latest(7 * day, 'day', 'Europe/Berlin', true, now)).toEqual({ from: '2026-03-23T23:00:00.000Z', to: '2026-03-30T22:00:00.000Z' })
})

test('hours follow zones that are half an hour off, weeks begin on Monday, months on the first', () => {
  const now = Date.parse('2026-12-26T14:10:00Z')
  expect(latest(day, '1h', 'Asia/Kolkata', true, now).to).toBe('2026-12-26T13:30:00.000Z')
  expect(latest(90 * day, 'week', 'UTC', true, now).to).toBe('2026-12-21T00:00:00.000Z')
  expect(latest(365 * day, 'month', 'UTC', true, now).to).toBe('2026-12-01T00:00:00.000Z')
})

test('without that the range ends now, which the server decides', () => {
  expect(latest(day, '1h', 'UTC', false, Date.parse('2026-12-26T14:10:00Z'))).toEqual({ from: '2026-12-25T14:10:00.000Z' })
})
