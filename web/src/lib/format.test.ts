import { expect, test } from 'vitest'
import { formatAge, formatBytes, formatDuration, humanize } from './format'

test('durations keep the unit an operator reads', () => {
  expect(formatDuration(42.4)).toBe('42 ms')
  expect(formatDuration(1500)).toBe('1.5 s')
  expect(formatDuration(125_000)).toBe('2 min 5 s')
  expect(formatDuration(119_900)).toBe('2 min 0 s')
  expect(formatDuration(5_400_000)).toBe('1 h 30 min')
  expect(formatDuration(3 * 86_400_000)).toBe('3 days 0 h')
})

test('sizes switch units at binary boundaries', () => {
  expect(formatBytes(1023)).toBe('1023 B')
  expect(formatBytes(1024)).toBe('1.0 KiB')
  expect(formatBytes(5 * 1024 ** 2)).toBe('5.0 MiB')
  expect(formatBytes(2 * 1024 ** 3)).toBe('2.0 GiB')
})

test('ages point backwards for the past and forwards for schedules', () => {
  const now = Date.parse('2026-01-01T12:00:00Z')
  expect(formatAge('2026-01-01T10:00:00Z', now)).toMatch(/ago/)
  expect(formatAge('2026-01-01T14:00:00Z', now)).toMatch(/in/)
})

test('codes read as words', () => {
  expect(humanize('provider_accepted')).toBe('Provider accepted')
  expect(humanize('otp')).toBe('OTP')
  expect(humanize('restored')).toBe('Restored')
})
