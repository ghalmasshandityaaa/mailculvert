import { fromLocal, isZone, localZone } from './period'
import type { Money } from './types'

const formatsIn = (timeZone: string) => ({
  timeZone,
  dateTime: new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium', timeZone }),
  clock: new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3, timeZone }),
})
let shown = formatsIn(localZone)
/** The zone of the settings. Until it is known, and when this browser does not know it, that of the browser counts. */
export function showTimesIn(zone: string) {
  if (zone && isZone(zone)) shown = formatsIn(zone)
}

const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto', style: 'short' })

export const formatDateTime = (iso: string) => shown.dateTime.format(new Date(iso))
export const formatClock = (iso: string) => shown.clock.format(new Date(iso))

/** A date from an address bar as the start of that day in the zone of the times shown. A complete time stays as it is. */
export function startOfDay(date: string | undefined, plusDays = 0): string | undefined {
  if (!date || !/^\d{4}-\d\d-\d\d$/.test(date)) return date
  return new Date(fromLocal(Date.parse(`${date}T00:00:00Z`) + plusDays * 86_400_000, shown.timeZone)).toISOString()
}

/** What a `datetime-local` control holds, read in the zone of the times shown. */
export const readLocalTime = (local: string) => new Date(fromLocal(Date.parse(`${local}Z`), shown.timeZone)).toISOString()

export function formatAge(iso: string, now = Date.now()): string {
  const seconds = Math.round((new Date(iso).getTime() - now) / 1000)
  const size = Math.abs(seconds)
  if (size < 60) return relative.format(seconds, 'second')
  if (size < 3600) return relative.format(Math.round(seconds / 60), 'minute')
  if (size < 86_400) return relative.format(Math.round(seconds / 3600), 'hour')
  return relative.format(Math.round(seconds / 86_400), 'day')
}

export function formatDuration(milliseconds: number): string {
  if (milliseconds < 1000) return `${Math.round(milliseconds)} ms`
  if (milliseconds < 60_000) return `${(milliseconds / 1000).toFixed(1)} s`
  const seconds = Math.round(milliseconds / 1000)
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${seconds % 60} s`
  const minutes = Math.round(seconds / 60)
  if (minutes < 2880) return `${Math.floor(minutes / 60)} h ${minutes % 60} min`
  return `${Math.floor(minutes / 1440)} days ${Math.floor((minutes % 1440) / 60)} h`
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`
}

/** Prices of single messages are far below one unit, so small amounts show more digits. */
export function formatMoney({ micros, currency }: Money): string {
  const amount = micros / 1_000_000
  return new Intl.NumberFormat(undefined, { style: 'currency', currency, maximumFractionDigits: Math.abs(amount) < 1 ? 6 : 2 }).format(amount)
}

export const humanize = (code: string) => {
  const text = code.replaceAll('_', ' ').replace(/\b(otp|smtp|rest|tls|id|ip|dns|ses|totp)\b/g, (word) => word.toUpperCase())
  return text.charAt(0).toUpperCase() + text.slice(1)
}
