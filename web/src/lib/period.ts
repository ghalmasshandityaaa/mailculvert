const minute = 60_000
const hour = 60 * minute
const day = 24 * hour

export const periods = [
  { value: '1h', label: 'Last hour', length: hour },
  { value: '24h', label: 'Last 24 hours', length: day },
  { value: '7d', label: 'Last 7 days', length: 7 * day },
  { value: '30d', label: 'Last 30 days', length: 30 * day },
  { value: '90d', label: 'Last 90 days', length: 90 * day },
  { value: '365d', label: 'Last 365 days', length: 365 * day },
]
export const findPeriod = (value = '24h') => periods.find((p) => p.value === value) ?? periods[1]!

/** The parameters of a view in the address. */
export type Search = Record<string, string | undefined>
export const lengthOf = ({ from, to, period }: Search) => (from && to ? Date.parse(to) - Date.parse(from) || 0 : findPeriod(period).length)

export const steps = [
  { value: '5m', label: '5 minutes', length: 5 * minute },
  { value: '15m', label: '15 minutes', length: 15 * minute },
  { value: '1h', label: 'hour', length: hour },
  { value: '6h', label: '6 hours', length: 6 * hour },
  { value: 'day', label: 'day', length: day },
  { value: 'week', label: 'week', length: 7 * day },
  { value: 'month', label: 'month', length: 30 * day },
]
/** Steps that give a readable number of points. The server refuses more than 1500. */
export const stepsFor = (length: number) => steps.filter((s) => s.length <= length && length / s.length <= 750)
export const usualStep = (length: number) => (length <= hour ? '5m' : length <= 2 * day ? '1h' : length <= 90 * day ? 'day' : 'week')

export const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone
export function isZone(zone: string): boolean {
  try {
    new Intl.DateTimeFormat('en', { timeZone: zone })
    return true
  } catch {
    return false
  }
}

/** What clocks in the zone show at this moment, written as if it were UTC. Swedish dates are ISO dates. */
export function toLocal(moment: number, zone: string): number {
  const text = new Intl.DateTimeFormat('sv-SE', { timeZone: zone, dateStyle: 'short', timeStyle: 'medium' }).format(moment)
  return Date.parse(`${text.replace(' ', 'T')}Z`)
}

export function fromLocal(local: number, zone: string): number {
  const guess = local - (toLocal(local, zone) - local)
  return local - (toLocal(guess, zone) - guess)
}

/** The start of the step that is going on. As on the server, hours count from midnight and weeks from Monday. */
function stepStart(local: number, step: string): number {
  const midnight = Math.floor(local / day) * day
  const date = new Date(midnight)
  if (step === 'week') return midnight - ((date.getUTCDay() + 6) % 7) * day
  if (step === 'month') return Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), 1)
  const length = steps.find((s) => s.value === step)?.length ?? day
  return midnight + Math.floor((local - midnight) / length) * length
}

/** The latest time of this length: until now, or until the end of the last step that is over. */
export function latest(length: number, step: string, zone: string, finished: boolean, now = Date.now()): { from: string; to?: string } {
  if (!finished) return { from: new Date(now - length).toISOString() }
  const end = stepStart(toLocal(now, zone), step)
  return { from: new Date(fromLocal(end - length, zone)).toISOString(), to: new Date(fromLocal(end, zone)).toISOString() }
}

export function untilThisHour(length: number) {
  const to = Math.floor(Date.now() / hour) * hour
  return { from: new Date(to - length).toISOString(), to: new Date(to).toISOString() }
}

export const formatIn = (iso: string, options: Intl.DateTimeFormatOptions, timeZone: string) => new Intl.DateTimeFormat(undefined, { ...options, timeZone }).format(new Date(iso))
