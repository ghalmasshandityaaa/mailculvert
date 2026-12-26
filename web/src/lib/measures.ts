import { formatDuration, humanize } from './format'

export type Dimension = 'class' | 'ingress' | 'provider' | 'account' | 'outcome'
type Entry = { value: string; label: string; hint: string; by: Dimension[] }

// What a measure can be told apart by, as in the catalogue of the server. It refuses the rest.
const received: Dimension[] = ['class', 'ingress']
const sent: Dimension[] = [...received, 'provider', 'account']
const tried: Dimension[] = [...sent, 'outcome']

const reports = 'Only accounts that report deliveries can add to it.'
const speed = (code: string, name: string, hint: string, by: Dimension[]): Entry[] => [
  { value: `${code}_p50`, label: `${name}, typical`, hint: `${hint} Half took no longer than this.`, by },
  { value: `${code}_p95`, label: `${name}, slowest 5%`, hint: `${hint} 95 of 100 took no longer than this.`, by },
]

export const measureGroups: { name: string; measures: Entry[] }[] = [
  { name: 'Volume', measures: [
    { value: 'accepted_messages', label: 'Accepted messages', hint: 'Messages that the gateway took and stored.', by: received },
    { value: 'accepted_messages_per_minute', label: 'Accepted messages per minute', hint: 'The mean over the time for which there are numbers.', by: received },
    { value: 'accepted_recipients', label: 'Accepted recipients', hint: 'Recipients of accepted messages, suppressed ones included.', by: received },
    { value: 'attempts', label: 'Attempts', hint: 'Each time a message was offered to a sending account.', by: tried },
    { value: 'retries', label: 'Retries', hint: 'Attempts that tried recipients again.', by: tried },
    { value: 'fallbacks', label: 'Moves to another account', hint: 'Retries that went to another sending account.', by: tried },
  ] },
  { name: 'Delivery', measures: [
    { value: 'provider_accepted', label: 'Accepted by a provider', hint: 'Recipients that a provider took over. This is not delivery.', by: sent },
    { value: 'delivered', label: 'Delivered', hint: `Recipients whose delivery the provider confirmed. ${reports}`, by: sent },
    { value: 'delivery_rate', label: 'Delivery rate', hint: 'Delivered recipients out of those that a provider accepted. Recent hours still rise, because reports arrive later.', by: sent },
    { value: 'attempt_success_rate', label: 'Successful attempts', hint: 'Attempts that a provider accepted at least in part, out of all attempts.', by: sent },
  ] },
  { name: 'Quality', measures: [
    { value: 'bounces', label: 'Bounces', hint: `Recipients that a provider reported as bounced. ${reports}`, by: sent },
    { value: 'bounce_rate', label: 'Bounce rate', hint: 'Bounced recipients out of those that a provider accepted.', by: sent },
    { value: 'complaints', label: 'Spam complaints', hint: `Recipients who marked the message as spam. ${reports}`, by: sent },
    { value: 'complaint_rate', label: 'Complaint rate', hint: 'Recipients who complained, out of those who got the message.', by: sent },
    { value: 'throttle_rate', label: 'Throttled attempts', hint: 'Attempts that a provider put off because of too much mail, out of all attempts.', by: sent },
    { value: 'unknown_recipients', label: 'Unknown outcomes', hint: 'Recipients for whom it was not known whether the provider had the message. They stay counted after somebody decided.', by: sent },
    { value: 'availability', label: 'Availability', hint: 'Attempts that the provider answered, out of all attempts. A refusal is an answer.', by: sent },
  ] },
  { name: 'Speed', measures: [
    ...speed('queue_wait', 'Wait in the queue', 'From the time a message is due until its attempt starts.', tried),
    ...speed('attempt_latency', 'Length of an attempt', 'From the start of an attempt to its end.', tried),
    ...speed('handover_time', 'Time to the provider', 'From acceptance, or the requested send time, until a provider accepted it.', sent),
    ...speed('delivery_time', 'Time to delivery', 'From acceptance, or the requested send time, until the delivery that the provider reports.', sent),
  ] },
]
const all = measureGroups.flatMap((group) => group.measures)

/** An address can name any measure of the server, also one that the menu does not offer. */
export const findMeasure = (value = 'accepted_messages'): Entry => all.find((m) => m.value === value) ?? { value, label: humanize(value), hint: '', by: tried }

const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 2 })
export function formatMetric(value: number, unit: string): string {
  if (unit === 'ratio') return percent.format(value)
  if (unit === 'milliseconds') return formatDuration(value)
  return value.toLocaleString(undefined, { maximumFractionDigits: 2 })
}
export const unitName = (unit: string) => (unit === 'ratio' || unit === 'milliseconds' ? '' : unit.replaceAll('_', ' '))
export const isCount = (unit: string) => unit === 'messages' || unit === 'recipients' || unit === 'attempts'

const notes: Record<string, string> = {
  partial: 'Incomplete: a part of this time is not counted yet or not kept',
  gap: 'Some events of this time were lost',
  missing: 'There are no numbers for this time',
  too_few: 'Too few samples',
}
export const describeNote = (note: string) => notes[note] ?? humanize(note)

export function formatChange(change: number): string {
  if (change === 0) return 'No change'
  return `${percent.format(Math.abs(change))} ${change > 0 ? 'higher' : 'lower'}`
}
