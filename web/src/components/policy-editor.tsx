import { useState } from 'react'
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react'
import { NativeSelect } from '@/components/native-select'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { humanize } from '@/lib/format'
import { describeCondition, fallbackOutcomes, fromSimple, newPoolId, removePool, simpleFields, strategies, toSimple, type Pool, type SimpleField } from '@/lib/policy'
import type { Account, PolicyDocument, RuleAction } from '@/lib/types'

const classes = ['otp', 'authentication', 'reset', 'transactional', 'notification', 'marketing']
type Rule = PolicyDocument['rules'][number]
type Shared = { document: PolicyDocument; onChange: (next: PolicyDocument) => void }

function ActionSelect({ value, document, label, onChange }: { value: RuleAction; document: PolicyDocument; label: string; onChange: (action: RuleAction) => void }) {
  return (
    <NativeSelect aria-label={label} value={typeof value === 'string' ? value : value.use_pool} onChange={(e) => onChange(e.target.value === 'deny' || e.target.value === 'capture' ? e.target.value : { use_pool: e.target.value })}>
      {document.pools.map((p) => <option key={p.id} value={p.id}>Send through {p.name}</option>)}
      <option value="deny">Refuse the message</option>
      <option value="capture">Keep it without sending</option>
    </NativeSelect>
  )
}

function RuleEditor({ rule, index, document, onChange }: Shared & { rule: Rule; index: number }) {
  const parts = toSimple(rule.when)
  const update = (next: Partial<Rule>) => onChange({ ...document, rules: document.rules.map((r, i) => (i === index ? { ...r, ...next } : r)) })
  const move = (step: number) => {
    const rules = [...document.rules]
    const [taken] = rules.splice(index, 1)
    if (taken) rules.splice(index + step, 0, taken)
    onChange({ ...document, rules })
  }
  const setPart = (at: number, field: SimpleField, value: string) => update({ when: fromSimple((parts ?? []).map((p, i) => (i === at ? { field, value } : p))) })
  return (
    <li className="space-y-2 border-b py-3 last:border-0">
      <div className="flex gap-1.5">
        <Input aria-label={`Name of rule ${index + 1}`} value={rule.name} maxLength={80} onChange={(e) => update({ name: e.target.value })} className="font-medium" />
        <Button type="button" variant="ghost" size="icon" aria-label={`Move ${rule.name} up`} disabled={index === 0} onClick={() => move(-1)}><ArrowUp aria-hidden /></Button>
        <Button type="button" variant="ghost" size="icon" aria-label={`Move ${rule.name} down`} disabled={index === document.rules.length - 1} onClick={() => move(1)}><ArrowDown aria-hidden /></Button>
        <Button type="button" variant="ghost" size="icon" aria-label={`Delete ${rule.name}`} onClick={() => onChange({ ...document, rules: document.rules.filter((_, i) => i !== index) })}><Trash2 aria-hidden /></Button>
      </div>
      {parts === null ? (
        <p className="text-sm text-muted-foreground">When {describeCondition(rule.when)}. Edit this condition in the document view.</p>
      ) : (
        <>
          {parts.map((part, i) => (
            <div key={i} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] gap-1.5">
              <NativeSelect aria-label="Condition" value={part.field} onChange={(e) => setPart(i, e.target.value as SimpleField, e.target.value === 'class' ? 'otp' : '')}>
                {simpleFields.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
              </NativeSelect>
              {part.field === 'class' ? (
                <NativeSelect aria-label="Value" value={part.value} onChange={(e) => setPart(i, part.field, e.target.value)}>{classes.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</NativeSelect>
              ) : (
                <Input aria-label="Value" value={part.value} type={part.field.endsWith('_above') ? 'number' : 'text'} onChange={(e) => setPart(i, part.field, e.target.value)} />
              )}
              <Button type="button" variant="ghost" size="icon" aria-label="Remove condition" onClick={() => update({ when: fromSimple(parts.filter((_, at) => at !== i)) })}><Trash2 aria-hidden /></Button>
            </div>
          ))}
          {parts.length === 0 && <p className="text-sm text-muted-foreground">Matches every message.</p>}
          <Button type="button" variant="ghost" size="sm" onClick={() => update({ when: fromSimple([...parts, { field: 'class', value: 'otp' }]) })}><Plus aria-hidden /> Add condition</Button>
        </>
      )}
      <ActionSelect label={`Action of ${rule.name}`} value={rule.action} document={document} onChange={(action) => update({ action })} />
    </li>
  )
}

function PoolEditor({ pool, accounts, document, onChange }: Shared & { pool: Pool; accounts: Account[] }) {
  const update = (next: Partial<Pool>) => onChange({ ...document, pools: document.pools.map((p) => (p.id === pool.id ? { ...p, ...next } : p)) })
  const setMember = (target: string, next: Partial<Pool['members'][number]>) => update({ members: pool.members.map((m) => (m.target === target ? { ...m, ...next } : m)) })
  const strategy = strategies.find((s) => s.value === pool.strategy)
  const others = document.pools.filter((p) => p.id !== pool.id)
  const targets = [...accounts.map((a) => ({ id: a.id, name: a.name })), ...others.map((p) => ({ id: p.id, name: `Pool ${p.name}` }))]
  const nameOf = (id: string) => targets.find((t) => t.id === id)?.name ?? id
  const free = targets.filter((t) => !pool.members.some((m) => m.target === t.id))
  const weighted = pool.strategy.startsWith('weighted')
  const fallback = pool.fallback ?? []
  return (
    <section aria-label={`Pool ${pool.name}`} className="space-y-3 border-b py-4 last:border-0">
      <div className="flex gap-1.5">
        <Input aria-label="Pool name" value={pool.name} maxLength={80} onChange={(e) => update({ name: e.target.value })} className="font-medium" />
        <Button type="button" variant="ghost" size="icon" aria-label={`Delete pool ${pool.name}`} onClick={() => onChange(removePool(document, pool.id))}><Trash2 aria-hidden /></Button>
      </div>
      <div>
        <NativeSelect aria-label={`Strategy of ${pool.name}`} value={pool.strategy} onChange={(e) => update({ strategy: e.target.value as Pool['strategy'] })}>
          {strategies.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
        </NativeSelect>
        <p className="mt-1 text-xs text-muted-foreground">{strategy?.hint}</p>
      </div>
      <ul className="space-y-1.5">
        {pool.members.map((member) => (
          <li key={member.target} className="grid grid-cols-[minmax(0,1fr)_5.5rem_auto] items-center gap-1.5 text-sm">
            <span className="truncate">{nameOf(member.target)}</span>
            {weighted ? (
              <Input type="number" min={0} max={65535} aria-label={`Weight of ${nameOf(member.target)}`} value={member.weight ?? 1} onChange={(e) => setMember(member.target, { weight: Number(e.target.value) })} />
            ) : (
              <Input type="number" min={0} max={65535} aria-label={`Priority of ${nameOf(member.target)}`} value={member.priority ?? 0} onChange={(e) => setMember(member.target, { priority: Number(e.target.value) })} />
            )}
            <Button type="button" variant="ghost" size="icon" aria-label={`Remove ${nameOf(member.target)}`} onClick={() => update({ members: pool.members.filter((m) => m.target !== member.target) })}><Trash2 aria-hidden /></Button>
          </li>
        ))}
      </ul>
      <p className="text-xs text-muted-foreground">{weighted ? 'The number is the weight. 0 means only when nothing else can send.' : 'The number is the priority. Lower goes first, and it decides between equals.'}</p>
      {free.length > 0 && (
        <NativeSelect aria-label={`Add to ${pool.name}`} value="" onChange={(e) => update({ members: [...pool.members, { target: e.target.value, priority: pool.members.length, weight: 1 }] })}>
          <option value="" disabled>Add an account or pool</option>
          {free.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
        </NativeSelect>
      )}
      {others.length > 0 && (
        <div className="space-y-2">
          <NativeSelect aria-label={`Fallback of ${pool.name}`} value={fallback[0]?.pool ?? ''} onChange={(e) => update({ fallback: e.target.value ? [{ pool: e.target.value, on: fallback[0]?.on ?? fallbackOutcomes }] : [] })}>
            <option value="">No fallback pool</option>
            {others.map((p) => <option key={p.id} value={p.id}>Then use {p.name}</option>)}
          </NativeSelect>
          {fallback[0] && (
            <fieldset className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
              <legend className="mb-1 text-xs text-muted-foreground">Move to it after</legend>
              {fallbackOutcomes.map((outcome) => (
                <label key={outcome} className="flex items-center gap-1.5">
                  <input type="checkbox" className="accent-primary" checked={fallback[0]?.on.includes(outcome) ?? false}
                    onChange={(e) => update({ fallback: fallback.map((f, i) => (i === 0 ? { ...f, on: e.target.checked ? [...f.on, outcome] : f.on.filter((o) => o !== outcome) } : f)) })} />
                  {humanize(outcome)}
                </label>
              ))}
            </fieldset>
          )}
          {fallback.length > 1 && <p className="text-xs text-muted-foreground">{fallback.length - 1} more fallback pools are set in the document view.</p>}
        </div>
      )}
    </section>
  )
}

function DocumentView({ document, onChange }: Shared) {
  const [text, setText] = useState(() => JSON.stringify(document, null, 2))
  const [problem, setProblem] = useState<string>()
  return (
    <div className="space-y-2">
      <Textarea aria-label="Policy document" aria-invalid={problem !== undefined} spellCheck={false} rows={26} className="font-mono text-xs" value={text}
        onChange={(e) => {
          setText(e.target.value)
          try {
            onChange(JSON.parse(e.target.value) as PolicyDocument)
            setProblem(undefined)
          } catch (error) {
            setProblem(error instanceof Error ? error.message : 'This is not valid JSON.')
          }
        }} />
      {problem && <p role="alert" className="text-sm text-destructive">{problem}. The last valid version is kept.</p>}
    </div>
  )
}

export function PolicyEditor({ document, accounts, onChange }: Shared & { accounts: Account[] }) {
  const [raw, setRaw] = useState(false)
  const limit = (key: keyof PolicyDocument['limits'], label: string, factor: number) => (
    <label className="text-sm">{label}
      <Input type="number" min={key === 'cooldown_seconds' ? 0 : 1} className="mt-1" placeholder="As in the settings" required={key === 'cooldown_seconds'} value={document.limits[key] == null ? '' : document.limits[key] / factor}
        onChange={(e) => onChange({ ...document, limits: { ...document.limits, [key]: e.target.value === '' && key !== 'cooldown_seconds' ? null : Math.round(Number(e.target.value) * factor) } })} />
    </label>
  )
  return (
    <div className="max-w-2xl">
      <div className="mb-3 flex justify-end"><Button type="button" variant="ghost" size="sm" aria-pressed={raw} onClick={() => setRaw(!raw)}>{raw ? 'Form view' : 'Document view'}</Button></div>
      {raw ? <DocumentView document={document} onChange={onChange} /> : (
        <>
          <h2 className="text-sm font-semibold">Rules</h2>
          <p className="text-sm text-muted-foreground">Checked from top to bottom. The first that matches decides.</p>
          <ol>{document.rules.map((rule, i) => <RuleEditor key={i} rule={rule} index={i} document={document} onChange={onChange} />)}</ol>
          <Button type="button" variant="outline" size="sm" className="mt-1" onClick={() => onChange({ ...document, rules: [...document.rules, { name: `Rule ${document.rules.length + 1}`, when: { class: 'otp' }, action: document.default }] })}><Plus aria-hidden /> Add rule</Button>
          <h3 className="mt-4 mb-1.5 text-sm font-medium">All other messages</h3>
          <ActionSelect label="Action for all other messages" value={document.default} document={document} onChange={(action) => onChange({ ...document, default: action })} />
          <h2 className="mt-8 text-sm font-semibold">Pools</h2>
          {document.pools.map((pool) => <PoolEditor key={pool.id} pool={pool} accounts={accounts} document={document} onChange={onChange} />)}
          <Button type="button" variant="outline" size="sm" onClick={() => onChange({ ...document, pools: [...document.pools, { id: newPoolId(), name: `Pool ${document.pools.length + 1}`, strategy: 'priority', members: [], fallback: [] }] })}><Plus aria-hidden /> Add pool</Button>
          <h2 className="mt-8 mb-2 text-sm font-semibold">When to stop trying</h2>
          <div className="grid gap-3 sm:grid-cols-3">
            {limit('max_attempts', 'Failed attempts', 1)}
            {limit('max_elapsed_seconds', 'Hours in total', 3600)}
            {limit('cooldown_seconds', 'Seconds before an account is tried again', 1)}
          </div>
        </>
      )}
    </div>
  )
}
