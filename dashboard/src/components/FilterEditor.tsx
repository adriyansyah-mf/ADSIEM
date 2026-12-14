import { useState } from 'react'
import { useSearchFields } from '@/hooks/useSearchFields'
import type { Condition, Operator } from './QueryBuilder'

const OPERATORS: { value: Operator; label: string }[] = [
  { value: 'equals', label: 'is' },
  { value: 'not_equals', label: 'is not' },
  { value: 'one_of', label: 'is one of' },
  { value: 'not_one_of', label: 'is not one of' },
  { value: 'exists', label: 'exists' },
  { value: 'not_exists', label: 'does not exist' },
  { value: 'between', label: 'is between' },
  { value: 'contains', label: 'contains' },
  { value: 'starts_with', label: 'starts with' },
]

const NO_VALUE: Operator[] = ['exists', 'not_exists']
const isList = (op: Operator) => op === 'one_of' || op === 'not_one_of'

interface Props {
  kind: 'logs' | 'events'
  initial: Condition
  onSave: (c: Condition) => void
  onCancel: () => void
}

function toText(value: string | string[]): string {
  return Array.isArray(value) ? value.join(', ') : value
}

export default function FilterEditor({ kind, initial, onSave, onCancel }: Props) {
  const { data: fields = [] } = useSearchFields(kind)
  const [field, setField] = useState(initial.field)
  const [operator, setOperator] = useState<Operator>(initial.operator)
  const [text, setText] = useState(toText(initial.value))
  const [lo, setLo] = useState(() => (Array.isArray(initial.value) ? initial.value[0] ?? '' : initial.value.split(',')[0]?.trim() ?? ''))
  const [hi, setHi] = useState(() => (Array.isArray(initial.value) ? initial.value[1] ?? '' : initial.value.split(',')[1]?.trim() ?? ''))
  const names = fields.some(f => f.name === field) || !field ? fields.map(f => f.name) : [field, ...fields.map(f => f.name)]

  const SINGLE_NO_VALUE = NO_VALUE.includes(operator)
  const listItems = text.split(',').map(v => v.trim()).filter(Boolean)
  const valid = !!field && (SINGLE_NO_VALUE
    || (isList(operator) ? listItems.length > 0
      : operator === 'between' ? lo.trim() !== '' && hi.trim() !== ''
      : text.trim() !== ''))
  const hint = !field ? 'Select a field.'
    : isList(operator) ? 'Enter at least one value.'
    : operator === 'between' ? 'Enter both bounds.' : 'Enter a value.'

  const save = () => {
    if (!valid) return
    let value: string | string[]
    if (NO_VALUE.includes(operator)) value = ''
    else if (isList(operator)) value = listItems
    else if (operator === 'between') value = [lo.trim(), hi.trim()]
    else value = text.trim()
    onSave({ ...initial, field, operator, value })
  }

  return (
    <div className="space-y-2 rounded border border-border p-3" role="dialog" aria-label="Edit filter">
      <select value={field} onChange={e => setField(e.target.value)} aria-label="Filter field" className="cv-select">
        {!field && <option value="">Select field</option>}
        {names.map(n => <option key={n} value={n}>{n}</option>)}
      </select>
      <select value={operator} onChange={e => setOperator(e.target.value as Operator)} aria-label="Filter operator" className="cv-select">
        {OPERATORS.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
        {!OPERATORS.some(o => o.value === operator) && <option value={operator}>{operator}</option>}
      </select>
      {operator === 'between' ? (
        <div className="flex gap-2">
          <input value={lo} onChange={e => setLo(e.target.value)} placeholder="from" aria-label="Range start" className="cv-input" />
          <input value={hi} onChange={e => setHi(e.target.value)} placeholder="to" aria-label="Range end" className="cv-input" />
        </div>
      ) : !NO_VALUE.includes(operator) && (
        <input
          value={text}
          onChange={e => setText(e.target.value)}
          placeholder={isList(operator) ? 'value1, value2, ...' : 'value'}
          aria-label="Filter value"
          className="cv-input"
        />
      )}
      {!valid && <p className="text-xs text-muted-foreground" role="status">{hint}</p>}
      <div className="flex gap-2">
        <button type="button" onClick={save} disabled={!valid} className="cv-btn cv-btn--primary cv-btn--sm">Save</button>
        <button type="button" onClick={onCancel} className="cv-btn cv-btn--sm">Cancel</button>
      </div>
    </div>
  )
}
