import { useState } from 'react'
import { Ban, Pencil, Undo2, X } from 'lucide-react'
import { toPill } from '@/lib/discoverState'
import { useSearchFields } from '@/hooks/useSearchFields'
import FilterEditor from './FilterEditor'
import QueryBuilder from './QueryBuilder'
import type { Condition, Group } from './QueryBuilder'

interface Props {
  kind: 'logs' | 'events'
  tree: Group
  onChange: (next: Group) => void
}

export default function FilterPills({ kind, tree, onChange }: Props) {
  const [editing, setEditing] = useState<number | null>(null)
  const { data: fields = [] } = useSearchFields(kind)

  const replace = (i: number, child: Condition | Group) => {
    const children = [...tree.children]
    children[i] = child
    onChange({ ...tree, children })
  }
  const remove = (i: number) => onChange({ ...tree, children: tree.children.filter((_, idx) => idx !== i) })

  if (tree.children.length === 0) return null

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-2">
        {tree.children.map((child, i) => {
          const pill = toPill(child)
          const cond = pill.editable === 'condition' ? (child as Condition) : null
          const off = cond?.disabled === true
          return (
            <span key={i} className={`cv-chip ${off ? 'cv-chip--muted' : ''}`} style={off ? { opacity: 0.6, textDecoration: 'line-through' } : undefined}>
              <span>{pill.label}</span>
              {cond && (
                <button type="button" className="ui-icon-button" title={cond.negate ? 'Remove negation (include matches)' : 'Negate (exclude matches)'}
                  aria-label={`Negate filter ${i + 1}`} onClick={() => replace(i, { ...cond, negate: !cond.negate })}>
                  <Ban size={12} />
                </button>
              )}
              <button type="button" className="ui-icon-button" title="Edit filter" aria-label={`Edit filter ${i + 1}`}
                onClick={() => setEditing(editing === i ? null : i)}>
                <Pencil size={12} />
              </button>
              {cond && (
                <button type="button" className="ui-icon-button" title={off ? 'Enable filter' : 'Disable filter'}
                  aria-label={`${off ? 'Enable' : 'Disable'} filter ${i + 1}`} onClick={() => replace(i, { ...cond, disabled: !off })}>
                  <Undo2 size={12} />
                </button>
              )}
              <button type="button" className="ui-icon-button" title="Remove filter" aria-label={`Remove filter ${i + 1}`}
                onClick={() => { remove(i); setEditing(null) }}>
                <X size={12} />
              </button>
            </span>
          )
        })}
      </div>
      {editing !== null && tree.children[editing] && (() => {
        const child = tree.children[editing]
        if ('children' in child) {
          return (
            <div className="rounded border border-border p-2">
              <QueryBuilder node={child} onChange={g => replace(editing, g)} fields={fields.map(f => f.name)} depth={1} />
              <button type="button" className="cv-btn cv-btn--sm" onClick={() => setEditing(null)}>Done</button>
            </div>
          )
        }
        return (
          <FilterEditor
            key={editing}
            kind={kind}
            initial={child}
            onSave={c => { replace(editing, c); setEditing(null) }}
            onCancel={() => setEditing(null)}
          />
        )
      })()}
    </div>
  )
}
