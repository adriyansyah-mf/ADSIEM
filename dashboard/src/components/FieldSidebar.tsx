import { useMemo, useState } from 'react'
import { useSearchFields, type SearchField } from '@/hooks/useSearchFields'
import { useFieldSuggestions } from '@/hooks/useFieldSuggestions'
import type { TimeWindow } from '@/hooks/useTelemetryRecords'

interface Props {
  readonly kind: 'logs' | 'events'
  readonly columns: readonly string[]
  readonly onToggleColumn: (field: string) => void
  readonly onFilter: (field: string, value: string, negate: boolean) => void
  readonly onExists: (field: string) => void
  readonly query?: string
  readonly filterTree?: string
  readonly window?: TimeWindow
}

function FieldValues({ kind, field, query, filterTree, window, onFilter }: {
  kind: 'logs' | 'events'; field: string; query?: string; filterTree?: string; window?: TimeWindow
  onFilter: (field: string, value: string, negate: boolean) => void
}) {
  const { data, isLoading, isError } = useFieldSuggestions(kind, field, query, filterTree, window)
  if (isLoading) return <div className="cv-small cv-muted">Loading...</div>
  if (isError) return <div className="cv-small cv-muted">Could not load values</div>
  if (!data?.length) return <div className="cv-small cv-muted">No values in this window</div>
  return (
    <>
      {data.slice(0, 5).map(item => (
        <div key={item.value} className="cv-fieldrow">
          <span className="cv-facet__label" title={item.value}>{item.value}</span>
          <span className="cv-small cv-muted">{item.count}</span>
          <button type="button" aria-label={`Filter ${field} = ${item.value}`} onClick={() => onFilter(field, item.value, false)}>+</button>
          <button type="button" aria-label={`Exclude ${field} = ${item.value}`} onClick={() => onFilter(field, item.value, true)}>-</button>
        </div>
      ))}
    </>
  )
}

export function FieldSidebar({ kind, columns, onToggleColumn, onFilter, onExists, query, filterTree, window }: Props) {
  const { data: fields = [], isLoading, isError } = useSearchFields(kind)
  const [search, setSearch] = useState('')
  const [expanded, setExpanded] = useState<string | null>(null)

  const { selected, available } = useMemo(() => {
    const needle = search.trim().toLowerCase()
    const match = (f: SearchField) => !needle || f.name.toLowerCase().includes(needle)
    const byName = new Map(fields.map(f => [f.name, f]))
    return {
      selected: columns.map(name => byName.get(name) ?? { name, type: '', aggregatable: false }).filter(match),
      available: fields.filter(f => !columns.includes(f.name) && match(f)),
    }
  }, [fields, columns, search])

  const renderField = (f: SearchField, isSelected: boolean) => (
    <li key={f.name} className="cv-fielditem">
      <div className="cv-fieldrow">
        <button type="button" className="cv-facet__label" aria-expanded={expanded === f.name}
          onClick={() => setExpanded(expanded === f.name ? null : f.name)} title={f.type ? `${f.name} (${f.type})` : f.name}>
          {f.name}
        </button>
        <button type="button" aria-label={isSelected ? `Remove column ${f.name}` : `Add column ${f.name}`}
          onClick={() => onToggleColumn(f.name)}>{isSelected ? '-' : '+'}</button>
      </div>
      {expanded === f.name && (
        <div className="cv-fieldvalues">
          <button type="button" className="cv-small" onClick={() => onExists(f.name)}>exists</button>
          {f.aggregatable
            ? <FieldValues key={f.name} kind={kind} field={f.name} query={query} filterTree={filterTree} window={window} onFilter={onFilter} />
            : <div className="cv-small cv-muted">Top values unavailable for this field</div>}
        </div>
      )}
    </li>
  )

  return (
    <aside className="cv-card cv-fieldsidebar" aria-label="Fields">
      <input type="search" placeholder="Search field names" value={search} onChange={e => setSearch(e.target.value)} />
      {isLoading && <div className="cv-small cv-muted">Loading fields...</div>}
      {isError && <div className="cv-small cv-muted">Could not load fields</div>}
      <h3 className="cv-small cv-muted">Selected ({selected.length})</h3>
      <ul>{selected.map(f => renderField(f, true))}</ul>
      <h3 className="cv-small cv-muted">Available ({available.length})</h3>
      <ul>{available.map(f => renderField(f, false))}</ul>
    </aside>
  )
}
