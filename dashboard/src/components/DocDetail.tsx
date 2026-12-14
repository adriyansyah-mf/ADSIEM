import { useMemo, useState } from 'react'
import { flatten } from '@/lib/discoverState'
import { formatValue, type DocRow } from '@/components/DocTable'

interface Props {
  readonly row: DocRow
  readonly cols: readonly string[]
  readonly onToggleColumn: (field: string) => void
  readonly onFilter: (field: string, value: string, negate: boolean) => void
}

export function DocDetail({ row, cols, onToggleColumn, onFilter }: Props) {
  const [tab, setTab] = useState<'table' | 'json'>('table')
  const entries = useMemo(() => {
    const top = flatten(Object.fromEntries(Object.entries(row).filter(([k]) => k !== 'decoded_fields')))
      .map(([path, value]) => [`top:${path}`, path, value] as const)
    const decoded = flatten(row.decoded_fields ?? {})
      .map(([path, value]) => [`decoded:${path}`, path, value] as const)
    return [...top, ...decoded]
  }, [row])

  return (
    <div className="cv-card">
      <div role="tablist" aria-label="Document view">
        <button type="button" role="tab" aria-selected={tab === 'table'} className={`cv-btn cv-btn--sm${tab === 'table' ? ' cv-btn--on' : ''}`} onClick={() => setTab('table')}>Table</button>
        <button type="button" role="tab" aria-selected={tab === 'json'} className={`cv-btn cv-btn--sm${tab === 'json' ? ' cv-btn--on' : ''}`} onClick={() => setTab('json')}>JSON</button>
      </div>
      {tab === 'json'
        ? <pre className="evidence-content">{JSON.stringify(row, null, 2)}</pre>
        : (
          <table className="cv-table">
            <tbody>
              {entries.map(([rowKey, path, value]) => {
                const text = formatValue(value)
                const isCol = cols.includes(path)
                return (
                  <tr key={rowKey}>
                    <th scope="row">{path}</th>
                    <td className={text ? undefined : 'cv-muted'}>{text}</td>
                    <td>
                      <button type="button" title={`Filter for ${path} = ${text}`} aria-label={`Filter ${path} = ${text}`}
                        onClick={() => onFilter(path, text, false)}>⊕</button>
                      <button type="button" title={`Filter out ${path} = ${text}`} aria-label={`Exclude ${path} = ${text}`}
                        onClick={() => onFilter(path, text, true)}>⊖</button>
                      <button type="button" title={isCol ? `Remove column ${path}` : `Add column ${path}`}
                        aria-label={isCol ? `Remove column ${path}` : `Add column ${path}`}
                        onClick={() => onToggleColumn(path)}>{isCol ? 'Remove column' : 'Add column'}</button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
    </div>
  )
}
