import type { TelemetryRecord } from '@/components/TelemetryDetails'

export type DocRow = TelemetryRecord & { decoded_fields?: Record<string, unknown> | null }

export function rowTime(row: DocRow): string {
  return 'received_at' in row ? row.received_at : row.created_at
}

export function lookupField(row: DocRow, path: string): unknown {
  const top = (row as unknown as Record<string, unknown>)[path]
  if (top !== undefined && top !== null) return top
  let cur: unknown = row.decoded_fields
  if (cur && typeof cur === 'object' && path in (cur as Record<string, unknown>)) return (cur as Record<string, unknown>)[path]
  for (const part of path.split('.')) {
    if (cur === null || typeof cur !== 'object') return undefined
    cur = (cur as Record<string, unknown>)[part]
  }
  return cur
}

export function formatValue(value: unknown): string {
  if (value === undefined || value === null) return ''
  return typeof value === 'object' ? JSON.stringify(value) : String(value)
}

interface Props {
  readonly rows: readonly DocRow[]
  readonly cols: readonly string[]
  readonly onToggleColumn: (field: string) => void
  readonly onMoveColumn: (field: string, direction: 'left' | 'right') => void
  readonly onFilter: (field: string, value: string, negate: boolean) => void
  readonly onSelect?: (row: DocRow) => void
  /** Optional display override for a cell (e.g. agent_id → hostname). The raw value is still used for filtering. */
  readonly resolveCell?: (field: string, value: unknown) => string | undefined
}

export function DocTable({ rows, cols, onToggleColumn, onMoveColumn, onFilter, onSelect, resolveCell }: Props) {
  return (
    <div className="cv-tablewrap">
      <table className="cv-table">
        <thead>
          <tr>
            <th scope="col">Time</th>
            {cols.map((col, i) => (
              <th key={col} scope="col">
                <span title={col}>{col}</span>{' '}
                <button type="button" title={`Move ${col} left`} aria-label={`Move column ${col} left`}
                  disabled={i === 0} onClick={() => onMoveColumn(col, 'left')}>&lt;</button>
                <button type="button" title={`Move ${col} right`} aria-label={`Move column ${col} right`}
                  disabled={i === cols.length - 1} onClick={() => onMoveColumn(col, 'right')}>&gt;</button>
                <button type="button" title={`Remove column ${col}`} aria-label={`Remove column ${col}`}
                  onClick={() => onToggleColumn(col)}>-</button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(row => (
            <tr key={row.id} onClick={onSelect ? () => onSelect(row) : undefined}>
              <td><time dateTime={rowTime(row)}>{rowTime(row)}</time></td>
              {cols.map(col => {
                const raw = lookupField(row, col)
                const text = formatValue(raw)
                const display = resolveCell?.(col, raw) ?? text
                return (
                  <td key={col} className={text ? undefined : 'cv-muted'}>
                    {display}
                    {text && (
                      <>
                        {' '}
                        <button type="button" title={`Filter for ${col} = ${text}`} aria-label={`Filter ${col} = ${text}`}
                          onClick={e => { e.stopPropagation(); onFilter(col, text, false) }}>⊕</button>
                        <button type="button" title={`Filter out ${col} = ${text}`} aria-label={`Exclude ${col} = ${text}`}
                          onClick={e => { e.stopPropagation(); onFilter(col, text, true) }}>⊖</button>
                      </>
                    )}
                  </td>
                )
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
