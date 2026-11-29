import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Plus, Trash2 } from 'lucide-react'
import { CanvasHeader, CanvasPage, Chip, SectionTitle } from '@/components/canvas/Canvas'
import { useAuthStore } from '@/stores/auth'
import { useSaveShiftHours, useShifts } from '@/hooks/useShifts'

interface Row { id?: string; name: string; start: string; end: string }

const ZONES = ['Asia/Jakarta', 'Asia/Makassar', 'Asia/Jayapura', 'UTC']
const PRESET: Row[] = [
  { name: 'Day', start: '07:00', end: '15:00' },
  { name: 'Evening', start: '15:00', end: '23:00' },
  { name: 'Night', start: '23:00', end: '07:00' },
]

function hours(row: Row): string {
  const [sh, sm] = row.start.split(':').map(Number)
  const [eh, em] = row.end.split(':').map(Number)
  const minutes = ((eh * 60 + em) - (sh * 60 + sm) + 1440) % 1440
  return minutes === 0 ? '' : `${Math.floor(minutes / 60)}h${minutes % 60 ? ` ${minutes % 60}m` : ''}`
}

/** The group's shifts: a name and the times it starts and ends. An end at or
 * before the start runs past midnight. Times are in the platform's shift timezone. */
export default function ShiftHoursPage() {
  const canEdit = useAuthStore(state => state.hasRole('admin'))
  const query = useShifts()
  const save = useSaveShiftHours()
  const [rows, setRows] = useState<Row[]>([])
  const [zone, setZone] = useState('Asia/Jakarta')
  const [dirty, setDirty] = useState(false)

  useEffect(() => {
    if (query.data && !dirty) {
      setRows(query.data.shifts.map(s => ({ id: s.id, name: s.name, start: s.start, end: s.end })))
      setZone(query.data.timezone)
    }
  }, [query.data, dirty])

  const edit = (index: number, patch: Partial<Row>) => { setDirty(true); setRows(rows.map((r, i) => i === index ? { ...r, ...patch } : r)) }
  const names = rows.map(r => r.name.trim().toLowerCase())
  const problem = rows.some(r => !r.name.trim()) ? 'Every shift needs a name.'
    : new Set(names).size !== names.length ? 'Shift names must be different.'
    : rows.some(r => r.start === r.end) ? 'A shift needs different start and end times.'
    : null
  const removed = (query.data?.shifts ?? []).filter(s => !rows.some(r => r.id === s.id))

  return <CanvasPage>
    <CanvasHeader title="Shift hours" crumb="Shifts" sub="When each shift starts and ends. New cases go to analysts on shift once a roster exists." />
    <div className="cv-body">
      <section className="panel" aria-label="Shift hours">
        <SectionTitle action={canEdit && <button type="button" className="cv-btn cv-btn--sm"
          onClick={() => { setDirty(true); setRows(PRESET) }}>Use 3 × 8 hours</button>}>Shifts</SectionTitle>
        <div className="filter-bar" style={{ alignItems: 'end', gap: 12 }}>
          <label className="field"><span>Timezone</span>
            <input className="ui-input" list="shift-zones" value={zone} disabled={!canEdit}
              onChange={event => { setDirty(true); setZone(event.target.value) }} />
            <datalist id="shift-zones">{ZONES.map(z => <option key={z} value={z} />)}</datalist>
          </label>
        </div>
        {rows.length === 0 && <p className="table-secondary" style={{ marginTop: 8 }}>No shifts yet.{canEdit ? ' Add one, or use 3 × 8 hours.' : ''}</p>}
        <table className="data-table" style={{ marginTop: 8 }}>
          <thead><tr><th>Name</th><th>Starts</th><th>Ends</th><th>Length</th>{canEdit && <th aria-label="Remove" />}</tr></thead>
          <tbody>{rows.map((row, index) => <tr key={row.id ?? `new-${index}`}>
            <td><input className="ui-input" aria-label="Shift name" value={row.name} disabled={!canEdit} maxLength={50}
              onChange={event => edit(index, { name: event.target.value })} /></td>
            <td><input className="ui-input" type="time" aria-label={`${row.name} starts`} value={row.start} disabled={!canEdit}
              onChange={event => edit(index, { start: event.target.value })} /></td>
            <td><input className="ui-input" type="time" aria-label={`${row.name} ends`} value={row.end} disabled={!canEdit}
              onChange={event => edit(index, { end: event.target.value })} /></td>
            <td>{hours(row)} {row.start && row.end && row.end <= row.start && row.start !== row.end && <Chip tone="info">past midnight</Chip>}</td>
            {canEdit && <td><button type="button" className="cv-btn cv-btn--sm" aria-label={`Remove ${row.name}`}
              onClick={() => { setDirty(true); setRows(rows.filter((_, i) => i !== index)) }}><Trash2 size={13} /></button></td>}
          </tr>)}</tbody>
        </table>
        {canEdit && <div className="filter-footer" style={{ gap: 12, flexWrap: 'wrap' }}>
          <button type="button" className="cv-btn" disabled={rows.length >= 12}
            onClick={() => { setDirty(true); setRows([...rows, { name: '', start: '09:00', end: '17:00' }]) }}><Plus size={14} /> Add shift</button>
          <button type="button" className="cv-btn cv-btn--primary" disabled={Boolean(problem) || !dirty || save.isPending}
            onClick={() => save.mutate({ timezone: zone.trim(), shifts: rows.map(r => ({ ...r, name: r.name.trim() })) }, { onSuccess: () => setDirty(false) })}>Save shift hours</button>
          {dirty && <button type="button" className="ui-button ui-button--quiet" onClick={() => setDirty(false)}>Discard changes</button>}
          {problem && <span className="table-secondary" role="alert">{problem}</span>}
          {removed.length > 0 && <span className="table-secondary" role="status">
            Removing {removed.map(r => r.name).join(', ')} also removes it from the roster.</span>}
        </div>}
        {!canEdit && <p className="table-secondary" style={{ marginTop: 8 }}>Only an admin can change shift hours.</p>}
      </section>
      <p className="table-secondary">Next: assign analysts to these shifts in the <Link to="/shifts/roster">roster</Link>.</p>
    </div>
  </CanvasPage>
}
