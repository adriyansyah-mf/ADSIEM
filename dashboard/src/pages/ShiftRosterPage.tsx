import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { format, parseISO } from 'date-fns'
import { Plus, X } from 'lucide-react'
import { CanvasHeader, CanvasPage, Chip, SectionTitle } from '@/components/canvas/Canvas'
import { useAuthStore } from '@/stores/auth'
import { useSaveRoster, useShifts, WEEKDAYS } from '@/hooks/useShifts'

type Weekly = Record<string, string>   // `${user_id}:${weekday}` -> shift id
interface DateRow { user_id: string; on_date: string; shift_id: string | null }

const OFF = '__off__'

/** Who works which shift each weekday, plus the dates that differ (a swapped
 * shift or a day off). A group with no roster rows is not limited by shift. */
export default function ShiftRosterPage() {
  const canEdit = useAuthStore(state => state.hasRole('admin'))
  const query = useShifts()
  const save = useSaveRoster()
  const [weekly, setWeekly] = useState<Weekly>({})
  const [dates, setDates] = useState<DateRow[]>([])
  const [dirty, setDirty] = useState(false)
  const [draft, setDraft] = useState({ user_id: '', on_date: '', shift: OFF })

  const data = query.data
  useEffect(() => {
    if (data && !dirty) {
      setWeekly(Object.fromEntries(data.weekly.map(w => [`${w.user_id}:${w.weekday}`, w.shift_id])))
      setDates(data.dates)
    }
  }, [data, dirty])

  const shifts = data?.shifts ?? []
  const people = data?.people ?? []
  const nameOf = (id: string) => people.find(p => p.user_id === id)?.username ?? 'Former analyst'
  const shiftName = (id: string | null) => id ? shifts.find(s => s.id === id)?.name ?? 'Removed shift' : 'Day off'
  const onNow = useMemo(() => people.filter(p => p.on_shift && p.current_shift), [people])

  const setCell = (user: string, day: number, value: string) => {
    setDirty(true)
    const next = { ...weekly }
    if (value) next[`${user}:${day}`] = value; else delete next[`${user}:${day}`]
    setWeekly(next)
  }
  const fillWeekdays = (user: string, value: string) => {
    setDirty(true)
    const next = { ...weekly }
    for (let day = 0; day < 5; day++) { if (value) next[`${user}:${day}`] = value; else delete next[`${user}:${day}`] }
    setWeekly(next)
  }
  const addDate = () => {
    if (!draft.user_id || !draft.on_date) return
    setDirty(true)
    setDates([...dates.filter(d => !(d.user_id === draft.user_id && d.on_date === draft.on_date)),
      { user_id: draft.user_id, on_date: draft.on_date, shift_id: draft.shift === OFF ? null : draft.shift }]
      .sort((a, b) => a.on_date.localeCompare(b.on_date)))
    setDraft({ ...draft, on_date: '' })
  }
  const submit = () => save.mutate({
    weekly: Object.entries(weekly).map(([key, shift_id]) => {
      const [user_id, weekday] = key.split(':')
      return { user_id, weekday: Number(weekday), shift_id }
    }),
    dates,
  }, { onSuccess: () => setDirty(false) })

  return <CanvasPage>
    <CanvasHeader title="Shift roster" crumb="Shifts"
      sub="Who works which shift. Once anyone is rostered, new cases only go to analysts on shift." />
    <div className="cv-body">
      {data && <section className="panel" aria-label="On shift now">
        <div className="control-cluster" style={{ gap: 8, flexWrap: 'wrap' }}>
          <strong>On shift now</strong>
          <span className="table-secondary">{format(parseISO(data.now), 'EEE d MMM, HH:mm')} · {data.timezone}</span>
          {!data.roster_active ? <Chip tone="muted">No roster: shifts are not limiting assignment</Chip>
            : onNow.length === 0 ? <Chip tone="warn">Nobody is on shift: new cases stay unassigned</Chip>
            : onNow.map(p => <Chip key={p.user_id} tone="good">{p.username} · {p.current_shift}</Chip>)}
        </div>
      </section>}

      {shifts.length === 0 && data && <section className="panel">
        <p className="table-secondary">Define the shifts first in <Link to="/shifts/hours">Shift hours</Link>.</p>
      </section>}

      {shifts.length > 0 && <section className="panel" aria-label="Weekly roster">
        <SectionTitle>Every week</SectionTitle>
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead><tr><th>Analyst</th>{WEEKDAYS.map(d => <th key={d}>{d}</th>)}{canEdit && <th>Mon–Fri</th>}</tr></thead>
            <tbody>{people.map(p => <tr key={p.user_id}>
              <td>{p.username}{!p.available && <> <Chip tone="muted">away</Chip></>}</td>
              {WEEKDAYS.map((day, index) => <td key={day}>
                <select className="ui-input" aria-label={`${p.username} ${day}`} disabled={!canEdit}
                  value={weekly[`${p.user_id}:${index}`] ?? ''} onChange={event => setCell(p.user_id, index, event.target.value)}>
                  <option value="">—</option>{shifts.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
                </select></td>)}
              {canEdit && <td><select className="ui-input" aria-label={`Fill ${p.username} Monday to Friday`} value=""
                onChange={event => fillWeekdays(p.user_id, event.target.value === OFF ? '' : event.target.value)}>
                <option value="">Fill…</option>{shifts.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
                <option value={OFF}>Clear</option></select></td>}
            </tr>)}</tbody>
          </table>
        </div>
        {people.length === 0 && <p className="table-secondary" style={{ marginTop: 8 }}>No analysts in this group can take cases.</p>}
      </section>}

      {shifts.length > 0 && <section className="panel" aria-label="Date exceptions">
        <SectionTitle>Exceptions on a date</SectionTitle>
        <p className="table-secondary">A date replaces that person's weekly shift: a swapped shift or a day off.</p>
        {dates.length > 0 && <ul className="control-cluster" style={{ flexWrap: 'wrap', gap: 6, listStyle: 'none', padding: 0, margin: '8px 0' }}>
          {dates.map(d => <li key={`${d.user_id}:${d.on_date}`}>
            <Chip tone={d.shift_id ? 'info' : 'warn'}>
              {nameOf(d.user_id)} · {format(parseISO(d.on_date), 'EEE d MMM')} · {shiftName(d.shift_id)}
              {canEdit && <button type="button" className="ui-button ui-button--quiet" aria-label={`Remove ${nameOf(d.user_id)} ${d.on_date}`}
                onClick={() => { setDirty(true); setDates(dates.filter(x => x !== d)) }}><X size={12} /></button>}
            </Chip>
          </li>)}
        </ul>}
        {canEdit && <div className="filter-bar" style={{ alignItems: 'end', gap: 12 }}>
          <label className="field"><span>Analyst</span>
            <select className="ui-input" value={draft.user_id} onChange={event => setDraft({ ...draft, user_id: event.target.value })}>
              <option value="">Choose…</option>{people.map(p => <option key={p.user_id} value={p.user_id}>{p.username}</option>)}</select></label>
          <label className="field"><span>Date</span>
            <input className="ui-input" type="date" value={draft.on_date} onChange={event => setDraft({ ...draft, on_date: event.target.value })} /></label>
          <label className="field"><span>Works</span>
            <select className="ui-input" value={draft.shift} onChange={event => setDraft({ ...draft, shift: event.target.value })}>
              <option value={OFF}>Day off</option>{shifts.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
          <button type="button" className="cv-btn" disabled={!draft.user_id || !draft.on_date} onClick={addDate}><Plus size={14} /> Add</button>
        </div>}
      </section>}

      {canEdit && shifts.length > 0 && <div className="filter-footer" style={{ gap: 12 }}>
        <button type="button" className="cv-btn cv-btn--primary" disabled={!dirty || save.isPending} onClick={submit}>Save roster</button>
        {dirty && <button type="button" className="ui-button ui-button--quiet" onClick={() => setDirty(false)}>Discard changes</button>}
        <span className="table-secondary">An empty roster turns shift limits off.</span>
      </div>}
      {!canEdit && data && <p className="table-secondary">Only an admin can change the roster.</p>}
    </div>
  </CanvasPage>
}
