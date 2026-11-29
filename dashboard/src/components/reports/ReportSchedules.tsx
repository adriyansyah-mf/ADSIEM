import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { format, formatDistanceToNowStrict } from 'date-fns'
import { api } from '@/api/client'
import { apiError } from '@/components/reports/types'
import { Chip, Empty } from '@/components/canvas/Canvas'
import { useAuthStore } from '@/stores/auth'

interface Schedule {
  id: string
  name: string
  cadence: 'daily' | 'weekly' | 'monthly'
  weekday: number
  day_of_month: number
  hour: number
  tz: string
  language: string
  use_ai: boolean
  is_enabled: boolean
  description: string
  next_run_at: string | null
  last_run_at: string | null
  last_report_id: string | null
  last_error: string | null
  created_by_name: string | null
}

const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
const KEY = ['report-schedules']

function browserZone() {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' } catch { return 'UTC' }
}

/** Period summaries generated on a timetable. Each run covers the period that
 * just ended and is kept in the report history with its PDF. */
export default function ReportSchedules() {
  const qc = useQueryClient()
  const canEdit = useAuthStore(state => state.hasRole('analyst'))
  const list = useQuery<Schedule[]>({ queryKey: KEY, queryFn: () => api.get('/api/reports/schedules').then(r => r.data), refetchInterval: 60_000 })
  const [form, setForm] = useState({ name: 'Weekly security summary', cadence: 'weekly' as Schedule['cadence'], weekday: 0, day_of_month: 1, hour: 7,
    tz: browserZone(), language: 'English', use_ai: true })
  const [error, setError] = useState('')
  const refresh = () => { void qc.invalidateQueries({ queryKey: KEY }); void qc.invalidateQueries({ queryKey: ['report-history'] }) }
  const create = useMutation({
    mutationFn: () => api.post('/api/reports/schedules', form),
    onSuccess: () => { setError(''); refresh() },
    onError: e => setError(apiError(e, 'Could not save the schedule.')),
  })
  const patch = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<Schedule> }) => api.patch(`/api/reports/schedules/${id}`, data),
    onSuccess: refresh,
    onError: e => setError(apiError(e, 'Could not update the schedule.')),
  })
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/api/reports/schedules/${id}`),
    onSuccess: refresh,
  })
  const runNow = useMutation({
    mutationFn: (id: string) => api.post(`/api/reports/schedules/${id}/run`),
    onSuccess: refresh,
    onError: e => { setError(apiError(e, 'The report could not be generated.')); refresh() },
  })
  const set = <K extends keyof typeof form>(key: K, value: (typeof form)[K]) => setForm(current => ({ ...current, [key]: value }))
  const schedules = list.data ?? []

  return (
    <div className="cv-stack" style={{ gap: 16, maxWidth: 1100 }}>
      <p className="cv-muted cv-small" style={{ margin: 0 }}>
        A schedule generates the period summary for the period that just ended: yesterday, the last 7 days, or last month.
        Each run is added to <Link to="/reports?tab=periodic">the report history</Link> with its PDF. Email delivery is not available yet.
      </p>

      {canEdit && (
        <form className="cv-card cv-row" style={{ flexWrap: 'wrap', alignItems: 'flex-end', gap: 10 }} onSubmit={event => { event.preventDefault(); create.mutate() }}>
          <input className="cv-input" aria-label="Schedule name" style={{ flex: '2 1 220px' }} maxLength={120} required value={form.name}
            onChange={event => set('name', event.target.value)} />
          <select className="cv-select" aria-label="Cadence" value={form.cadence} onChange={event => set('cadence', event.target.value as Schedule['cadence'])}>
            <option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option>
          </select>
          {form.cadence === 'weekly' && (
            <select className="cv-select" aria-label="Weekday" value={form.weekday} onChange={event => set('weekday', Number(event.target.value))}>
              {WEEKDAYS.map((day, index) => <option key={day} value={index}>{day}</option>)}
            </select>
          )}
          {form.cadence === 'monthly' && (
            <select className="cv-select" aria-label="Day of month" value={form.day_of_month} onChange={event => set('day_of_month', Number(event.target.value))}>
              {Array.from({ length: 28 }, (_, i) => i + 1).map(day => <option key={day} value={day}>Day {day}</option>)}
            </select>
          )}
          <select className="cv-select" aria-label="Hour" value={form.hour} onChange={event => set('hour', Number(event.target.value))}>
            {Array.from({ length: 24 }, (_, hour) => <option key={hour} value={hour}>{String(hour).padStart(2, '0')}:00</option>)}
          </select>
          <input className="cv-input cv-mono" aria-label="Time zone" style={{ flex: '1 1 150px' }} value={form.tz} onChange={event => set('tz', event.target.value)} />
          <select className="cv-select" aria-label="Language" value={form.language} onChange={event => set('language', event.target.value)}>
            <option value="English">English</option><option value="id">Bahasa Indonesia</option>
          </select>
          <label className="cv-row cv-small" style={{ gap: 6 }}>
            <input type="checkbox" checked={form.use_ai} onChange={event => set('use_ai', event.target.checked)} /> AI summary
          </label>
          <button type="submit" className="cv-btn cv-btn--primary" disabled={create.isPending}>{create.isPending ? 'Saving…' : 'Add schedule'}</button>
        </form>
      )}
      {error && <p role="alert" className="cv-t-bad cv-small" style={{ margin: 0 }}>{error}</p>}

      <div className="cv-tablewrap">
        <table className="cv-table" style={{ minWidth: 820 }}>
          <thead><tr><th>Schedule</th><th>Status</th><th>Next run</th><th>Last run</th><th aria-label="Actions" /></tr></thead>
          <tbody>
            {schedules.map(schedule => (
              <tr key={schedule.id}>
                <td>
                  <div className="cv-stack">
                    <strong>{schedule.name}</strong>
                    <span className="cv-muted cv-small">{schedule.description} · {schedule.tz} · {schedule.language === 'id' ? 'Bahasa Indonesia' : 'English'}{schedule.use_ai ? ' · AI summary' : ''}</span>
                  </div>
                </td>
                <td>{schedule.is_enabled ? <Chip tone="good">ON</Chip> : <Chip>PAUSED</Chip>}</td>
                <td className="cv-small cv-mono">{schedule.next_run_at ? format(new Date(schedule.next_run_at), 'dd MMM yyyy HH:mm') : '—'}</td>
                <td className="cv-small">
                  {schedule.last_run_at ? <>
                    <span className="cv-mono">{formatDistanceToNowStrict(new Date(schedule.last_run_at))} ago</span>
                    {schedule.last_error ? <span className="cv-t-bad" title={schedule.last_error}> · failed</span> : schedule.last_report_id ? <span className="cv-t-good"> · in history</span> : null}
                  </> : <span className="cv-dim">never</span>}
                </td>
                <td style={{ whiteSpace: 'nowrap' }}>
                  {canEdit && <>
                    <button type="button" className="cv-btn cv-btn--sm" disabled={runNow.isPending} onClick={() => runNow.mutate(schedule.id)}>
                      {runNow.isPending && runNow.variables === schedule.id ? 'Generating…' : 'Run now'}
                    </button>{' '}
                    <button type="button" className="cv-btn cv-btn--sm" disabled={patch.isPending}
                      onClick={() => patch.mutate({ id: schedule.id, data: { is_enabled: !schedule.is_enabled } })}>{schedule.is_enabled ? 'Pause' : 'Resume'}</button>{' '}
                    <button type="button" className="cv-btn cv-btn--sm cv-btn--danger" disabled={remove.isPending}
                      onClick={() => { if (window.confirm(`Delete the schedule “${schedule.name}”? Reports it made stay in the history.`)) remove.mutate(schedule.id) }}>Delete</button>
                  </>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.isPending && <Empty>Loading schedules…</Empty>}
        {list.isError && <Empty>Could not load schedules.</Empty>}
        {!list.isPending && !list.isError && schedules.length === 0 && <Empty>No schedules yet.</Empty>}
      </div>
    </div>
  )
}
