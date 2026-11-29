import { useState } from 'react'
import { Link } from 'react-router-dom'
import { format, formatDistanceToNowStrict } from 'date-fns'
import { IOC_TYPES } from '@/components/HuntSchedules'
import { useUnwatch, useWatch, useWatchlist } from '@/hooks/useHunts'
import { huntError } from '@/hooks/useHuntSchedules'
import { Chip, Empty, KpiStrip } from '@/components/canvas/Canvas'
import type { EntityWatch } from '@/types'

const TYPE_LABEL: Record<EntityWatch['entity_type'], string> = { ip: 'IP', hostname: 'Host', user: 'User', hash: 'Hash' }

function alertsLink(entry: EntityWatch) {
  return entry.entity_type === 'ip' ? `/alerts?q=${encodeURIComponent(`source_ip:${entry.value}`)}`
    : `/alerts?q=${encodeURIComponent(`hostname:${entry.value}`)}`
}

/** Entities an analyst keeps an eye on. IPs and hosts show how often they
 * appeared in alerts over the last 7 days; users and hashes are a reminder. */
export default function WatchlistView({ canEdit, onHunt, hunting }: {
  readonly canEdit: boolean
  readonly onHunt: (type: string, value: string) => void
  readonly hunting: boolean
}) {
  const query = useWatchlist()
  const watch = useWatch()
  const unwatch = useUnwatch()
  const [type, setType] = useState('ip')
  const [value, setValue] = useState('')
  const [reason, setReason] = useState('')
  const [expires, setExpires] = useState('30')
  const [error, setError] = useState('')
  const entries = query.data ?? []
  const active = entries.filter(entry => (entry.alert_count ?? 0) > 0)

  const add = () => {
    setError('')
    watch.mutate({ entity_type: type, value: value.trim(), reason: reason.trim() || undefined, expires_days: expires ? Number(expires) : undefined }, {
      onSuccess: () => { setValue(''); setReason('') },
      onError: e => setError(huntError(e)),
    })
  }

  return <>
    <KpiStrip items={[
      { label: 'Watched entities', value: entries.length.toLocaleString('en-US') },
      { label: 'Seen in alerts · 7 d', value: active.length.toLocaleString('en-US'), tone: active.length ? 'warn' : undefined },
      { label: 'Alerts on watched entities · 7 d', value: active.reduce((sum, entry) => sum + (entry.alert_count ?? 0), 0).toLocaleString('en-US') },
    ]} />

    {canEdit && (
      <form className="cv-card cv-row" style={{ flexWrap: 'wrap', alignItems: 'flex-end' }} onSubmit={event => {
        event.preventDefault()
        if (!value.trim()) { setError('Enter a value to watch.'); return }
        add()
      }}>
        <select className="cv-select" aria-label="Entity type" value={type} onChange={event => setType(event.target.value)}>
          {IOC_TYPES.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
        </select>
        <input className="cv-input cv-mono" aria-label="Entity value" style={{ flex: '1 1 200px' }} value={value}
          onChange={event => setValue(event.target.value)} placeholder="203.0.113.9" />
        <input className="cv-input" aria-label="Reason" style={{ flex: '2 1 240px' }} maxLength={1000} value={reason}
          onChange={event => setReason(event.target.value)} placeholder="Why watch it (optional)" />
        <select className="cv-select" aria-label="Expires" value={expires} onChange={event => setExpires(event.target.value)}>
          <option value="7">7 days</option><option value="30">30 days</option><option value="90">90 days</option><option value="">No expiry</option>
        </select>
        <button type="submit" className="cv-btn cv-btn--primary" disabled={watch.isPending}>{watch.isPending ? 'Adding…' : 'Watch'}</button>
        {error && <p role="alert" className="cv-t-bad cv-small" style={{ margin: 0, flexBasis: '100%' }}>{error}</p>}
      </form>
    )}

    <div className="cv-tablewrap">
      <table className="cv-table" style={{ minWidth: 760 }}>
        <thead><tr><th>Entity</th><th>Reason</th><th>Alerts · 7 d</th><th>Last seen</th><th>Added</th><th>Expires</th><th aria-label="Actions" /></tr></thead>
        <tbody>
          {entries.map(entry => (
            <tr key={entry.id}>
              <td style={{ overflowWrap: 'anywhere' }}><span className="cv-muted">{TYPE_LABEL[entry.entity_type]}:</span> <span className="cv-mono">{entry.value}</span></td>
              <td style={{ overflowWrap: 'anywhere' }}>
                {entry.reason ?? <span className="cv-dim">—</span>}
                {entry.hunt_id && <> · <Link to={`/hunts?hunt=${entry.hunt_id}`}>hunt</Link></>}
              </td>
              <td>
                {entry.alert_count == null ? <span className="cv-dim" title="Alerts only carry source IPs and hostnames">n/a</span>
                  : entry.alert_count > 0 ? <Link to={alertsLink(entry)}><Chip tone="warn">{entry.alert_count}</Chip></Link>
                  : <span className="cv-muted">0</span>}
              </td>
              <td className="cv-mono cv-small">{entry.last_seen ? `${formatDistanceToNowStrict(new Date(entry.last_seen))} ago` : '—'}</td>
              <td className="cv-small">{entry.created_by_name ?? '—'} · <span className="cv-mono">{format(new Date(entry.created_at), 'dd MMM')}</span></td>
              <td className="cv-mono cv-small">{entry.expires_at ? format(new Date(entry.expires_at), 'dd MMM yyyy') : 'never'}</td>
              <td style={{ whiteSpace: 'nowrap' }}>
                {canEdit && <>
                  <button type="button" className="cv-btn cv-btn--sm" disabled={hunting} onClick={() => onHunt(entry.entity_type, entry.value)}>Hunt</button>{' '}
                  <button type="button" className="cv-btn cv-btn--sm" disabled={unwatch.isPending} onClick={() => unwatch.mutate(entry.id)}>Remove</button>
                </>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {query.isPending && <Empty>Loading watchlist…</Empty>}
      {query.isError && <Empty>Could not load the watchlist.</Empty>}
      {!query.isPending && !query.isError && !entries.length && <Empty>Nothing watched yet. Add an entity above, or use “Watch indicator” on a hunt.</Empty>}
    </div>
  </>
}
