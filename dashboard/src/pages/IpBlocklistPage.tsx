import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2 } from 'lucide-react'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { emitToast } from '@/hooks/useToast'
import { CanvasHeader, CanvasPage, Chip, Empty } from '@/components/canvas/Canvas'
import { CommunityAlso, CommunityBadge } from '@/components/CommunityBadge'
import { CommunityDismissDialog } from '@/components/CommunityDismissDialog'
import type { CommunityInfo } from '@/lib/community'

interface IpBlock {
  id: string
  cidr: string
  group_id: string
  source: string
  status: string
  reason: string
  alert_id: string | null
  created_at: string | null
  expires_at: string | null
  community?: CommunityInfo | null
}

interface IpBlockList { total: number; mode: 'off' | 'detect' | 'block'; items: IpBlock[] }

const SOURCE_LABEL: Record<string, string> = { manual: 'Manual', soar: 'SOAR', alert: 'Alert', feed: 'Feed', community: 'Community' }
const MODE_LABEL: Record<IpBlockList['mode'], string> = {
  block: 'Block: agents drop traffic to and from these addresses',
  detect: 'Detect: agents only alert on connections',
  off: 'Off: agents ignore this list',
}
const PAGE = 50

function apiError(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : 'Request failed'
}

function expiresAt(days: string): string | undefined {
  const n = Number(days)
  if (!days.trim() || !Number.isInteger(n) || n < 1) return undefined
  return new Date(Date.now() + n * 86400_000).toISOString()
}

export default function IpBlocklistPage() {
  const user = useAuthStore(s => s.user)
  const superadmin = user?.role === 'superadmin'
  const qc = useQueryClient()
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('active')
  const [source, setSource] = useState('')
  const [dismissing, setDismissing] = useState<IpBlock | null>(null)
  const [offset, setOffset] = useState(0)
  const [value, setValue] = useState('')
  const [reason, setReason] = useState('')
  const [days, setDays] = useState('')
  const [group, setGroup] = useState('default')

  const { data, isLoading, isError } = useQuery<IpBlockList>({
    queryKey: ['ip-blocks', q, status, source, offset],
    queryFn: () => api.get('/api/ip-blocks', { params: { q, status, source, limit: PAGE, offset } }).then(r => r.data),
  })
  const refresh = () => qc.invalidateQueries({ queryKey: ['ip-blocks'] })
  const add = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post('/api/ip-blocks', body).then(r => r.data as IpBlock),
    onSuccess: row => {
      emitToast(`${row.cidr} blocked: agents pick it up within a minute`, 'success')
      setValue(''); setReason(''); setDays('')
      refresh()
    },
  })
  const remove = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason?: string }) =>
      api.delete(`/api/ip-blocks/${id}`, reason ? { params: { reason } } : undefined),
    onSuccess: () => { emitToast('Removed from the blocklist', 'success'); setDismissing(null); refresh() },
    onError: e => emitToast(apiError(e), 'error'),
  })

  const submit = () => add.mutate({
    value: value.trim(), reason: reason.trim(), expires_at: expiresAt(days),
    ...(superadmin ? { group_id: group.trim() || 'default' } : {}),
  })

  return (
    <CanvasPage>
      <CanvasHeader title="IP blocklist" sub="IP indicators of compromise your endpoints drop or report in real time. SOAR playbooks add to it with the Block IOC node." />
      <div className="cv-body">

      {data && (
        <div className="cv-card cv-card--accent" style={{ flexDirection: 'row', alignItems: 'center', flexWrap: 'wrap' }}>
          <strong>{superadmin ? 'Default group' : 'Your group'}</strong>
          <Chip tone={data.mode === 'block' ? 'good' : data.mode === 'detect' ? 'yellow' : 'muted'}>{data.mode}</Chip>
          <span className="cv-dim">{MODE_LABEL[data.mode].split(': ')[1]}</span>
          <Link to="/policies" className="cv-small" style={{ marginLeft: 'auto' }}>Change in Policies (IP IoC blocklist)</Link>
        </div>
      )}

      <form onSubmit={e => { e.preventDefault(); if (value.trim()) submit() }}
        className="cv-card" style={{ flexDirection: 'row', flexWrap: 'wrap', alignItems: 'flex-end' }}>
        <label className="cv-stack">
          <span className="cv-muted cv-small">Address or CIDR</span>
          <input value={value} onChange={e => setValue(e.target.value)} placeholder="203.0.113.7 or 2001:db8::/48"
            className={"cv-input w-56 font-mono"} />
        </label>
        <label className="cv-stack flex-1 min-w-48">
          <span className="cv-muted cv-small">Reason</span>
          <input value={reason} onChange={e => setReason(e.target.value)} placeholder="Cobalt Strike C2 from case #42"
            className={"cv-input w-full"} />
        </label>
        <label className="cv-stack">
          <span className="cv-muted cv-small">Expires after (days, empty: never)</span>
          <input type="number" min={1} value={days} onChange={e => setDays(e.target.value)} className={"cv-input w-28"} />
        </label>
        {superadmin && (
          <label className="cv-stack">
            <span className="cv-muted cv-small">Group (* = all groups)</span>
            <input value={group} onChange={e => setGroup(e.target.value)} className={"cv-input w-32"} />
          </label>
        )}
        <button type="submit" disabled={!value.trim() || add.isPending}
          className="cv-btn cv-btn--primary">
          <Plus size={13} /> Block
        </button>
        {add.isError && <p className="cv-t-bad cv-small" style={{ width: '100%', margin: 0 }}>{apiError(add.error)}</p>}
        <p className="cv-muted cv-small" style={{ width: '100%', margin: 0 }}>
          Networks broader than /16 (IPv4) or /48 (IPv6), loopback and link-local space are refused. Agents never block the SIEM server or their gateway.
        </p>
      </form>

      <div className="cv-row">
        <input value={q} onChange={e => { setQ(e.target.value); setOffset(0) }} placeholder="Search addresses"
          className={"cv-input w-56"} />
        <select value={status} onChange={e => { setStatus(e.target.value); setOffset(0) }} className="cv-select">
          <option value="active">Active</option>
          <option value="removed">Removed</option>
          <option value="">All</option>
        </select>
        <select value={source} onChange={e => { setSource(e.target.value); setOffset(0) }} className="cv-select" aria-label="Source">
          <option value="">All sources</option>
          {Object.entries(SOURCE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        {data && <span className="cv-muted cv-small">{data.total} entries</span>}
      </div>

      {isLoading && <Empty>Loading blocklist…</Empty>}
      {isError && <Empty>Could not load the blocklist.</Empty>}
      {data && (
        <div className="cv-tablewrap">
          <table className="cv-table">
            <thead>
              <tr>
                <th>Address</th>
                {superadmin && <th>Group</th>}
                <th>Source</th>
                <th>Reason</th>
                <th>Expires</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.items.length === 0 && (
                <tr><td colSpan={superadmin ? 6 : 5} className="cv-muted" style={{ textAlign: 'center' }}>No entries.</td></tr>
              )}
              {data.items.map(b => {
                const removable = b.status === 'active' && (superadmin || b.group_id !== '*')
                return (
                  <tr key={b.id}>
                    <td className="cv-mono">{b.cidr.endsWith('/32') || b.cidr.endsWith('/128') ? b.cidr.split('/')[0] : b.cidr}</td>
                    {superadmin && <td>{b.group_id === '*' ? 'all groups' : b.group_id}</td>}
                    <td>
                      {b.source === 'community' ? <CommunityBadge info={b.community} /> : <>{SOURCE_LABEL[b.source] ?? b.source} <CommunityAlso info={b.community} /></>}
                      {b.alert_id && <Link to={`/alerts/${b.alert_id}`} style={{ marginLeft: 6 }}>alert</Link>}
                    </td>
                    <td className="cv-muted cv-trunc" title={b.reason}>{b.reason || '-'}</td>
                    <td>{b.expires_at ? new Date(b.expires_at).toLocaleDateString() : 'Never'}</td>
                    <td className="is-num">
                      {removable && (
                        <button onClick={() => b.source === 'community' && superadmin ? setDismissing(b) : remove.mutate({ id: b.id })} disabled={remove.isPending} className="cv-icon-btn cv-icon-btn--danger"
                          title="Remove from the blocklist" aria-label={`Remove ${b.cidr}`}>
                          <Trash2 size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {data && data.total > PAGE && (
        <div className="cv-row cv-small">
          <button className="cv-btn cv-btn--sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
          <span>{offset + 1}-{Math.min(offset + PAGE, data.total)} of {data.total}</span>
          <button className="cv-btn cv-btn--sm" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
        </div>
      )}
      </div>
      {dismissing && (
        <CommunityDismissDialog busy={remove.isPending} onClose={() => setDismissing(null)}
          onConfirm={reason => remove.mutate({ id: dismissing.id, reason })} />
      )}
    </CanvasPage>
  )
}
