import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2 } from 'lucide-react'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { emitToast } from '@/hooks/useToast'
import { CanvasHeader, CanvasPage, Chip, Empty } from '@/components/canvas/Canvas'

interface WhitelistEntry {
  id: string
  ioc_type: 'ip' | 'cidr' | 'domain' | 'sha256'
  value: string
  mode: 'protect' | 'silence'
  reason: string
  group_id: string
  expires_at: string | null
  hit_count: number
  last_hit_at: string | null
}

const TYPES: { value: string; label: string; placeholder: string }[] = [
  { value: 'ip', label: 'IP address', placeholder: '103.204.15.5' },
  { value: 'cidr', label: 'CIDR network', placeholder: '103.204.15.0/24' },
  { value: 'domain', label: 'Domain (and subdomains)', placeholder: 'example.com' },
  { value: 'sha256', label: 'SHA-256', placeholder: '64 hexadecimal characters' },
]

function apiError(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : 'Request failed'
}

export default function IocWhitelistPage() {
  const user = useAuthStore(s => s.user)
  const superadmin = user?.role === 'superadmin'
  const qc = useQueryClient()
  const [type, setType] = useState('ip')
  const [value, setValue] = useState('')
  const [mode, setMode] = useState<'protect' | 'silence'>('protect')
  const [reason, setReason] = useState('')
  const [days, setDays] = useState('')
  const [group, setGroup] = useState('')

  const { data, isLoading, isError } = useQuery<WhitelistEntry[]>({
    queryKey: ['ioc-whitelist'],
    queryFn: () => api.get('/api/ioc-whitelist').then(r => r.data),
  })
  const refresh = () => qc.invalidateQueries({ queryKey: ['ioc-whitelist'] })
  const add = useMutation({
    mutationFn: () => {
      const n = Number(days)
      return api.post('/api/ioc-whitelist', {
        ioc_type: type, value: value.trim(), mode, reason: reason.trim(),
        expires_in_days: days.trim() && Number.isInteger(n) && n >= 1 ? n : null,
        ...(superadmin && group.trim() ? { group_id: group.trim() } : {}),
      })
    },
    onSuccess: () => { emitToast('Whitelisted', 'success'); setValue(''); setReason(''); setDays(''); void refresh() },
  })
  const patch = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) => api.patch(`/api/ioc-whitelist/${id}`, body),
    onSuccess: () => { void refresh() },
    onError: e => emitToast(apiError(e), 'error'),
  })
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/api/ioc-whitelist/${id}`),
    onSuccess: () => { emitToast('Removed from the whitelist', 'success'); void refresh() },
    onError: e => emitToast(apiError(e), 'error'),
  })

  const current = TYPES.find(t => t.value === type) ?? TYPES[0]
  return (
    <CanvasPage>
      <CanvasHeader title="IoC whitelist" sub="Trusted IPs, networks, domains and hashes. They are never blocked or isolated automatically (SOAR, blocklists, AI indicators)." />
      <div className="cv-body">
        <form onSubmit={e => { e.preventDefault(); if (value.trim()) add.mutate() }}
          className="cv-card" style={{ flexDirection: 'row', flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="cv-stack">
            <span className="cv-muted cv-small">Type</span>
            <select value={type} onChange={e => setType(e.target.value)} className="cv-select">
              {TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
            </select>
          </label>
          <label className="cv-stack">
            <span className="cv-muted cv-small">Value</span>
            <input value={value} onChange={e => setValue(e.target.value)} placeholder={current.placeholder} className="cv-input w-64 font-mono" />
          </label>
          <label className="cv-stack">
            <span className="cv-muted cv-small">Mode</span>
            <select value={mode} onChange={e => setMode(e.target.value as 'protect' | 'silence')} className="cv-select">
              <option value="protect">Protect: alerts stay, never blocked</option>
              <option value="silence">Silence: no alerts, never blocked</option>
            </select>
          </label>
          <label className="cv-stack flex-1 min-w-48">
            <span className="cv-muted cv-small">Reason</span>
            <input value={reason} onChange={e => setReason(e.target.value)} placeholder="Zimbra mail server / office NAT" className="cv-input w-full" />
          </label>
          <label className="cv-stack">
            <span className="cv-muted cv-small">Expires after (days, empty: never)</span>
            <input type="number" min={1} value={days} onChange={e => setDays(e.target.value)} className="cv-input w-28" />
          </label>
          {superadmin && (
            <label className="cv-stack">
              <span className="cv-muted cv-small">Group (* = all groups)</span>
              <input value={group} onChange={e => setGroup(e.target.value)} placeholder="your group" className="cv-input w-32" />
            </label>
          )}
          <button type="submit" disabled={!value.trim() || add.isPending} className="cv-btn cv-btn--primary">
            <Plus size={13} /> Whitelist
          </button>
          {add.isError && <p className="cv-t-bad cv-small" style={{ width: '100%', margin: 0 }}>{apiError(add.error)}</p>}
          <p className="cv-muted cv-small" style={{ width: '100%', margin: 0 }}>
            Silence hides every alert that touches the value in any role: as the source, the destination (an attack aimed at a silenced server is hidden too), a domain, a URL or a file hash. Use it only for known noise. A CIDR covers every address inside it, and a domain covers its subdomains. Blocking protection applies to IP addresses and networks; domain and hash entries only silence or label alerts.
          </p>
        </form>

        {isLoading && <Empty>Loading whitelist…</Empty>}
        {isError && <Empty>Could not load the whitelist.</Empty>}
        {data && (
          <div className="cv-tablewrap">
            <table className="cv-table">
              <thead>
                <tr><th>Type</th><th>Value</th><th>Mode</th><th>Reason</th>{superadmin && <th>Group</th>}<th>Hits</th><th>Expires</th><th /></tr>
              </thead>
              <tbody>
                {data.length === 0 && (
                  <tr><td colSpan={superadmin ? 8 : 7} className="cv-muted" style={{ textAlign: 'center' }}>No whitelisted IoCs.</td></tr>
                )}
                {data.map(e => (
                  <tr key={e.id}>
                    <td>{e.ioc_type}</td>
                    <td className="cv-mono cv-trunc" title={e.value}>{e.value}</td>
                    <td>
                      {superadmin || e.group_id !== '*'
                        ? <button type="button" className="cv-btn cv-btn--sm" disabled={patch.isPending}
                            title="Switch between protect and silence"
                            onClick={() => patch.mutate({ id: e.id, body: { mode: e.mode === 'protect' ? 'silence' : 'protect' } })}>
                            <Chip tone={e.mode === 'protect' ? 'good' : 'yellow'}>{e.mode}</Chip>
                          </button>
                        : <Chip tone={e.mode === 'protect' ? 'good' : 'yellow'}>{e.mode}</Chip>}
                    </td>
                    <td className="cv-muted cv-trunc" title={e.reason}>{e.reason || '-'}</td>
                    {superadmin && <td>{e.group_id === '*' ? 'all groups' : e.group_id}</td>}
                    <td className="tabular-nums" title={e.last_hit_at ? `Last: ${new Date(e.last_hit_at).toLocaleString()}` : ''}>{e.hit_count.toLocaleString()}</td>
                    <td>{e.expires_at ? new Date(e.expires_at).toLocaleDateString() : 'Never'}</td>
                    <td className="is-num">
                      {(superadmin || e.group_id !== '*') && (
                        <button onClick={() => remove.mutate(e.id)} disabled={remove.isPending} className="cv-icon-btn cv-icon-btn--danger"
                          title="Remove from the whitelist" aria-label={`Remove ${e.value}`}>
                          <Trash2 size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </CanvasPage>
  )
}
