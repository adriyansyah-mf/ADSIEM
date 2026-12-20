import { useState } from 'react'
import { Link } from 'react-router-dom'
import { formatDistanceToNow } from 'date-fns'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, ShieldCheck, Trash2, Unlock } from 'lucide-react'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'
import { useAuthStore } from '@/stores/auth'
import { useBlockedIps, useUnblockIps, type BlockedIp } from '@/hooks/useAgents'
import { Chip, Empty, SectionTitle, type Tone } from '@/components/canvas/Canvas'
import { WhitelistButton } from '@/components/WhitelistButton'

const ORIGIN: Record<BlockedIp['origin'], { label: string; tone: Tone; title: string }> = {
  server: { label: 'Firewall rule', tone: 'info', title: 'A rule from this page (Firewall rules below)' },
  task: { label: 'Response', tone: 'warn', title: 'A block_ip task: SOAR, case remediation, the AI chat or an analyst' },
  local: { label: 'Local detection', tone: 'bad', title: 'The agent blocked it on its own (brute force, port scan)' },
}

function apiError(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : 'Request failed'
}

function ago(at: string | null | undefined): string {
  return at ? formatDistanceToNow(new Date(at), { addSuffix: true }) : '—'
}

function expires(at: string | null | undefined): string {
  if (!at) return 'never'
  return new Date(at).getTime() <= Date.now() ? 'expiring' : formatDistanceToNow(new Date(at), { addSuffix: true })
}

/** What the host blocks right now, as its agent reports it on each heartbeat,
 *  with Unblock (and Whitelist: never blocked again, no alerts) per address. */
export function BlockedIpsSection({ agentId, hostname, groupId }: {
  readonly agentId: string
  readonly hostname: string
  readonly groupId?: string
}) {
  const { data, isLoading, isError } = useBlockedIps(agentId)
  const unblock = useUnblockIps(agentId)
  const [confirmAll, setConfirmAll] = useState(false)

  const lift = (items: BlockedIp[], quiet = false) => unblock.mutate(
    items.map(({ id, cidr, origin }) => ({ id, cidr, origin })),
    {
      onSuccess: () => { if (!quiet) emitToast(items.length === 1 ? `Unblocking ${items[0].cidr}: the agent lifts it within a minute` : `Unblocking ${items.length} addresses`, 'success') },
      onError: e => emitToast(apiError(e), 'error'),
    },
  )

  const report = data?.report
  const blocks = (report?.rules ?? []).filter(r => r.action === 'block')
  const pending = new Set(data?.pending_unblocks ?? [])

  return (
    <section className="cv-card" style={{ marginBottom: 20 }}>
      <SectionTitle action={blocks.length > 1 && (confirmAll
        ? <span className="cv-row">
            <span className="cv-small">Unblock all {blocks.length}?</span>
            <button type="button" className="cv-btn cv-btn--sm cv-btn--danger" disabled={unblock.isPending}
              onClick={() => { lift(blocks); setConfirmAll(false) }}>Yes, unblock all</button>
            <button type="button" className="cv-btn cv-btn--sm" onClick={() => setConfirmAll(false)}>Cancel</button>
          </span>
        : <button type="button" className="cv-btn cv-btn--sm" onClick={() => setConfirmAll(true)}><Unlock size={12} /> Unblock all</button>)}>
        Blocked on this host
      </SectionTitle>
      <p className="cv-muted cv-small" style={{ margin: 0 }}>
        Every address the agent blocks right now, whatever blocked it, as reported on its last heartbeat
        {data?.reported_at ? ` (${ago(data.reported_at)})` : ''}. Unblock lifts it on the host.
        Whitelist also keeps it from being blocked again and silences its alerts, until it is removed from the whitelist.
      </p>

      {isLoading && <Empty>Loading…</Empty>}
      {isError && <Empty>Could not load what this host blocks.</Empty>}
      {data && !report && (
        <Empty>
          This agent has not reported its blocks yet (agent {data.agent_version ?? 'unknown'}; agents 1.41.0 and later report them).
          Update it from Agent updates.
        </Empty>
      )}
      {report && (
        <>
          <div className="cv-row" style={{ flexWrap: 'wrap', gap: 6 }}>
            {report.enforcing
              ? <Chip tone="good">Enforcing · {report.backend}</Chip>
              : report.dry_run
                ? <Chip tone="yellow">Dry run: nothing is enforced</Chip>
                : <Chip tone="bad" >Not enforcing{report.degraded ? `: ${report.degraded}` : ''}</Chip>}
            {data?.agent_status !== 'online' && <Chip tone="warn">Agent offline: the list may be out of date</Chip>}
            <Chip tone="muted">
              IoC blocklist: {report.ioc_entries} enforced{report.ioc_rejected ? `, ${report.ioc_rejected} refused` : ''}
            </Chip>
            <Link className="cv-btn cv-btn--sm cv-btn--link" to="/ip-blocklist">Manage the IoC blocklist</Link>
          </div>
          {blocks.length === 0
            ? <Empty>Nothing is blocked on this host outside the IoC blocklist.</Empty>
            : (
              <div className="cv-tablewrap">
                <table className="cv-table">
                  <thead>
                    <tr><th>Address</th><th>Source</th><th>Reason</th><th>Direction</th><th>Since</th><th>Expires</th><th /></tr>
                  </thead>
                  <tbody>
                    {blocks.map(r => {
                      const o = ORIGIN[r.origin] ?? ORIGIN.task
                      const waiting = pending.has(r.id) || pending.has(r.cidr)
                      return (
                        <tr key={`${r.origin}:${r.id}`}>
                          <td className="cv-mono">{r.cidr}{r.port ? `:${r.port}/${r.proto}` : ''}</td>
                          <td><span title={o.title}><Chip tone={o.tone}>{o.label}</Chip></span>{r.backend ? <span className="cv-muted cv-small"> · {r.backend}</span> : null}</td>
                          <td className="cv-muted cv-trunc" title={r.reason}>{r.reason || '—'}</td>
                          <td>{r.direction}</td>
                          <td>{ago(r.created_at)}</td>
                          <td>{expires(r.expires_at)}</td>
                          <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                            {waiting
                              ? <Chip tone="muted">Unblocking…</Chip>
                              : <span className="cv-row" style={{ justifyContent: 'flex-end' }}>
                                  <button type="button" className="cv-btn cv-btn--sm" disabled={unblock.isPending} onClick={() => lift([r])}>
                                    <Unlock size={12} /> Unblock
                                  </button>
                                  <WhitelistButton value={r.cidr} mode="silence" groupId={groupId}
                                    reason={`Whitelisted from the ${hostname} firewall page`}
                                    onDone={() => lift([r], true)} />
                                </span>}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          {report.total > report.rules.length && (
            <p className="cv-muted cv-small" style={{ margin: 0 }}>Showing the newest {report.rules.length} of {report.total} rules.</p>
          )}
        </>
      )}
    </section>
  )
}

interface WhitelistEntry {
  id: string
  ioc_type: string
  value: string
  mode: 'protect' | 'silence'
  reason: string
  group_id: string
  expires_at: string | null
}

/** The IoC whitelist's addresses: never blocked on any host of the group,
 *  whatever asks (rule, response, local detection, IoC blocklist). */
export function TrustedIpsSection({ groupId }: { readonly groupId?: string }) {
  const qc = useQueryClient()
  const superadmin = useAuthStore(s => s.user?.role === 'superadmin')
  const [value, setValue] = useState('')
  const [mode, setMode] = useState<'silence' | 'protect'>('silence')
  const [reason, setReason] = useState('')
  const list = useQuery<WhitelistEntry[]>({
    queryKey: ['ioc-whitelist'],
    queryFn: () => api.get('/api/ioc-whitelist').then(r => r.data),
  })
  const refresh = () => qc.invalidateQueries({ queryKey: ['ioc-whitelist'] })
  const add = useMutation({
    mutationFn: () => api.post('/api/ioc-whitelist', {
      ioc_type: value.includes('/') ? 'cidr' : 'ip', value: value.trim(), mode, reason: reason.trim(),
      ...(groupId ? { group_id: groupId } : {}),
    }),
    onSuccess: () => { emitToast(`${value.trim()} is whitelisted: never blocked on these hosts`, 'success'); setValue(''); setReason(''); void refresh() },
    onError: e => emitToast(apiError(e), 'error'),
  })
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/api/ioc-whitelist/${id}`),
    onSuccess: () => { emitToast('Removed from the whitelist: it can be blocked again', 'success'); void refresh() },
    onError: e => emitToast(apiError(e), 'error'),
  })
  const entries = (list.data ?? []).filter(e => (e.ioc_type === 'ip' || e.ioc_type === 'cidr')
    && (!groupId || e.group_id === groupId || e.group_id === '*'))

  return (
    <section className="cv-card" style={{ marginBottom: 20 }}>
      <SectionTitle action={<Link className="cv-btn cv-btn--sm cv-btn--link" to="/ioc-whitelist">IoC whitelist page</Link>}>
        Whitelisted addresses
      </SectionTitle>
      <p className="cv-muted cv-small" style={{ margin: 0 }}>
        Never blocked on any host of this group, by anything: firewall rules, responses, the agent's own detection or the IoC blocklist.
        A block already in force is lifted on the next heartbeat. Silence also hides their alerts. Remove an entry to make the address blockable again.
      </p>
      <form className="cv-row" style={{ flexWrap: 'wrap', alignItems: 'flex-end' }}
        onSubmit={e => { e.preventDefault(); if (value.trim()) add.mutate() }}>
        <input value={value} onChange={e => setValue(e.target.value)} placeholder="203.0.113.5 or 203.0.113.0/24" className="cv-input w-64 font-mono" />
        <select value={mode} onChange={e => setMode(e.target.value as 'silence' | 'protect')} className="cv-select">
          <option value="silence">Silence: no alerts, never blocked</option>
          <option value="protect">Protect: alerts stay, never blocked</option>
        </select>
        <input value={reason} onChange={e => setReason(e.target.value)} placeholder="reason (office NAT, scanner…)" className="cv-input" style={{ flex: 1, minWidth: 160 }} />
        <button type="submit" className="cv-btn cv-btn--primary" disabled={!value.trim() || add.isPending}><Plus size={13} /> Whitelist</button>
      </form>
      {list.isLoading && <Empty>Loading…</Empty>}
      {list.isError && <Empty>Could not load the whitelist.</Empty>}
      {list.data && (entries.length === 0
        ? <Empty>No whitelisted addresses.</Empty>
        : (
          <div className="cv-tablewrap">
            <table className="cv-table">
              <thead><tr><th>Address</th><th>Mode</th><th>Reason</th><th>Scope</th><th>Expires</th><th /></tr></thead>
              <tbody>
                {entries.map(e => (
                  <tr key={e.id}>
                    <td className="cv-mono"><ShieldCheck size={12} aria-hidden="true" /> {e.value}</td>
                    <td><Chip tone={e.mode === 'silence' ? 'yellow' : 'good'}>{e.mode}</Chip></td>
                    <td className="cv-muted cv-trunc" title={e.reason}>{e.reason || '—'}</td>
                    <td>{e.group_id === '*' ? 'all groups' : e.group_id}</td>
                    <td>{e.expires_at ? expires(e.expires_at) : 'never'}</td>
                    <td style={{ textAlign: 'right' }}>
                      {(superadmin || e.group_id !== '*') && (
                        <button type="button" className="cv-btn cv-btn--sm cv-btn--danger" disabled={remove.isPending}
                          title="Remove from the whitelist" onClick={() => remove.mutate(e.id)}>
                          <Trash2 size={12} /> Remove
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
    </section>
  )
}
