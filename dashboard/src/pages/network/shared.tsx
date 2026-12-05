import { useMemo, useState, type FormEvent, type ReactNode } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Search } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'
import { api } from '@/api/client'
import { Chip, type CanvasTab } from '@/components/canvas/Canvas'

export interface Row { key: string | number; bytes: number; flows: number; proto?: string; name?: string }
export interface ThreatRow extends Row { reason: string; source: string; whitelisted?: 'protect' | 'silence' | null }
/** The agents known by an address (heartbeat addresses), so a page can name the host. */
export interface AgentRef { id: string; hostname: string; status: string }
export type AgentMap = Record<string, AgentRef[]>
export const hostnameOf = (agents: AgentMap | undefined, ip: string) => {
  const list = agents?.[ip]
  return list?.length ? list.map(a => a.hostname).join(', ') : undefined
}
export const agentLink = (a: AgentRef) => `/agents?search=${encodeURIComponent(a.hostname)}`

export interface Summary {
  agents: AgentMap
  hours: number; interval: string; bytes: number; packets: number; flows: number; hosts: number
  timeline: Row[]; sources: Row[]; destinations: Row[]; ports: Row[]; directions: Row[]; exporters: Row[]
  countries: Row[]; networks: Row[]; interfaces_in: Row[]; interfaces_out: Row[]; threats: { flows: number; ips: ThreatRow[] }
}
export interface FlowDoc {
  id: string; '@timestamp': string; group_id: string; exporter: string; exporter_name: string
  src_ip: string; dst_ip: string; proto: string; port: number; bytes: number; packets: number; flows: number; direction: string
  remote_ip?: string; remote_country?: string; remote_country_name?: string; remote_asn?: number; remote_org?: string
  ioc_ip?: string; ioc_cidr?: string; ioc_source?: string; ioc_reason?: string
  in_if?: number; out_if?: number; in_iface?: string; out_iface?: string; nat_src_ip?: string; nat_dst_ip?: string
}
export interface Exporter { ip: string; name: string; group_id: string; version: number | null; packets: number; flows: number; bytes: number; last_seen: string | null }
export interface Unknown { ip: string; count: number; version: number | null; last_seen: string | null }
export interface DetectionRule {
  key: string; title: string; threshold: string; unit: string; setting: string; mitre: string; severity: string; active: boolean; alerts: number
}
export interface NetflowAlert { id: string; title: string; severity: string; status: string; source_ip: string | null; created_at: string | null }
export interface Detections { enabled: boolean; rules: DetectionRule[]; recent: NetflowAlert[] }

export const DIRECTION_LABEL: Record<string, string> = {
  outbound: 'Internal → internet', inbound: 'Internet → internal', internal: 'Internal ↔ internal', external: 'Transit',
}
export const VERSION_LABEL: Record<number, string> = { 5: 'NetFlow v5', 9: 'NetFlow v9', 10: 'IPFIX' }
export const WINDOWS: readonly [number, string][] = [[1, 'Last hour'], [6, 'Last 6 hours'], [24, 'Last 24 hours'], [168, 'Last 7 days'], [720, 'Last 30 days']]
/** An exporter silent for longer than this is shown as stale. */
export const STALE_MS = 15 * 60_000

export function formatBytes(n: number): string {
  if (!n) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)))
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${units[i]}`
}
export const num = (n: number) => n.toLocaleString('en-US')
export const ago = (iso: string | null) => iso ? formatDistanceToNow(new Date(iso), { addSuffix: true }) : '—'
export const service = (proto: string | undefined, port: string | number) => `${(proto || '').toUpperCase()}${port ? `/${port}` : ''}`
export const hostLink = (ip: string, query = '') => `/network-flows/host/${encodeURIComponent(ip)}${query}`
export const windowLabel = (hours: number) => (WINDOWS.find(([h]) => h === hours)?.[1] ?? `Last ${hours} hours`).toLowerCase()

/** "SG" -> "🇸🇬": the flag is decoration next to the code, never the only label. */
export const flag = (code?: string) => code && /^[A-Z]{2}$/i.test(code)
  ? String.fromCodePoint(...[...code.toUpperCase()].map(c => 0x1F1A5 + c.charCodeAt(0))) : ''
/** "> 100 ports on one host…" for a threshold, the unit alone for an on/off rule. */
export const ruleLine = (r: DetectionRule) => !r.active ? 'Turned off in Settings'
  : /^\d+$/.test(r.threshold) ? `> ${num(Number(r.threshold))} ${r.unit}` : r.unit
export const SOURCE_LABEL: Record<string, string> = { manual: 'IP blocklist', soar: 'SOAR block', alert: 'Alert block', feed: 'Threat feed' }

/** Filters live in the URL, so moving between tabs (or sharing a link) keeps them. */
export interface Filters { hours: number; ip: string; port: string; direction: string; exporter: string; country: string; asn: string; threat: string; iface: string }
export function useFilters() {
  const [params, setParams] = useSearchParams()
  const filters: Filters = {
    hours: Number(params.get('hours')) || 24, ip: params.get('ip') ?? '', port: params.get('port') ?? '',
    direction: params.get('direction') ?? '', exporter: params.get('exporter') ?? '',
    country: params.get('country') ?? '', asn: params.get('asn') ?? '', threat: params.get('threat') ?? '',
    iface: params.get('iface') ?? '',
  }
  const set = (patch: Partial<Filters>) => setParams(prev => {
    const next = new URLSearchParams(prev)
    Object.entries(patch).forEach(([k, v]) => { if (v === '' || v === undefined || (k === 'hours' && v === 24)) next.delete(k); else next.set(k, String(v)) })
    return next
  }, { replace: true })
  const apiParams = {
    hours: filters.hours, ip: filters.ip || undefined, port: filters.port === '' ? undefined : Number(filters.port),
    direction: filters.direction || undefined, exporter: filters.exporter || undefined,
    country: filters.country || undefined, asn: filters.asn === '' ? undefined : Number(filters.asn),
    threat: filters.threat === '1' ? true : undefined, iface: filters.iface || undefined,
  }
  const query = params.toString()
  return { filters, set, params: apiParams, query: query ? `?${query}` : '' }
}

/** The section's tabs, carrying the current filters along. */
export function useTabs(query: string): CanvasTab[] {
  const { pathname } = useLocation()
  return [
    { to: `/network-flows${query}`, label: 'Overview', active: pathname === '/network-flows' || pathname.startsWith('/network-flows/host/') },
    { to: `/network-conversations${query}`, label: 'Conversations', active: pathname === '/network-conversations' },
    { to: '/network-exporters', label: 'Exporters', active: pathname === '/network-exporters' },
  ]
}

export function useSummary(params: object, extra: object = {}) {
  return useQuery<Summary>({
    queryKey: ['netflow-summary', params, extra],
    queryFn: () => api.get('/api/netflow/summary', { params: { ...params, ...extra } }).then(r => r.data),
    refetchInterval: 60_000,
  })
}
export function useFlows(params: object, extra: object = {}) {
  return useQuery<{ total: number; items: FlowDoc[]; agents?: AgentMap }>({
    queryKey: ['netflow-flows', params, extra],
    queryFn: () => api.get('/api/netflow/flows', { params: { ...params, ...extra } }).then(r => r.data),
    refetchInterval: 60_000,
  })
}
export function useExporters() {
  return useQuery<{ exporters: Exporter[]; unknown: Unknown[] }>({
    queryKey: ['netflow-exporters'],
    queryFn: () => api.get('/api/netflow/exporters').then(r => r.data),
    refetchInterval: 60_000,
  })
}
export function useDetections(hours: number, ip = '') {
  return useQuery<Detections>({
    queryKey: ['netflow-detections', hours, ip],
    queryFn: () => api.get('/api/netflow/detections', { params: { hours, ip: ip || undefined } }).then(r => r.data),
    refetchInterval: 60_000,
  })
}

export function FilterRow({ filters, set, exporters, showIp = true, extra }: {
  readonly filters: Filters; readonly set: (p: Partial<Filters>) => void
  readonly exporters: readonly Exporter[]; readonly showIp?: boolean; readonly extra?: ReactNode
}) {
  const [ipInput, setIpInput] = useState(filters.ip)
  const [seenIp, setSeenIp] = useState(filters.ip)
  if (seenIp !== filters.ip) { setSeenIp(filters.ip); setIpInput(filters.ip) }
  const submit = (e: FormEvent) => { e.preventDefault(); set({ ip: ipInput.trim() }) }
  const chips: [keyof Filters, string][] = [
    ...(showIp && filters.ip ? [['ip', `IP ${filters.ip}`] as [keyof Filters, string]] : []),
    ...(filters.port ? [['port', `Port ${filters.port}`] as [keyof Filters, string]] : []),
    ...(filters.direction ? [['direction', DIRECTION_LABEL[filters.direction] ?? filters.direction] as [keyof Filters, string]] : []),
    ...(filters.exporter ? [['exporter', `Exporter ${filters.exporter}`] as [keyof Filters, string]] : []),
    ...(filters.country ? [['country', `Country ${filters.country}`] as [keyof Filters, string]] : []),
    ...(filters.asn ? [['asn', `AS${filters.asn}`] as [keyof Filters, string]] : []),
    ...(filters.threat ? [['threat', 'Threat intel only'] as [keyof Filters, string]] : []),
    ...(filters.iface ? [['iface', `Interface ${filters.iface}`] as [keyof Filters, string]] : []),
  ]
  return <>
    <div className="cv-row">
      {showIp && <form className="cv-search" style={{ flex: '1 1 240px', maxWidth: 320 }} onSubmit={submit}>
        <Search size={14} aria-hidden="true" />
        <label htmlFor="netflow-ip" className="sr-only">IP or network</label>
        <input id="netflow-ip" className="cv-mono" value={ipInput} onChange={e => setIpInput(e.target.value)} onBlur={() => set({ ip: ipInput.trim() })}
          placeholder="IP or network, e.g. 10.0.0.0/24" />
      </form>}
      <select className="cv-select" aria-label="Time window" value={filters.hours} onChange={e => set({ hours: Number(e.target.value) })}>
        {WINDOWS.map(([h, l]) => <option key={h} value={h}>{l}</option>)}
      </select>
      <select className="cv-select" aria-label="Direction" value={filters.direction} onChange={e => set({ direction: e.target.value })}>
        <option value="">Direction: any</option>
        {Object.entries(DIRECTION_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
      </select>
      <input className="cv-input" style={{ width: 110 }} aria-label="Port" inputMode="numeric" placeholder="Port: any" value={filters.port}
        onChange={e => set({ port: e.target.value.replace(/\D/g, '').slice(0, 5) })} />
      <select className="cv-select" aria-label="Exporter" value={filters.exporter} onChange={e => set({ exporter: e.target.value })}>
        <option value="">Exporter: all</option>
        {exporters.map(x => <option key={x.ip} value={x.name}>{x.name}</option>)}
      </select>
      <label className="cv-check cv-small" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
        <input type="checkbox" checked={filters.threat === '1'} onChange={e => set({ threat: e.target.checked ? '1' : '' })} />
        Threat intel only
      </label>
      {extra}
    </div>
    {chips.length > 0 && <div className="cv-filters" aria-label="Active filters">
      {chips.map(([k, label]) => <span key={k} className="cv-filter">{label}
        <button type="button" aria-label={`Remove ${label}`} onClick={() => set({ [k]: '' })}>×</button></span>)}
      <button type="button" className="cv-btn cv-btn--link cv-small" onClick={() => set({ ip: showIp ? '' : filters.ip, port: '', direction: '', exporter: '', country: '', asn: '', threat: '', iface: '' })}>Clear all</button>
    </div>}
  </>
}

/** Bytes per interval. One series, so no legend: the card title names it. */
export function Timeline({ rows, interval, height = 180 }: { readonly rows: readonly Row[]; readonly interval: string; readonly height?: number }) {
  const [hover, setHover] = useState<number | null>(null)
  const W = 960, H = height, PAD_L = 60, PAD_B = 22, PLOT = H - PAD_B - 4
  const max = useMemo(() => Math.max(...rows.map(r => r.bytes), 1), [rows])
  if (!rows.some(r => r.bytes)) return <p className="cv-empty">No flows in this window.</p>
  const slot = (W - PAD_L) / rows.length
  const bar = Math.max(1, slot - 2)                 // 2px gap between bars
  const labelEvery = Math.max(1, Math.ceil(rows.length / 8))
  const fmt = (d: Date) => d.toLocaleString([], interval.endsWith('h') ? { month: 'short', day: 'numeric', hour: '2-digit' } : { hour: '2-digit', minute: '2-digit' })
  const top = (v: number) => 4 + PLOT - (v / max) * PLOT
  const h = hover === null ? null : rows[hover]
  return <div style={{ position: 'relative' }}>
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: '100%', display: 'block' }} role="img" aria-label={`Bytes per ${interval}`} onMouseLeave={() => setHover(null)}>
      {[0, 0.5, 1].map(t => <g key={t}>
        <line x1={PAD_L} x2={W} y1={top(max * t)} y2={top(max * t)} stroke="#262B36" strokeWidth={1} />
        <text x={PAD_L - 8} y={top(max * t) + 4} textAnchor="end" fontSize="11" fill="#8A94A6">{formatBytes(max * t)}</text>
      </g>)}
      {rows.map((r, i) => {
        const y = top(r.bytes), bh = 4 + PLOT - y
        const x = PAD_L + i * slot
        const rad = Math.min(3, bh, bar / 2)
        return <g key={String(r.key)} onMouseEnter={() => setHover(i)}>
          <rect x={x} y={0} width={slot} height={H - PAD_B} fill={hover === i ? '#151B29' : 'transparent'} />
          {bh > 0.5 && <path pointerEvents="none" fill={hover === i ? '#5677C6' : '#3B5594'}
            d={`M${x},${4 + PLOT} V${y + rad} Q${x},${y} ${x + rad},${y} H${x + bar - rad} Q${x + bar},${y} ${x + bar},${y + rad} V${4 + PLOT} Z`} />}
          {i % labelEvery === 0 && <text x={x + bar / 2} y={H - 6} textAnchor="middle" fontSize="11" fill="#8A94A6">{fmt(new Date(String(r.key)))}</text>}
        </g>
      })}
    </svg>
    {h && hover !== null && <div className="netflow-tip" style={{ left: `${((PAD_L + hover * slot + bar / 2) / W) * 100}%` }}>
      <strong>{fmt(new Date(String(h.key)))}</strong>
      <span>{formatBytes(h.bytes)} · {num(h.flows)} flows</span>
    </div>}
  </div>
}

/** Ranked list with a thin meter per row; the row text is the link or the filter. */
export function TopList({ title, note, rows, label, href, onPick, empty = 'Nothing in this window.' }: {
  readonly title: string; readonly note?: string; readonly rows: readonly Row[]
  readonly label?: (r: Row) => string; readonly href?: (r: Row) => string; readonly onPick?: (r: Row) => void; readonly empty?: string
}) {
  const max = Math.max(...rows.map(r => r.bytes), 1)
  return <section className="cv-card">
    <div className="cv-h3row"><h3 className="cv-h3">{title}</h3>{note && <span className="cv-muted cv-small">{note}</span>}</div>
    {!rows.length ? <p className="cv-empty" style={{ padding: '12px 0' }}>{empty}</p> :
      <ol className="netflow-top">{rows.map(r => {
        const text = label ? label(r) : String(r.key)
        return <li key={String(r.key)}>
          <div className="cv-row cv-row--between" style={{ flexWrap: 'nowrap' }}>
            {href ? <Link className="cv-btn cv-btn--link cv-mono netflow-top__key" to={href(r)}>{text}</Link>
              : onPick ? <button type="button" className="cv-btn cv-btn--link cv-mono netflow-top__key" title="Filter on this" onClick={() => onPick(r)}>{text}</button>
                : <span className="cv-mono netflow-top__key">{text}</span>}
            <span className="cv-dim cv-small" style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>{formatBytes(r.bytes)}<span className="cv-muted"> · {num(r.flows)}</span></span>
          </div>
          <span className="cv-meter"><span className="cv-meter__fill cv-meter__fill--info" style={{ width: `${Math.max(2, (r.bytes / max) * 100)}%` }} /></span>
        </li>
      })}</ol>}
  </section>
}

export function FlowTable({ rows, loading, error, onPickIp, hideExporter, agents }: {
  readonly rows: readonly FlowDoc[]; readonly loading: boolean; readonly error: boolean
  readonly onPickIp?: (ip: string) => void; readonly hideExporter?: boolean; readonly agents?: AgentMap
}) {
  const link = (ip: string) => onPickIp
    ? <button type="button" className="cv-btn cv-btn--link cv-mono" onClick={() => onPickIp(ip)}>{ip}</button>
    : <Link className="cv-btn cv-btn--link cv-mono" to={hostLink(ip)}>{ip}</Link>
  // the agent's hostname, and the address after NAT when the firewall translated it, under the original
  const ipCell = (ip: string, nat?: string) => {
    const host = hostnameOf(agents, ip) ?? (nat ? hostnameOf(agents, nat) : undefined)
    if (!nat && !host) return link(ip)
    return <span style={{ display: 'inline-flex', flexDirection: 'column', gap: 2 }}>{link(ip)}
      {host && <span className="cv-dim cv-small" style={{ whiteSpace: 'nowrap' }} title="Agent with this address">{host}</span>}
      {nat && <span className="cv-muted cv-small" style={{ whiteSpace: 'nowrap' }} title="Address after NAT">NAT {link(nat)}</span>}</span>
  }
  const showIface = rows.some(r => r.in_iface || r.out_iface)
  return <div className="cv-tablewrap">
    <table className="cv-table" style={{ minWidth: 960 }}>
      <thead><tr><th>Minute</th><th>Source</th><th /><th>Destination</th><th>Service</th>{showIface && <th>Interface</th>}<th>Direction</th><th>Remote end</th>
        <th className="is-num">Bytes</th><th className="is-num">Packets</th><th className="is-num">Flows</th>{!hideExporter && <th>Exporter</th>}</tr></thead>
      <tbody>{rows.map(r => <tr key={r.id}>
        <td className="cv-dim cv-small" style={{ whiteSpace: 'nowrap' }}>{new Date(r['@timestamp']).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}</td>
        <td>{ipCell(r.src_ip, r.nat_src_ip)}</td><td className="cv-muted">→</td><td>{ipCell(r.dst_ip, r.nat_dst_ip)}</td>
        <td className="cv-mono">{service(r.proto, r.port)}</td>
        {showIface && <td className="cv-mono cv-small" style={{ whiteSpace: 'nowrap' }} title="Interface in → interface out">
          {r.in_iface ?? '—'} <span className="cv-muted">→</span> {r.out_iface ?? '—'}</td>}
        <td className="cv-small">{r.direction === 'outbound' ? <span className="cv-t-info">{DIRECTION_LABEL[r.direction]}</span> : <span className="cv-dim">{DIRECTION_LABEL[r.direction] ?? r.direction}</span>}</td>
        <td className="cv-small"><RemoteCell r={r} /></td>
        <td className="is-num">{formatBytes(r.bytes)}</td><td className="is-num cv-dim">{num(r.packets)}</td><td className="is-num cv-dim">{num(r.flows)}</td>
        {!hideExporter && <td className="cv-dim cv-small">{r.exporter_name}</td>}
      </tr>)}</tbody>
    </table>
    {error && <p className="cv-empty">Could not load flows.</p>}
    {loading && <p className="cv-empty">Loading flows…</p>}
    {!loading && !error && !rows.length && <p className="cv-empty">No flows match. Conversations appear here once an exporter sends flows.</p>}
  </div>
}

/** Country and network of the far end, and a threat-intel chip when either end is listed. */
export function RemoteCell({ r }: { readonly r: FlowDoc }) {
  return <span style={{ display: 'inline-flex', flexDirection: 'column', gap: 2 }}>
    {r.ioc_ip && <span title={`${r.ioc_ip} is in ${r.ioc_cidr} · ${SOURCE_LABEL[r.ioc_source ?? ''] ?? r.ioc_source}: ${r.ioc_reason ?? ''}`}>
      <Chip tone="bad">Threat intel</Chip></span>}
    {r.remote_country ? <span style={{ whiteSpace: 'nowrap' }}><span aria-hidden="true">{flag(r.remote_country)} </span>{r.remote_country_name ?? r.remote_country}</span>
      : r.remote_ip ? <span className="cv-muted">Unknown country</span> : <span className="cv-muted">—</span>}
    {r.remote_org && <span className="cv-muted" title={`AS${r.remote_asn}`} style={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{r.remote_org}</span>}
  </span>
}

export function toCsv(rows: readonly FlowDoc[]): string {
  const head = ['minute', 'src_ip', 'dst_ip', 'proto', 'port', 'direction', 'bytes', 'packets', 'flows', 'exporter', 'remote_country', 'remote_asn', 'remote_org', 'ioc_ip', 'ioc_reason',
    'in_iface', 'out_iface', 'nat_src_ip', 'nat_dst_ip']
  const lines = rows.map(r => [r['@timestamp'], r.src_ip, r.dst_ip, r.proto, r.port, r.direction, r.bytes, r.packets, r.flows, r.exporter_name,
    r.remote_country ?? '', r.remote_asn ?? '', r.remote_org ?? '', r.ioc_ip ?? '', r.ioc_reason ?? '',
    r.in_iface ?? '', r.out_iface ?? '', r.nat_src_ip ?? '', r.nat_dst_ip ?? '']
    .map(v => `"${String(v).replace(/"/g, '""')}"`).join(','))
  return [head.join(','), ...lines].join('\n')
}
