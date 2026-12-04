import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Network } from 'lucide-react'
import { api } from '@/api/client'
import { WINDOWS, agentLink, formatBytes, hostLink, num, type AgentRef } from '@/pages/network/shared'

export interface IpActivity {
  ip: string; hours: number; summaries: number; first_seen: string | null; last_seen: string | null
  sent: { bytes: number; flows: number; peer_count: number }
  received: { bytes: number; flows: number; peer_count: number }
  threat_intel: { flows: number }
  agents: AgentRef[]
}

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/
const isIp = (v: string) => IPV4.test(v) || (v.includes(':') && /^[0-9a-f:.]+$/i.test(v))
// a value an IP field holds that is not worth a flow lookup
const LOCAL = /^(127\.|0\.0\.0\.0$|::1$|169\.254\.|fe80:)/i

/** The addresses an alert or case is about, in order, without duplicates or local-only ones. */
export function flowIps(values: readonly unknown[]): string[] {
  const out: string[] = []
  for (const v of values) {
    const s = typeof v === 'string' ? v.trim() : ''
    if (s && isIp(s) && !LOCAL.test(s) && !out.includes(s)) out.push(s)
  }
  return out
}

/** The smallest Network page window that reaches back to `since` (the alert's time). */
export function windowSince(since?: string | null): number {
  const hours = since ? (Date.now() - new Date(since).getTime()) / 3_600_000 + 1 : 24
  return WINDOWS.find(([h]) => h >= Math.max(hours, 24))?.[0] ?? WINDOWS[WINDOWS.length - 1][0]
}

function Line({ ip, hours }: { readonly ip: string; readonly hours: number }) {
  const q = useQuery<IpActivity>({
    queryKey: ['netflow-ip-activity', ip, hours],
    queryFn: () => api.get('/api/netflow/ip-activity', { params: { ip, hours } }).then(r => r.data),
    staleTime: 60_000,
    retry: false,
  })
  const a = q.data
  return <li className="cv-row" style={{ gap: 10, alignItems: 'baseline' }}>
    <Link className="cv-mono" to={hostLink(ip, `?hours=${hours}`)}>{ip}</Link>
    {a?.agents.map(x => <Link key={x.id} className="cv-small" to={agentLink(x)}>{x.hostname}</Link>)}
    <span className="cv-muted cv-small">
      {q.isLoading ? 'Looking up flows…' : q.isError ? 'Flows unavailable'
        : !a?.summaries ? 'No flows in this window'
          : <>sent {formatBytes(a.sent.bytes)} to {num(a.sent.peer_count)} · received {formatBytes(a.received.bytes)} from {num(a.received.peer_count)}
            {a.threat_intel.flows > 0 && <span className="cv-t-bad"> · {num(a.threat_intel.flows)} threat-intel flows</span>}</>}
    </span>
    <Link className="cv-btn cv-btn--link cv-small" to={hostLink(ip, `?hours=${hours}`)}>View flows</Link>
  </li>
}

/** What each address did on the network (NetFlow/IPFIX) since `since`, with a link to its flows. */
export default function NetworkActivity({ ips, since, title = 'Network flows' }: {
  readonly ips: readonly string[]; readonly since?: string | null; readonly title?: string
}) {
  if (!ips.length) return null
  const hours = windowSince(since)
  return <section className="cv-card" aria-label={title}>
    <div className="cv-h3row"><h3 className="cv-h3" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
      <Network size={14} aria-hidden="true" /> {title}</h3>
      <span className="cv-muted cv-small">last {hours >= 168 ? `${Math.round(hours / 24)} days` : `${hours} hours`}</span></div>
    <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 6 }}>
      {ips.slice(0, 6).map(ip => <Line key={ip} ip={ip} hours={hours} />)}
    </ul>
  </section>
}
