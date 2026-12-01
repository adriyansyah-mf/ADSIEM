import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { format } from 'date-fns'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { useFimEvents } from '@/hooks/useFim'
import { CanvasHeader, CanvasPage, Chip, Empty, Meter, SectionTitle, Seg, severityTone, type Tone } from '@/components/canvas/Canvas'
import { CanvasModal } from '@/components/canvas/Modal'
import { useHygieneLatest, useAgentVulns } from '@/hooks/useHygiene'
import { CisControls, ScanNowButton } from '@/components/PostureCis'
import type { HygieneSnapshot, HygieneIssue, DiskPartition, OpenPort, InstalledPackage, VulnerablePackage, HostNetwork } from '@/types'

// Same list as the agent's scoring (agent/internal/hygiene/score.go).
const RISKY_PORTS = new Set([21, 23, 25, 135, 139, 445, 2375, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 11211, 27017])

// Reachable from other hosts: bound to anything but loopback (unknown: assume so).
function exposed(p: OpenPort) {
  if (!p.addr) return true
  return !(p.addr.startsWith('127.') || p.addr === '::1')
}

function riskyExposed(p: OpenPort) {
  return RISKY_PORTS.has(p.port) && exposed(p)
}

function scoreTone(score: number): Tone {
  return score >= 80 ? 'good' : score >= 50 ? 'yellow' : 'bad'
}

function usageTone(pct: number): Tone {
  return pct >= 95 ? 'bad' : pct >= 85 ? 'warn' : pct >= 75 ? 'yellow' : 'good'
}

function fmtBytes(mb: number | null) {
  if (mb == null) return '—'
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`
  return `${mb} MB`
}

function Usage({ label, pct, detail }: { label: string; pct: number; detail: string }) {
  const value = Math.min(pct, 100)
  return (
    <div className="cv-stack" style={{ gap: 4 }}>
      <span className="cv-row cv-row--between" style={{ flexWrap: 'nowrap' }}>
        <span className="cv-mono">{label}</span>
        <span className={`cv-small cv-t-${usageTone(value)}`}>{value.toFixed(0)}% · {detail}</span>
      </span>
      <Meter value={value} tone={usageTone(value)} />
    </div>
  )
}

function PortTag({ port }: { port: OpenPort }) {
  const risky = riskyExposed(port)
  const local = !exposed(port)
  const where = [port.process, port.addr && `on ${port.addr}`].filter(Boolean).join(' ')
  return (
    <span className={`cv-chip cv-chip--${risky ? 'bad' : 'muted'}`} style={{ fontFamily: 'var(--font-mono)', opacity: local ? 0.7 : 1 }}
      title={local ? 'Bound to loopback: not reachable from other hosts' : where || undefined}>
      {port.port}/{port.proto}{port.process ? ` ${port.process}` : ''}{port.addr ? ` @${port.addr}` : ''}
    </span>
  )
}

function Rows({ rows }: { rows: [string, string | null | undefined][] }) {
  const shown = rows.filter(([, v]) => v)
  if (shown.length === 0) return null
  return (
    <div className="cv-kv">
      {shown.map(([k, v], i) => <div key={i}><span>{k}</span><span className="cv-mono">{v}</span></div>)}
    </div>
  )
}

// The host's IPv4 addresses (no loopback or link-local), else the address
// the server saw its reports come from (agents before 1.27.6).
function hostIPs(net?: HostNetwork | null): string[] {
  if (!net) return []
  const v4 = (net.interfaces ?? [])
    .flatMap(i => i.addrs)
    .map(a => a.split('/')[0])
    .filter(a => a.includes('.') && !a.startsWith('127.') && !a.startsWith('169.254.'))
  if (v4.length) return v4
  return net.seen_from ? [net.seen_from] : []
}

function NetworkSection({ net }: { net: HostNetwork }) {
  const ifaces = net.interfaces ?? []
  const sessions = net.sessions ?? []
  return (
    <>
      <section className="cv-stack" style={{ gap: 8 }}>
        <SectionTitle>Network</SectionTitle>
        <Rows rows={[
          ['FQDN', net.fqdn],
          ['Domain', net.domain],
          ['Seen from', net.seen_from],
          ['Gateway', net.default_gateway],
          ['DNS', (net.dns_servers ?? []).join(', ')],
          ['Time zone', [net.timezone, net.utc_offset && `(UTC${net.utc_offset})`].filter(Boolean).join(' ')],
          ['Booted', net.boot_time && new Date(net.boot_time).toLocaleString()],
          ...ifaces.map(i => [i.name + (i.up ? '' : ' (down)'), [...i.addrs, i.mac].filter(Boolean).join('  ')] as [string, string]),
        ]} />
      </section>
      {sessions.length > 0 && (
        <section className="cv-stack" style={{ gap: 8 }}>
          <SectionTitle>Logged-in sessions · {sessions.length}</SectionTitle>
          <Rows rows={sessions.map(s => [s.user, [s.line, s.from && `from ${s.from}`, s.since && `since ${new Date(s.since).toLocaleString()}`].filter(Boolean).join('  ')] as [string, string])} />
        </section>
      )}
    </>
  )
}

function PackagesTab({ snap, agentId }: { snap: HygieneSnapshot; agentId: string }) {
  const [search, setSearch] = useState('')
  const [showVulnOnly, setShowVulnOnly] = useState(false)
  const { data: vulnReport, isLoading: vulnLoading } = useAgentVulns(agentId, true)

  const vulnMap = new Map<string, VulnerablePackage>()
  vulnReport?.vulnerable.forEach(v => vulnMap.set(v.package.name, v))

  // findings no listed package owns, e.g. the Windows build itself
  const listed = new Set(snap.packages.map(p => p.name))
  const rows: InstalledPackage[] = [
    ...(vulnReport?.vulnerable ?? []).filter(v => !listed.has(v.package.name)).map(v => v.package),
    ...snap.packages,
  ]

  const filtered = rows.filter(p => {
    if (showVulnOnly && !vulnMap.has(p.name)) return false
    if (search && !p.name.toLowerCase().includes(search.toLowerCase())) return false
    return true
  })

  const vulnCount = vulnReport?.vulnerable_count ?? 0

  return (
    <div className="cv-stack" style={{ gap: 12 }}>
      <div className={`cv-card cv-card--${vulnCount > 0 ? 'bad' : 'accent'}`} style={{ flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap' }}>
        <span className="cv-small">
          {vulnLoading ? <span className="cv-muted">Loading vulnerabilities…</span> : vulnReport ? <>
            <span className="cv-muted">{vulnReport.package_count} packages · </span>
            <strong className={vulnCount > 0 ? 'cv-t-bad' : 'cv-t-good'}>{vulnCount} vulnerable</strong>
            <span className="cv-muted">
              {vulnReport.checked_at ? ` · last scan ${new Date(vulnReport.checked_at).toLocaleString()}` : ' · not scanned yet (runs daily)'}
            </span>
          </> : <span className="cv-muted">{snap.packages.length} packages · vulnerabilities unavailable</span>}
        </span>
        {vulnCount > 0 && (
          <button type="button" className={`cv-btn cv-btn--sm ${showVulnOnly ? 'cv-btn--on' : ''}`} aria-pressed={showVulnOnly}
            onClick={() => setShowVulnOnly(v => !v)}>
            {showVulnOnly ? 'Show all' : 'Vulnerable only'}
          </button>
        )}
      </div>

      <input className="cv-input" value={search} onChange={e => setSearch(e.target.value)} placeholder="Filter packages…" aria-label="Filter packages" />

      <div className="cv-tablewrap cv-divided" style={{ maxHeight: 360, overflowY: 'auto' }}>
        {filtered.length === 0 ? (
          <Empty>{rows.length === 0 ? 'No packages collected yet.' : 'No matches.'}</Empty>
        ) : filtered.map((pkg, i) => {
          const vuln = vulnMap.get(pkg.name)
          return (
            <div key={i} className="cv-stack" style={{ padding: '8px 12px', gap: 4 }}>
              <span className="cv-row cv-row--between" style={{ flexWrap: 'nowrap' }}>
                <span className="cv-row" style={{ flexWrap: 'nowrap', minWidth: 0 }}>
                  <span className={`cv-mono ${vuln ? 'cv-t-bad' : ''}`}>{pkg.name}</span>
                  <span className="cv-muted cv-small" style={{ flexShrink: 0 }}>{pkg.version}</span>
                </span>
                <span className="cv-chip cv-chip--muted">{pkg.source}</span>
              </span>
              {vuln && (
                <div className="cv-stack" style={{ gap: 3 }}>
                  {vuln.vulns.map((v, vi) => (
                    <span key={vi} className="cv-row" style={{ flexWrap: 'nowrap', minWidth: 0 }}>
                      <Chip tone={severityTone(v.severity.toLowerCase())}>{v.severity}</Chip>
                      <span className="cv-mono cv-t-info" style={{ flexShrink: 0 }}>{v.id}</span>
                      <span className="cv-muted cv-small" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{v.summary}</span>
                    </span>
                  ))}
                  {vuln.vuln_count > vuln.vulns.length && (
                    <span className="cv-muted cv-small">+{vuln.vuln_count - vuln.vulns.length} more CVEs</span>
                  )}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}

function HostDetail({ snap, onClose }: { snap: HygieneSnapshot; onClose: () => void }) {
  const [tab, setTab] = useState<'overview' | 'packages'>('overview')
  const memPct = snap.mem_total_mb != null && snap.mem_used_mb != null ? Math.round((snap.mem_used_mb / snap.mem_total_mb) * 100) : null

  return (
    <CanvasModal width={760} onClose={onClose} title={<>
      {snap.hostname ?? snap.agent_id.slice(0, 8)}
      <span className="cv-muted cv-small" style={{ fontWeight: 400, marginLeft: 10 }}>
        score <span className={`cv-t-${scoreTone(snap.hygiene_score)}`}>{snap.hygiene_score}</span>{snap.kernel ? ` · ${snap.kernel}` : ''}
      </span>
    </>}>
      <Seg label="Host detail" value={tab} onChange={setTab} options={[
        { value: 'overview', label: 'Overview' },
        { value: 'packages', label: `Packages (${snap.packages.length})` },
      ]} />

      {tab === 'packages' ? <PackagesTab snap={snap} agentId={snap.agent_id} /> : <>
        <section className="cv-stack" style={{ gap: 8 }}>
          <SectionTitle>System</SectionTitle>
          <Rows rows={[
            ['OS', `${snap.os_name ?? '—'} ${snap.os_version ?? ''}`.trim()],
            ['Kernel', snap.kernel ?? '—'],
            ['Arch', snap.arch ?? '—'],
            ['CPUs', snap.cpu_count != null ? String(snap.cpu_count) : '—'],
            ['Uptime', snap.uptime_seconds != null ? `${Math.floor(snap.uptime_seconds / 3600)}h ${Math.floor((snap.uptime_seconds % 3600) / 60)}m` : '—'],
          ]} />
        </section>

        {snap.issues.length > 0 && (
          <section className="cv-stack" style={{ gap: 8 }}>
            <SectionTitle>Issues · {snap.issues.length}</SectionTitle>
            {snap.issues.map((issue: HygieneIssue, i: number) => (
              <div key={i} className={`cv-card ${severityTone(issue.severity) === 'bad' ? 'cv-card--bad' : severityTone(issue.severity) === 'warn' ? 'cv-card--warn' : ''}`} style={{ gap: 6 }}>
                <span className="cv-row">
                  <Chip tone={severityTone(issue.severity)}>{issue.severity}</Chip>
                  <span className="cv-muted cv-small" style={{ textTransform: 'capitalize' }}>{issue.category.replace(/_/g, ' ')}</span>
                </span>
                <span>{issue.message}</span>
              </div>
            ))}
          </section>
        )}

        {snap.network && <NetworkSection net={snap.network} />}

        {snap.disk_partitions.length > 0 && (
          <section className="cv-stack" style={{ gap: 10 }}>
            <SectionTitle>Disk usage</SectionTitle>
            {snap.disk_partitions.map((p: DiskPartition, i: number) => (
              <Usage key={i} label={p.mount} pct={p.use_pct} detail={`${fmtBytes(p.used_mb)} / ${fmtBytes(p.total_mb)}`} />
            ))}
          </section>
        )}

        {memPct != null && (
          <section className="cv-stack" style={{ gap: 10 }}>
            <SectionTitle>Memory</SectionTitle>
            <Usage label="RAM" pct={memPct} detail={`${fmtBytes(snap.mem_used_mb)} / ${fmtBytes(snap.mem_total_mb)}`} />
          </section>
        )}

        {snap.open_ports.length > 0 && (
          <section className="cv-stack" style={{ gap: 8 }}>
            <SectionTitle>Listening ports · {snap.open_ports.length}</SectionTitle>
            <div className="cv-row" style={{ gap: 6 }}>
              {snap.open_ports.slice()
                .sort((a: OpenPort, b: OpenPort) => (riskyExposed(b) ? 2 : exposed(b) ? 1 : 0) - (riskyExposed(a) ? 2 : exposed(a) ? 1 : 0))
                .map((p: OpenPort, i: number) => <PortTag key={i} port={p} />)}
            </div>
          </section>
        )}

        {snap.users.length > 0 && (
          <section className="cv-stack" style={{ gap: 8 }}>
            <SectionTitle>Local users · {snap.users.length}</SectionTitle>
            <div className="cv-kv">
              {snap.users.map((u, i) => (
                <div key={i}>
                  <span className={`cv-mono ${u.uid === 0 ? 'cv-t-bad' : ''}`} style={{ color: u.uid === 0 ? undefined : '#E8ECF2' }}>{u.name}</span>
                  <span className="cv-mono">uid {u.uid} · {u.shell.split('/').pop()}</span>
                </div>
              ))}
            </div>
          </section>
        )}
      </>}
    </CanvasModal>
  )
}

function HostCard({ snap, onClick }: { snap: HygieneSnapshot; onClick: () => void }) {
  const memPct = snap.mem_total_mb && snap.mem_used_mb ? Math.round((snap.mem_used_mb / snap.mem_total_mb) * 100) : null
  const ips = hostIPs(snap.network)

  return (
    <button type="button" className="cv-card cv-hostcard" onClick={onClick} aria-label={`Open ${snap.hostname ?? snap.agent_id.slice(0, 8)}`}>
      <span className="cv-row cv-row--between" style={{ flexWrap: 'nowrap', alignItems: 'flex-start' }}>
        <span className="cv-stack" style={{ gap: 2 }}>
          <strong style={{ fontSize: 14, overflowWrap: 'anywhere' }}>{snap.hostname ?? snap.agent_id.slice(0, 8)}</strong>
          <span className="cv-muted cv-small">{[snap.os_name, snap.os_version, snap.arch].filter(Boolean).join(' · ')}</span>
          {ips.length > 0 && (
            <span className="cv-mono cv-dim" title={snap.network?.seen_from ? `Reports from ${snap.network.seen_from}` : undefined}>
              {ips.join(' · ')}{snap.network?.fqdn ? ` · ${snap.network.fqdn}` : ''}
            </span>
          )}
        </span>
        <span className={`cv-score cv-t-${scoreTone(snap.hygiene_score)}`} title="Hygiene score">{snap.hygiene_score}</span>
      </span>

      {memPct != null && (
        <span className="cv-stack" style={{ gap: 4 }}>
          <span className="cv-row cv-row--between cv-small" style={{ flexWrap: 'nowrap' }}>
            <span className="cv-muted">Memory</span>
            <span className={usageTone(memPct) === 'good' ? 'cv-dim' : `cv-t-${usageTone(memPct)}`}>
              {memPct}% · {fmtBytes(snap.mem_used_mb)} / {fmtBytes(snap.mem_total_mb)}
            </span>
          </span>
          <Meter value={memPct} tone={usageTone(memPct)} />
        </span>
      )}

      {snap.issues.length > 0 && (
        <span className="cv-row" style={{ gap: 4 }}>
          {snap.issues.slice(0, 3).map((issue, i) => <Chip key={i} tone={severityTone(issue.severity)}>{issue.category.replace(/_/g, ' ')}</Chip>)}
          {snap.issues.length > 3 && <span className="cv-muted cv-small">+{snap.issues.length - 3} more</span>}
        </span>
      )}

      <span className="cv-muted cv-small">
        {snap.packages.length > 0 ? `${snap.packages.length} packages · ` : ''}{new Date(snap.collected_at).toLocaleString()}
      </span>
    </button>
  )
}

interface VulnSummary { cves: number; by_priority: Record<string, number>; kev: number; hosts: number }
interface VulnItem { cve_id: string; title: string | null; priority: string; kev: boolean; hosts: number; hostnames: string[]; packages: string[]; fixes: string[] }

const SEV_WEIGHT: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 }

function postureTone(score: number): Tone {
  return score >= 80 ? 'good' : score >= 60 ? 'yellow' : 'warn'
}

export default function HygienePage() {
  const { data: snapshots = [], isLoading, isError } = useHygieneLatest()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const vulns = useQuery<{ summary: VulnSummary; items: VulnItem[] }>({
    queryKey: ['vulnerabilities', 'posture'],
    queryFn: () => api.get('/api/vulnerabilities', { params: { limit: 6 } }).then(r => r.data),
    retry: false,
    staleTime: 5 * 60_000,
  })
  const fim = useFimEvents()
  const selected = snapshots.find(s => s.agent_id === selectedId) ?? null

  const avgScore = snapshots.length ? Math.round(snapshots.reduce((acc, s) => acc + s.hygiene_score, 0) / snapshots.length) : null
  const failing = snapshots.reduce((acc, s) => acc + s.issues.length, 0)
  const latestScan = snapshots.reduce<string | null>((max, s) => !max || s.collected_at > max ? s.collected_at : max, null)

  // Category score: share of hosts with no finding in that category.
  const categories = useMemo(() => {
    const names = [...new Set(snapshots.flatMap(s => s.issues.map(i => i.category)))]
    return names.map(name => ({
      name,
      score: Math.round((snapshots.filter(s => !s.issues.some(i => i.category === name)).length / Math.max(1, snapshots.length)) * 100),
    })).sort((a, b) => a.score - b.score).slice(0, 6)
  }, [snapshots])

  // Fix first: configuration findings grouped by message, and the top CVEs, ranked by severity × hosts.
  const fixes = useMemo(() => {
    const byMessage = new Map<string, { title: string; category: string; severity: string; hosts: Set<string> }>()
    for (const snap of snapshots) {
      for (const issue of snap.issues) {
        const entry = byMessage.get(issue.message) ?? { title: issue.message, category: issue.category, severity: issue.severity, hosts: new Set<string>() }
        entry.hosts.add(snap.hostname ?? snap.agent_id)
        if ((SEV_WEIGHT[issue.severity] ?? 0) > (SEV_WEIGHT[entry.severity] ?? 0)) entry.severity = issue.severity
        byMessage.set(issue.message, entry)
      }
    }
    const config = [...byMessage.values()].map(e => ({
      key: `cfg-${e.title}`, title: e.title, detail: e.category, type: 'Configuration', tone: 'info' as Tone,
      hosts: e.hosts.size, severity: e.severity, rank: (SEV_WEIGHT[e.severity] ?? 1) * e.hosts.size, href: undefined as string | undefined,
    }))
    const cves = (vulns.data?.items ?? []).map(v => ({
      key: `cve-${v.cve_id}`, title: v.title ? `${v.cve_id} · ${v.title}` : v.cve_id,
      detail: `${v.packages.slice(0, 2).join(', ')}${v.fixes.length ? ` · fix: ${v.fixes.slice(0, 2).join(', ')}` : ''}${v.kev ? ' · known exploited' : ''}`,
      type: 'Vulnerability', tone: 'bad' as Tone, hosts: v.hosts, severity: v.priority,
      rank: ((SEV_WEIGHT[v.priority] ?? 1) + (v.kev ? 2 : 0)) * v.hosts, href: `/vulnerabilities?q=${encodeURIComponent(v.cve_id)}`,
    }))
    return [...cves, ...config].sort((a, b) => b.rank - a.rank).slice(0, 8)
  }, [snapshots, vulns.data])

  const since = Date.now() - 86_400_000
  const recentFim = (fim.data ?? []).filter(e => Date.parse(e.detected_at) >= since)
  const hostOf = (agentId: string) => snapshots.find(s => s.agent_id === agentId)?.hostname ?? agentId.slice(0, 8)
  const byPriority = vulns.data?.summary.by_priority ?? {}

  return (
    <CanvasPage>
      <CanvasHeader
        title="Security posture"
        sub={`Configuration checks, vulnerabilities and file integrity from ${snapshots.length} agents${latestScan ? ` · last snapshot ${format(new Date(latestScan), 'HH:mm')}` : ''}`}
        counts={{ '/hygiene': failing || null, '/vulnerabilities': byPriority.critical ?? null, '/fim': recentFim.length || null }}
        actions={<>
          <ScanNowButton />
          <Link className="cv-btn" to="/vulnerabilities">Scan for vulnerabilities</Link>
        </>}
      />
      <div className="cv-body">
        {isLoading ? <Empty>Loading posture…</Empty> : isError ? <Empty>Could not load hygiene snapshots.</Empty> : snapshots.length === 0 ? (
          <Empty>No hygiene data yet. Agents send their first snapshot 30 seconds after enrollment.</Empty>
        ) : <>
          <div className="cv-cols">
            <section className="cv-card" style={{ flex: '1 1 300px', maxWidth: 380 }}>
              <h2>Posture score</h2>
              <p style={{ margin: 0 }}>
                <span className={`cv-t-${postureTone(avgScore ?? 0)}`} style={{ fontSize: 40, fontWeight: 600, fontVariantNumeric: 'tabular-nums' }}>{avgScore}</span>
                <span className="cv-muted" style={{ fontSize: 18 }}> / 100</span>
              </p>
              <span className="cv-muted cv-small">Average of {snapshots.length} host scores · {failing} findings open</span>
              <div className="cv-stack" style={{ gap: 10, marginTop: 6 }}>
                {categories.map(c => (
                  <div key={c.name} className="cv-stack" style={{ gap: 4 }}>
                    <span className="cv-row cv-row--between"><span className="cv-dim" style={{ textTransform: 'capitalize' }}>{c.name.replace(/_/g, ' ')}</span><span className="cv-mono">{c.score}</span></span>
                    <Meter value={c.score} tone={postureTone(c.score)} />
                  </div>
                ))}
                {categories.length === 0 && <span className="cv-t-good cv-small">No failing checks.</span>}
              </div>
            </section>
            <section className="cv-main" aria-label="Fix first">
              <div className="cv-row cv-row--between"><h2 className="cv-h2">Fix first · ranked by severity and reach</h2><Link to="/vulnerabilities">All vulnerabilities</Link></div>
              <div className="cv-tablewrap">
                <table className="cv-table" style={{ minWidth: 560 }}>
                  <thead><tr><th>Finding</th><th>Type</th><th className="is-num">Hosts</th><th>Severity</th></tr></thead>
                  <tbody>
                    {fixes.map(f => (
                      <tr key={f.key}>
                        <td>
                          <div className="cv-stack">
                            {f.href ? <Link to={f.href} style={{ color: '#E8ECF2', fontWeight: 500 }}>{f.title}</Link> : <span style={{ fontWeight: 500 }}>{f.title}</span>}
                            {f.detail && <span className="cv-muted cv-small" style={{ textTransform: f.type === 'Configuration' ? 'capitalize' : undefined }}>{f.detail.replace(/_/g, ' ')}</span>}
                          </div>
                        </td>
                        <td><Chip tone={f.tone}>{f.type}</Chip></td>
                        <td className="is-num">{f.hosts}</td>
                        <td><Chip tone={severityTone(f.severity)}>{f.severity}</Chip></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {fixes.length === 0 && <Empty>Nothing to fix right now.</Empty>}
              </div>
            </section>
          </div>

          <div className="cv-cols">
            <section className="cv-card" style={{ flex: '1 1 320px' }}>
              <div className="cv-card__head"><h2>Vulnerabilities by priority</h2><Link to="/vulnerabilities">Open</Link></div>
              {vulns.data ? <div className="cv-row" style={{ gap: 22 }}>
                {(['critical', 'high', 'medium', 'low'] as const).map(p => (
                  <span key={p} className="cv-stack">
                    <strong className={`cv-t-${severityTone(p)}`} style={{ fontSize: 22 }}>{byPriority[p] ?? 0}</strong>
                    <span className="cv-muted cv-small" style={{ textTransform: 'capitalize' }}>{p}{p === 'critical' && vulns.data.summary.kev ? ` · ${vulns.data.summary.kev} known exploited` : ''}</span>
                  </span>
                ))}
              </div> : <span className="cv-muted cv-small">{vulns.isError ? 'Vulnerability data unavailable.' : 'Loading…'}</span>}
            </section>
            <section className="cv-card" style={{ flex: '1 1 320px' }}>
              <div className="cv-card__head"><h2>File integrity, last 24 h</h2><Link to="/fim">Open</Link></div>
              <div className="cv-kv">
                {recentFim.slice(0, 5).map(e => (
                  <div key={e.id}>
                    <span className="cv-mono" style={{ color: '#C9D0DB', overflowWrap: 'anywhere', textAlign: 'left' }}>{e.path}</span>
                    <span className={e.event_type === 'CREATE' ? 'cv-t-bad' : e.event_type === 'MODIFY' ? 'cv-t-warn' : 'cv-dim'} style={{ whiteSpace: 'nowrap' }}>
                      {e.event_type.toLowerCase()} · {hostOf(e.agent_id)}
                    </span>
                  </div>
                ))}
                {recentFim.length === 0 && <span className="cv-muted cv-small">No watched file changed in the last 24 h.</span>}
              </div>
            </section>
          </div>

          <CisControls />

          <SectionTitle>Hosts · {snapshots.length}</SectionTitle>
          <div className="cv-grid">
            {snapshots.map(snap => <HostCard key={snap.agent_id} snap={snap} onClick={() => setSelectedId(snap.agent_id)} />)}
          </div>
          {selected && <HostDetail snap={selected} onClose={() => setSelectedId(null)} />}
        </>}
      </div>
    </CanvasPage>
  )
}
