import { Link } from 'react-router-dom'
import { RefreshCw } from 'lucide-react'
import { CanvasHeader, CanvasPage, Chip, KpiStrip, severityTone } from '@/components/canvas/Canvas'
import { useAuthStore } from '@/stores/auth'
import { WhitelistButton } from '@/components/WhitelistButton'
import {
  DIRECTION_LABEL, FilterRow, SOURCE_LABEL, STALE_MS, Timeline, TopList, ago, flag, formatBytes, hostLink, hostnameOf, num, ruleLine,
  service, useDetections, useExporters, useFilters, useSummary, useTabs, windowLabel,
} from './shared'

export default function NetworkOverviewPage() {
  const isAdmin = useAuthStore(s => s.hasRole('admin'))
  const { filters, set, params, query } = useFilters()
  const tabs = useTabs(query)
  const summary = useSummary(params)
  const detections = useDetections(filters.hours)
  const exporters = useExporters()
  const s = summary.data
  const outbound = s?.directions.find(d => d.key === 'outbound')?.bytes ?? 0
  const alertTotal = detections.data?.rules.reduce((n, r) => n + r.alerts, 0) ?? 0
  const exporterList = exporters.data?.exporters ?? []
  const stale = exporterList.filter(x => !x.last_seen || Date.now() - new Date(x.last_seen).getTime() > STALE_MS)
  const refresh = () => { void summary.refetch(); void detections.refetch(); void exporters.refetch() }
  const named = (r: { key: string | number }) => {
    const host = hostnameOf(s?.agents, String(r.key))
    return host ? `${r.key} · ${host}` : String(r.key)
  }

  return <CanvasPage>
    <CanvasHeader title="Network flows" tabs={tabs}
      sub="NetFlow and IPFIX from routers, switches and firewalls: who talks to whom, on which service, and how much"
      actions={<>
        {summary.isFetching && <span className="cv-muted cv-small">Updating…</span>}
        <button type="button" className="cv-btn" onClick={refresh}><RefreshCw size={14} /> Refresh</button>
        <Link className="cv-btn" to="/network-exporters">Add exporter</Link>
      </>} />
    <div className="cv-pane">
      <KpiStrip items={[
        { label: 'Traffic', value: s ? formatBytes(s.bytes) : '–', note: s ? `${num(s.packets)} packets · ${windowLabel(filters.hours)}` : windowLabel(filters.hours) },
        { label: 'To the internet', value: s ? formatBytes(outbound) : '–', note: s && s.bytes ? `${Math.round((outbound / s.bytes) * 100)}% of traffic` : 'internal → internet', tone: 'info' },
        { label: 'Flows', value: s ? num(s.flows) : '–', note: 'one-way flow records' },
        { label: 'Sending hosts', value: s ? num(s.hosts) : '–', note: 'distinct source addresses' },
        { label: 'Threat-intel hits', value: s ? num(s.threats.flows) : '–', note: s?.threats.ips.length ? `${s.threats.ips.length} listed address${s.threats.ips.length === 1 ? '' : 'es'}` : 'no listed address seen', tone: s?.threats.flows ? 'bad' : 'muted' },
        { label: 'Flow alerts', value: detections.data ? num(alertTotal) : '–', note: alertTotal ? 'threat intel, exfiltration, scans' : 'none in this window', tone: alertTotal ? 'warn' : 'muted' },
      ]} />

      <FilterRow filters={filters} set={set} exporters={exporterList} />

      {summary.isError ? <section className="cv-card cv-card--bad"><p className="cv-t-bad" style={{ margin: 0 }}>Could not load network flows.</p>
        <div><button type="button" className="cv-btn cv-btn--sm" onClick={() => { void summary.refetch() }}>Try again</button></div></section> :
        <div className="cv-cols">
          <div className="cv-main">
            <section className="cv-card">
              <div className="cv-h3row"><h3 className="cv-h3">Traffic over time</h3>
                <span className="cv-muted cv-small">bytes per {s?.interval ?? '…'} · hover a bar</span></div>
              {s ? <Timeline rows={s.timeline} interval={s.interval} /> : <p className="cv-empty">Loading…</p>}
            </section>
            <div className="netflow-grid">
              <TopList title="Top sources" note="by bytes sent" rows={s?.sources ?? []} href={r => hostLink(String(r.key), query)} label={named} />
              <TopList title="Top destinations" note="by bytes received" rows={s?.destinations ?? []} href={r => hostLink(String(r.key), query)} label={named} />
              <TopList title="Top services" note="click to filter" rows={s?.ports ?? []} label={r => service(r.proto, r.key)} onPick={r => set({ port: String(r.key) })} />
              <TopList title="Direction" note="click to filter" rows={s?.directions ?? []} label={r => DIRECTION_LABEL[String(r.key)] ?? String(r.key)} onPick={r => set({ direction: String(r.key) })} />
              <TopList title="Countries" note="of the remote end · click to filter" rows={s?.countries ?? []}
                label={r => `${flag(String(r.key))} ${r.name || r.key}`} onPick={r => set({ country: String(r.key) })}
                empty="No country yet: flows to the internet get one once GeoIP is loaded." />
              <TopList title="Networks" note="who owns the remote address · click to filter" rows={s?.networks ?? []}
                label={r => `${r.name || 'Unknown'} · AS${r.key}`} onPick={r => set({ asn: String(r.key) })} />
              {(s?.interfaces_in.length || s?.interfaces_out.length) ? <>
                <TopList title="Interfaces in" note="where traffic entered the exporter · click to filter" rows={s.interfaces_in}
                  onPick={r => set({ iface: String(r.key) })} />
                <TopList title="Interfaces out" note="where it left · click to filter" rows={s.interfaces_out}
                  onPick={r => set({ iface: String(r.key) })} />
              </> : null}
            </div>
            <div className="cv-row cv-row--between">
              <span className="cv-muted cv-small">Every conversation in this window, largest first</span>
              <Link className="cv-btn cv-btn--sm" to={`/network-conversations${query}`}>Open conversations</Link>
            </div>
          </div>

          <aside className="cv-side" aria-label="Detections and exporters">
            <section className={`cv-card${s?.threats.ips.length ? ' cv-card--bad' : ''}`}>
              <div className="cv-h3row"><h3 className="cv-h3">Threat intel</h3>
                {s?.threats.ips.length ? <button type="button" className="cv-btn cv-btn--link cv-small" onClick={() => set({ threat: '1' })}>Show these flows</button> : null}</div>
              {!s?.threats.ips.length ? <p className="cv-empty" style={{ padding: '8px 0' }}>No flow to or from a listed address {windowLabel(filters.hours)}. Flows are checked against the IP blocklist and threat feeds.</p> :
                <ul className="netflow-alerts">{s.threats.ips.map(t => <li key={String(t.key)}>
                  <Link to={hostLink(String(t.key), query)} className="cv-list__title cv-mono" style={{ color: '#E8ECF2' }}>{String(t.key)}</Link>
                  <span className="cv-list__meta"><span>{SOURCE_LABEL[t.source] ?? t.source}</span><span>{formatBytes(t.bytes)} · {num(t.flows)} flows</span></span>
                  {t.reason && <span className="cv-muted cv-small">{t.reason}</span>}
                  <span className="cv-row" style={{ gap: 8, marginTop: 4 }}>
                    {t.whitelisted === 'silence' ? <Chip tone="good">Whitelisted · no alerts</Chip>
                      : <WhitelistButton value={String(t.key)} mode="silence"
                        reason={`Trusted from Network flows threat intel${t.reason ? `: ${t.reason}` : ''}`.slice(0, 500)} />}
                  </span>
                </li>)}</ul>}
              {isAdmin && <Link className="cv-btn cv-btn--link cv-small" to="/ip-blocklist">Manage the IP blocklist</Link>}
              {s?.threats.ips.some(t => t.whitelisted) && <Link className="cv-btn cv-btn--link cv-small" to="/ioc-whitelist">Manage the whitelist</Link>}
            </section>

            <section className="cv-card">
              <div className="cv-h3row"><h3 className="cv-h3">Detections</h3>
                {detections.data && <Chip tone={detections.data.enabled ? 'good' : 'muted'}>{detections.data.enabled ? 'On' : 'Off'}</Chip>}</div>
              {(detections.data?.rules ?? []).map(r => <div key={r.key} className="netflow-rule">
                <div className="cv-row cv-row--between" style={{ flexWrap: 'nowrap' }}>
                  <span style={{ fontWeight: 500 }}>{r.title}</span>
                  {r.alerts ? <Chip tone={severityTone(r.severity)}>{r.alerts} alert{r.alerts === 1 ? '' : 's'}</Chip> : <span className="cv-muted cv-small">{r.active ? 'quiet' : 'off'}</span>}
                </div>
                <span className="cv-muted cv-small">{ruleLine(r)} · {r.mitre}</span>
              </div>)}
              {isAdmin && <Link className="cv-btn cv-btn--link cv-small" to="/settings">Change thresholds in Settings</Link>}
            </section>

            <section className="cv-card">
              <div className="cv-h3row"><h3 className="cv-h3">Recent flow alerts</h3><Link className="cv-btn cv-btn--link cv-small" to="/alerts">All alerts</Link></div>
              {!detections.data?.recent.length ? <p className="cv-empty" style={{ padding: '8px 0' }}>No flow alerts {windowLabel(filters.hours)}.</p> :
                <ul className="netflow-alerts">{detections.data.recent.slice(0, 6).map(a => <li key={a.id}>
                  <Link to={`/alerts/${a.id}`} className="cv-list__title" style={{ color: '#E8ECF2' }}>{a.title.replace(/^\[NetFlow\]\s*/, '')}</Link>
                  <span className="cv-list__meta"><Chip tone={severityTone(a.severity)}>{a.severity}</Chip><span>{ago(a.created_at)}</span><span>{a.status.replace(/_/g, ' ')}</span></span>
                </li>)}</ul>}
            </section>

            <section className="cv-card">
              <div className="cv-h3row"><h3 className="cv-h3">Exporters</h3><Link className="cv-btn cv-btn--link cv-small" to="/network-exporters">Manage</Link></div>
              <div className="cv-kv">
                <div><span>Reporting</span><span>{exporterList.length - stale.length} of {exporterList.length}</span></div>
                <div><span>Silent over 15 min</span><span className={stale.length ? 'cv-t-warn' : undefined}>{stale.length ? stale.map(x => x.name).join(', ') : 'none'}</span></div>
                {(exporters.data?.unknown.length ?? 0) > 0 && <div><span>Unregistered, dropped</span><span className="cv-t-warn">{exporters.data!.unknown.length}</span></div>}
              </div>
            </section>
          </aside>
        </div>}
    </div>
  </CanvasPage>
}
