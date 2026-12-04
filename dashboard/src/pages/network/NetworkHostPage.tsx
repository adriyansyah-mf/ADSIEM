import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, RefreshCw } from 'lucide-react'
import { WhitelistButton } from '@/components/WhitelistButton'
import { CanvasHeader, CanvasPage, Chip, KpiStrip, severityTone } from '@/components/canvas/Canvas'
import {
  FilterRow, FlowTable, SOURCE_LABEL, Timeline, TopList, agentLink, ago, flag, formatBytes, hostLink, hostnameOf, num, service, useDetections,
  useExporters, useFilters, useFlows, useSummary, useTabs, windowLabel,
} from './shared'


export default function NetworkHostPage() {
  const { ip = '' } = useParams<{ ip: string }>()
  const { filters, set, params, query } = useFilters()
  const tabs = useTabs(query)
  const scoped = { ...params, ip }
  const sent = useSummary(scoped, { side: 'src' })
  const received = useSummary(scoped, { side: 'dst' })
  const flows = useFlows(scoped, { size: 100 })
  const detections = useDetections(filters.hours, ip)
  const exporters = useExporters()
  const out = sent.data, inn = received.data
  const alerts = detections.data?.recent ?? []
  const peers = new Set([...(out?.destinations ?? []).map(r => String(r.key)), ...(inn?.sources ?? []).map(r => String(r.key))])
  // the collector stamps the far end with its country and network, and either end with threat intel
  const items = flows.data?.items ?? []
  const asRemote = items.find(f => f.remote_ip === ip)
  const listed = items.find(f => f.ioc_ip === ip)
  const internal = items.length ? !asRemote : null
  const agentMap = { ...out?.agents, ...inn?.agents, ...flows.data?.agents }
  const self = agentMap[ip] ?? []
  const named = (r: { key: string | number }) => {
    const host = hostnameOf(agentMap, String(r.key))
    return host ? `${r.key} · ${host}` : String(r.key)
  }
  const refresh = () => { void sent.refetch(); void received.refetch(); void flows.refetch(); void detections.refetch() }

  return <CanvasPage>
    <CanvasHeader title={<span className="cv-mono" style={{ fontSize: 'inherit' }}>{ip}</span>} crumb={`Host ${ip}`} tabs={tabs}
      sub={<>{internal === null ? 'Address' : internal ? 'Internal address' : <>External address
        {asRemote?.remote_country && <> in <span aria-hidden="true">{flag(asRemote.remote_country)} </span>{asRemote.remote_country_name ?? asRemote.remote_country}</>}
        {asRemote?.remote_org && <> · {asRemote.remote_org} (AS{asRemote.remote_asn})</>}</>}
        {self.length > 0 && <> · agent {self.map((a, i) => <span key={a.id}>{i ? ', ' : ''}<Link to={agentLink(a)}>{a.hostname}</Link></span>)}</>}
        {' '}· what it sent, what reached it, and its flow alerts, {windowLabel(filters.hours)}</>}
      actions={<>
        <Link className="cv-btn" to={`/network-flows${query}`}><ArrowLeft size={14} /> Overview</Link>
        <button type="button" className="cv-btn" onClick={refresh}><RefreshCw size={14} /> Refresh</button>
      </>} />
    <div className="cv-pane">
      <KpiStrip items={[
        { label: 'Sent', value: out ? formatBytes(out.bytes) : '–', note: out ? `${num(out.flows)} flows as source` : '' },
        { label: 'Received', value: inn ? formatBytes(inn.bytes) : '–', note: inn ? `${num(inn.flows)} flows as destination` : '' },
        { label: 'Peers', value: out && inn ? (peers.size >= 20 ? '20+' : String(peers.size)) : '–', note: 'addresses it exchanged traffic with' },
        { label: 'Flow alerts', value: detections.data ? String(alerts.length) : '–', note: alerts.length ? 'raised for this address' : 'none in this window', tone: alerts.length ? 'warn' : 'muted' },
      ]} />

      {listed && <section className="cv-card cv-card--bad">
        <p className="cv-t-bad" style={{ margin: 0 }}><strong>Threat intel:</strong> {ip} is in {listed.ioc_cidr} on the {SOURCE_LABEL[listed.ioc_source ?? ''] ?? listed.ioc_source}{listed.ioc_reason ? ` (${listed.ioc_reason})` : ''}.</p>
        <div className="cv-row" style={{ gap: 8, marginTop: 8, alignItems: 'center' }}>
          <WhitelistButton value={ip} mode="silence" reason={`Trusted from Network flows host ${ip}${listed.ioc_reason ? `: ${listed.ioc_reason}` : ''}`.slice(0, 500)} />
          <span className="cv-muted cv-small">A trusted address raises no alert and its new flows are no longer marked.</span>
        </div>
      </section>}

      <FilterRow filters={filters} set={set} exporters={exporters.data?.exporters ?? []} showIp={false} />

      <div className="cv-cols">
        <div className="cv-main">
          <section className="cv-card">
            <div className="cv-h3row"><h3 className="cv-h3">Sent</h3><span className="cv-muted cv-small">bytes per {out?.interval ?? '…'} with {ip} as source</span></div>
            {out ? <Timeline rows={out.timeline} interval={out.interval} height={150} /> : <p className="cv-empty">Loading…</p>}
          </section>
          <section className="cv-card">
            <div className="cv-h3row"><h3 className="cv-h3">Received</h3><span className="cv-muted cv-small">bytes per {inn?.interval ?? '…'} with {ip} as destination</span></div>
            {inn ? <Timeline rows={inn.timeline} interval={inn.interval} height={150} /> : <p className="cv-empty">Loading…</p>}
          </section>
          <div className="netflow-grid">
            <TopList title="Talks to" note="bytes sent" rows={out?.destinations ?? []} href={r => hostLink(String(r.key), query)} label={named} />
            <TopList title="Services it uses" note="click to filter" rows={out?.ports ?? []} label={r => service(r.proto, r.key)} onPick={r => set({ port: String(r.key) })} />
            <TopList title="Reached by" note="bytes received" rows={inn?.sources ?? []} href={r => hostLink(String(r.key), query)} label={named} />
            <TopList title="Services it answers" note="click to filter" rows={inn?.ports ?? []} label={r => service(r.proto, r.key)} onPick={r => set({ port: String(r.key) })} />
          </div>
        </div>
        <aside className="cv-side" aria-label="Alerts for this address">
          <section className="cv-card">
            <div className="cv-h3row"><h3 className="cv-h3">Flow alerts</h3></div>
            {!alerts.length ? <p className="cv-empty" style={{ padding: '8px 0' }}>No flow alerts for {ip} {windowLabel(filters.hours)}.</p> :
              <ul className="netflow-alerts">{alerts.map(a => <li key={a.id}>
                <Link to={`/alerts/${a.id}`} className="cv-list__title" style={{ color: '#E8ECF2' }}>{a.title.replace(/^\[NetFlow\]\s*/, '')}</Link>
                <span className="cv-list__meta"><Chip tone={severityTone(a.severity)}>{a.severity}</Chip><span>{ago(a.created_at)}</span><span>{a.status.replace(/_/g, ' ')}</span></span>
              </li>)}</ul>}
          </section>
          <section className="cv-card">
            <div className="cv-h3row"><h3 className="cv-h3">Pivot</h3></div>
            <div className="cv-stack" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <Link className="cv-btn cv-btn--sm" to={`/network-conversations?ip=${encodeURIComponent(ip)}${filters.hours !== 24 ? `&hours=${filters.hours}` : ''}`}>All conversations of {ip}</Link>
              <Link className="cv-btn cv-btn--sm" to={`/alerts?view=all&source_ip=${encodeURIComponent(ip)}`}>All alerts from {ip}</Link>
              <Link className="cv-btn cv-btn--sm" to={`/events?q=${encodeURIComponent(`source_ip:${ip}`)}&range=7d`}>Log events from {ip}</Link>
            </div>
          </section>
        </aside>
      </div>

      <div className="cv-h3row"><h3 className="cv-h3">Largest conversations</h3><span className="cv-muted cv-small">{flows.data ? `${num(flows.data.total)} conversation-minutes` : ''}</span></div>
      <FlowTable rows={flows.data?.items ?? []} agents={agentMap} loading={flows.isLoading} error={flows.isError} />
    </div>
  </CanvasPage>
}
