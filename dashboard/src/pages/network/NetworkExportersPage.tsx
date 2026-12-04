import { useState } from 'react'
import { Link } from 'react-router-dom'
import { RefreshCw } from 'lucide-react'
import { CanvasHeader, CanvasPage, Chip, KpiStrip, Seg } from '@/components/canvas/Canvas'
import { useAuthStore } from '@/stores/auth'
import { STALE_MS, VERSION_LABEL, ago, formatBytes, num, useExporters, useFilters, useTabs } from './shared'

type Vendor = 'fortigate' | 'cisco' | 'mikrotik' | 'juniper'
const GUIDES: Record<Vendor, { label: string; note: string; config: string }> = {
  fortigate: {
    label: 'FortiGate',
    note: 'FortiOS 7.4+, NetFlow v9. The timeouts matter: by default FortiOS sends its template and long flows only every 30 minutes, so nothing shows for half an hour. Put the sampler on the WAN interface for internet traffic, and on a logical interface (VLAN, hard-switch) for traffic between segments, not on its member ports. On FortiOS 7.0/7.2 the collector is set directly (set collector-ip) without the collectors block. Traffic offloaded to the NP processor between ports of one hard-switch is not exported.',
    config: `config system netflow
    config collectors
        edit 1
            set collector-ip <SIEM IP>
            set collector-port 2055
            # set source-ip <FortiGate address the SIEM registered>
        next
    end
    set template-tx-timeout 60
    set active-flow-timeout 60
end
config system interface
    edit "wan1"
        set netflow-sampler both
    next
end`,
  },
  cisco: {
    label: 'Cisco IOS', note: 'Flexible NetFlow, v9. Apply the monitor to each interface to watch.',
    config: `flow exporter SIEM
 destination <SIEM IP>
 transport udp 2055
 export-protocol netflow-v9
flow monitor SIEM-MON
 exporter SIEM
 record netflow ipv4 original-input
interface GigabitEthernet0/0
 ip flow monitor SIEM-MON input`,
  },
  mikrotik: {
    label: 'MikroTik', note: 'RouterOS Traffic Flow, v9.',
    config: `/ip traffic-flow set enabled=yes interfaces=all
/ip traffic-flow target add dst-address=<SIEM IP> port=2055 version=9`,
  },
  juniper: {
    label: 'Juniper', note: 'Junos inline J-Flow, IPFIX to port 4739.',
    config: `set services flow-monitoring version-ipfix template SIEM ipv4-template
set forwarding-options sampling instance SIEM input rate 1
set forwarding-options sampling instance SIEM family inet output flow-server <SIEM IP> port 4739
set forwarding-options sampling instance SIEM family inet output flow-server <SIEM IP> version-ipfix template SIEM
set interfaces ge-0/0/0 unit 0 family inet sampling input`,
  },
}

export default function NetworkExportersPage() {
  const isSuperadmin = useAuthStore(s => s.user?.role === 'superadmin')
  const { query } = useFilters()
  const tabs = useTabs(query)
  const exporters = useExporters()
  const [vendor, setVendor] = useState<Vendor>('fortigate')
  const list = exporters.data?.exporters ?? []
  const unknown = exporters.data?.unknown ?? []
  const isStale = (iso: string | null) => !iso || Date.now() - new Date(iso).getTime() > STALE_MS
  const reporting = list.filter(x => !isStale(x.last_seen)).length
  const guide = GUIDES[vendor]

  return <CanvasPage>
    <CanvasHeader title="Network flows" tabs={tabs}
      sub="Devices that export NetFlow or IPFIX here. A device is accepted once its address is registered under Syslog devices"
      actions={<>
        <button type="button" className="cv-btn" onClick={() => { void exporters.refetch() }}><RefreshCw size={14} /> Refresh</button>
        <Link className="cv-btn cv-btn--primary" to="/syslog">Register a device</Link>
      </>} />
    <div className="cv-pane">
      <KpiStrip items={[
        { label: 'Exporters', value: exporters.data ? String(list.length) : '–', note: 'heard from in 7 days' },
        { label: 'Reporting now', value: exporters.data ? String(reporting) : '–', note: list.length - reporting ? `${list.length - reporting} silent over 15 min` : 'all sending', tone: list.length - reporting ? 'warn' : 'good' },
        { label: 'Flows received', value: exporters.data ? num(list.reduce((n, x) => n + x.flows, 0)) : '–', note: formatBytes(list.reduce((n, x) => n + x.bytes, 0)) + ' described' },
        ...(isSuperadmin ? [{ label: 'Dropped senders', value: exporters.data ? String(unknown.length) : '–', note: 'unregistered addresses', tone: unknown.length ? 'warn' as const : 'muted' as const }] : []),
      ]} />

      <div className="cv-cols">
        <div className="cv-main">
          <div className="cv-tablewrap">
            <table className="cv-table" style={{ minWidth: 640 }}>
              <thead><tr><th>Status</th><th>Device</th><th>Address</th><th>Format</th><th className="is-num">Flows</th><th className="is-num">Traffic</th><th>Last flow</th></tr></thead>
              <tbody>{list.map(x => <tr key={x.ip}>
                <td>{isStale(x.last_seen) ? <Chip tone="warn">Silent</Chip> : <Chip tone="good">Reporting</Chip>}</td>
                <td style={{ fontWeight: 500 }}>{x.name}</td>
                <td className="cv-mono">{x.ip}</td>
                <td className="cv-dim cv-small">{x.version ? VERSION_LABEL[x.version] ?? `v${x.version}` : '—'}</td>
                <td className="is-num">{num(x.flows)}</td>
                <td className="is-num cv-dim">{formatBytes(x.bytes)}</td>
                <td className="cv-dim cv-small" style={{ whiteSpace: 'nowrap' }}>{ago(x.last_seen)}</td>
              </tr>)}</tbody>
            </table>
            {exporters.isLoading && <p className="cv-empty">Loading exporters…</p>}
            {exporters.isError && <p className="cv-empty">Could not load exporters.</p>}
            {exporters.data && !list.length && <p className="cv-empty">No device has sent flows yet. Register it under Syslog devices, then point its flow export at this server.</p>}
          </div>

          {isSuperadmin && unknown.length > 0 && <section className="cv-card cv-card--warn">
            <div className="cv-h3row"><h3 className="cv-h3">Dropped: unregistered senders</h3>
              <Link className="cv-btn cv-btn--sm" to="/syslog">Register in Syslog devices</Link></div>
            <p className="cv-muted cv-small" style={{ margin: 0 }}>These addresses send flows but belong to no registered device, so their packets are dropped. Registering the address assigns its group and starts collection.</p>
            <div className="cv-kv">{unknown.map(u => <div key={u.ip}>
              <span className="cv-mono">{u.ip}</span>
              <span className="cv-dim">{u.version ? VERSION_LABEL[u.version] ?? `v${u.version}` : 'unknown format'} · {num(u.count)} packets · {ago(u.last_seen)}</span>
            </div>)}</div>
          </section>}
        </div>

        <aside className="cv-side" aria-label="Setup">
          <section className="cv-card cv-card--accent">
            <div className="cv-h3row"><h3 className="cv-h3">Send flows here</h3></div>
            <ol className="netflow-steps">
              <li>Register the device's address under <Link className="cv-btn cv-btn--link" to="/syslog">Syslog devices</Link>. One entry admits both its syslog and its flows.</li>
              <li>Export to this server on <span className="cv-mono">UDP 2055</span> (NetFlow v5/v9) or <span className="cv-mono">UDP 4739</span> (IPFIX).</li>
              <li>Flows show up on Overview within a minute or two. If the device sits behind NAT, register the address the packets arrive from: it is listed under Dropped senders.</li>
            </ol>
            <Seg label="Device" value={vendor} onChange={setVendor}
              options={(Object.keys(GUIDES) as Vendor[]).map(v => ({ value: v, label: GUIDES[v].label }))} />
            <span className="cv-muted cv-small">{guide.note}</span>
            <pre className="cv-pre">{guide.config}</pre>
          </section>
          <section className="cv-card">
            <div className="cv-h3row"><h3 className="cv-h3">Good to know</h3></div>
            <div className="cv-kv">
              <div><span>Stored</span><span>per-minute summaries</span></div>
              <div><span>Kept</span><span>retention_netflow_days</span></div>
              <div><span>Enriched with</span><span>country and network (GeoLite2), threat intel</span></div>
              <div><span>Delay</span><span>about 1–2 minutes after the device exports</span></div>
              <div><span>Silent alert</span><span>netflow_silent_minutes</span></div>
              <div><span>sFlow</span><span>not supported</span></div>
              <div><span>Sampling</span><span>scaled back up</span></div>
            </div>
          </section>
        </aside>
      </div>
    </div>
  </CanvasPage>
}
