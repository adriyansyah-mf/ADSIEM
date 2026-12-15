import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Chip, Empty, severityTone } from '@/components/canvas/Canvas'
import { CanvasModal } from '@/components/canvas/Modal'

export type Basis = 'explicit' | 'derived' | 'both' | null

interface ControlDetail {
  framework: string
  control: { id: string; name: string; group: string }
  alerts: { id: string; title: string; severity: string; created_at: string; basis: Basis }[]
  rules: { id: string; title: string; source: string; basis: Basis }[]
}

export function BasisBadge({ basis }: { readonly basis: Basis }) {
  if (!basis) return null
  return <Chip tone={basis === 'derived' ? 'muted' : basis === 'both' ? 'good' : 'info'}>{basis}</Chip>
}

export default function ComplianceControlDrawer({ framework, controlId, days, onClose }: {
  readonly framework: string
  readonly controlId: string
  readonly days: number
  readonly onClose: () => void
}) {
  const q = useQuery<ControlDetail>({
    queryKey: ['compliance', framework, 'control', controlId, days],
    queryFn: () => api.get(`/api/compliance/${framework}/controls/${encodeURIComponent(controlId)}`, { params: { days } }).then(r => r.data),
    retry: false,
  })
  const d = q.data
  return (
    <CanvasModal title={d ? `${d.control.id} · ${d.control.name}` : controlId} onClose={onClose} width={720}>
      {q.isPending && <Empty>Loading the control…</Empty>}
      {q.isError && <Empty>Could not load this control.</Empty>}
      {d && <>
        <p className="cv-muted cv-small" style={{ margin: 0 }}>{d.control.group} · last {days} days</p>
        {framework === 'pci_dss' && (
          <p className="cv-small cv-dim" style={{ margin: 0 }}>
            ADSIEM mapping: alerts and rules are related to this requirement through their ATT&CK techniques and tags. It is ADSIEM&apos;s own mapping, not an official PCI DSS crosswalk.
          </p>
        )}
        <h3 style={{ margin: 0, fontSize: 13 }}>Alerts ({d.alerts.length})</h3>
        {d.alerts.length === 0 ? <p className="cv-muted cv-small" style={{ margin: 0 }}>No alerts in this window.</p> : (
          <ul style={{ margin: 0, padding: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 6 }}>
            {d.alerts.map(a => (
              <li key={a.id} className="cv-row" style={{ gap: 8 }}>
                <Chip tone={severityTone(a.severity)}>{a.severity}</Chip>
                <Link to={`/alerts/${a.id}`}>{a.title}</Link>
                <span className="cv-muted cv-small">{new Date(a.created_at).toLocaleString()}</span>
                <BasisBadge basis={a.basis} />
              </li>
            ))}
          </ul>
        )}
        <h3 style={{ margin: 0, fontSize: 13 }}>Detection rules ({d.rules.length})</h3>
        {d.rules.length === 0 ? <p className="cv-muted cv-small" style={{ margin: 0 }}>No detection rule is related to this control.</p> : (
          <ul style={{ margin: 0, padding: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 6 }}>
            {d.rules.map(r => (
              <li key={r.id} className="cv-row" style={{ gap: 8 }}>
                <Link to={`/rules?q=${encodeURIComponent(r.title)}`}>{r.title}</Link>
                <span className="cv-muted cv-small">{r.source}</span>
                <BasisBadge basis={r.basis} />
              </li>
            ))}
          </ul>
        )}
      </>}
    </CanvasModal>
  )
}
