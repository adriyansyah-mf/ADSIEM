import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { CanvasHeader, CanvasPage, Empty, KpiStrip } from '@/components/canvas/Canvas'
import ComplianceControlDrawer, { BasisBadge, type Basis } from '@/components/ComplianceControlDrawer'

interface Control { id: string; name: string; alerts: number; rules: number; basis: Basis }
interface Group { group: string; name: string; controls: Control[] }
interface Summary {
  framework: string
  name: string
  version: string
  period_days: number
  totals: { controls_total: number; controls_with_activity: number; controls_with_rules: number; alerts_mapped: number }
  groups: Group[]
  truncated?: boolean
}

const FRAMEWORKS = [
  { id: 'pci_dss', label: 'PCI DSS v4.0.1' },
  { id: 'iso27001', label: 'ISO 27001:2022' },
  { id: 'nist_800_53', label: 'NIST 800-53 Rev.5' },
]
const DAY_OPTIONS = [7, 30, 90, 180, 365]

function download(name: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  URL.revokeObjectURL(url)
}

function csvField(value: string | number | null): string {
  const text = value == null ? '' : String(value)
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

function toCsv(s: Summary): string {
  const rows = s.groups.flatMap(g => g.controls.map(c =>
    [s.framework, g.name, c.id, c.name, c.alerts, c.rules, c.basis].map(csvField).join(',')))
  return ['framework,group,control_id,control_name,alerts,rules,basis', ...rows].join('\n') + '\n'
}

export default function CompliancePage() {
  const [params, setParams] = useSearchParams()
  const fwParam = params.get('fw')
  const fw = FRAMEWORKS.some(f => f.id === fwParam) ? (fwParam as string) : 'pci_dss'
  const daysParam = Number(params.get('days'))
  const days = DAY_OPTIONS.includes(daysParam) ? daysParam : 30
  const control = params.get('control')
  const [onlyActive, setOnlyActive] = useState(false)
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({})
  const [menu, setMenu] = useState(false)

  const setParam = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) {
      if (value == null) next.delete(key)
      else next.set(key, value)
    }
    setParams(next, { replace: true })
  }

  const q = useQuery<Summary>({
    queryKey: ['compliance', fw, 'summary', days],
    queryFn: () => api.get(`/api/compliance/${fw}/summary`, { params: { days } }).then(r => r.data),
    refetchInterval: 120_000,
  })
  const data = q.data
  const t = data?.totals
  const of = (n: number | undefined) => (t ? `${n} / ${t.controls_total}` : '–')

  const exportAs = (kind: 'json' | 'csv') => {
    if (!data) return
    const name = `compliance-${fw}-${days}d.${kind}`
    if (kind === 'json') download(name, JSON.stringify(data, null, 2), 'application/json')
    else download(name, toCsv(data), 'text/csv')
    setMenu(false)
  }

  return (
    <CanvasPage>
      <CanvasHeader
        title="Compliance"
        crumb="Compliance"
        sub="Alerts and detection rules related to PCI DSS, ISO 27001 and NIST 800-53 controls"
        actions={<>
          <select className="cv-select" aria-label="Window" value={days} onChange={e => setParam({ days: e.target.value, control: null })}>
            {DAY_OPTIONS.map(v => <option key={v} value={v}>Last {v} days</option>)}
          </select>
          <span style={{ position: 'relative' }}>
            <button type="button" className="cv-btn" disabled={!data} aria-haspopup="menu" aria-expanded={menu} onClick={() => setMenu(m => !m)}>Export</button>
            {menu && (
              <span role="menu" className="cv-card" style={{ position: 'absolute', right: 0, top: '100%', zIndex: 5, gap: 4, marginTop: 4 }}>
                <button type="button" role="menuitem" className="cv-btn cv-btn--sm" onClick={() => exportAs('json')}>JSON</button>
                <button type="button" role="menuitem" className="cv-btn cv-btn--sm" onClick={() => exportAs('csv')}>CSV</button>
              </span>
            )}
          </span>
        </>}
      />
      <div className="cv-body cv-body--wide">
        <nav className="cv-tabs" aria-label="Framework">
          {FRAMEWORKS.map(f => (
            <Link key={f.id} className={f.id === fw ? 'is-active' : undefined} aria-current={f.id === fw ? 'page' : undefined}
              to={`/compliance?fw=${f.id}&days=${days}`}>{f.label}</Link>
          ))}
        </nav>
        <KpiStrip items={[
          { label: 'Controls with activity', value: of(t?.controls_with_activity) },
          { label: 'Controls with detection rules', value: of(t?.controls_with_rules) },
          { label: 'Alerts mapped', value: t ? t.alerts_mapped.toLocaleString('en-US') : '–' },
        ]} />
        {data?.truncated && <p className="cv-muted cv-small" style={{ margin: 0 }}>Showing the newest 200,000 alerts in this window.</p>}
        <label className="cv-row cv-small" style={{ gap: 6 }}>
          <input type="checkbox" checked={onlyActive} onChange={e => setOnlyActive(e.target.checked)} />
          Only controls with activity
        </label>
        {q.isPending && <Empty>Loading controls…</Empty>}
        {q.isError && <Empty>Could not load compliance data.</Empty>}
        {data?.groups.map(g => {
          const controls = onlyActive ? g.controls.filter(c => c.alerts > 0) : g.controls
          if (onlyActive && controls.length === 0) return null
          const active = g.controls.filter(c => c.alerts > 0).length
          const open = !(collapsed[g.group] ?? active === 0)
          return (
            <section key={g.group} className="cv-card">
              <button type="button" className="cv-btn cv-btn--link" aria-expanded={open}
                onClick={() => setCollapsed(c => ({ ...c, [g.group]: open }))} style={{ justifyContent: 'flex-start' }}>
                {open ? '▾' : '▸'} {g.name} <span className="cv-muted cv-small">· {active} of {g.controls.length} with activity</span>
              </button>
              {open && (
                <div className="cv-tablewrap">
                  <table className="cv-table">
                    <thead>
                      <tr><th>Control</th><th>Name</th><th>Alerts</th><th>Rules</th><th>Basis</th></tr>
                    </thead>
                    <tbody>
                      {controls.map(c => (
                        <tr key={c.id} style={{ cursor: 'pointer' }} onClick={() => setParam({ control: c.id })}>
                          <td><button type="button" className="cv-btn cv-btn--link" onClick={e => { e.stopPropagation(); setParam({ control: c.id }) }}>{c.id}</button></td>
                          <td>{c.name}</td>
                          <td>{c.alerts} alerts</td>
                          <td>{c.rules} rules</td>
                          <td><BasisBadge basis={c.basis} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )
        })}
        {data && onlyActive && !data.groups.some(g => g.controls.some(c => c.alerts > 0)) && <Empty>No control has related alerts in this window.</Empty>}
        <p className="cv-muted cv-small" style={{ margin: 0 }}>Activity related to a control is not a statement of compliance.</p>
      </div>
      {control && <ComplianceControlDrawer framework={fw} controlId={control} days={days} onClose={() => setParam({ control: null })} />}
    </CanvasPage>
  )
}
