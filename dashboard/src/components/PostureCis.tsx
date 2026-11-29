import { Fragment, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'
import { useAuthStore } from '@/stores/auth'
import { Chip, Empty, Meter, SectionTitle, type Tone } from '@/components/canvas/Canvas'

type Status = 'pass' | 'fail' | 'not_assessed'

interface CisResponse {
  catalog: { id: string; title: string; section: string }[]
  hosts: { agent_id: string; hostname: string | null; os_name: string | null; collected_at: string | null;
    controls: { id: string; status: Status; evidence: string[] }[] }[]
  controls: Record<string, Record<Status, number>>
  pass_rate: number | null
}

function errorText(error: unknown, fallback: string) {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : fallback
}

/** "Scan now": every agent in scope sends a hygiene report within seconds
 * instead of at its next 5-minute report. */
export function ScanNowButton() {
  const qc = useQueryClient()
  const canScan = useAuthStore(state => state.hasRole('admin'))
  const scan = useMutation({
    mutationFn: () => api.post<{ queued: number }>('/api/hygiene/scan', {}).then(r => r.data),
    onSuccess: result => {
      emitToast(result.queued ? `Asked ${result.queued} agent${result.queued === 1 ? '' : 's'} for a fresh report` : 'No approved agents to scan', 'success')
      // reports arrive on the agents' next task poll; refresh shortly after
      window.setTimeout(() => {
        void qc.invalidateQueries({ queryKey: ['hygiene'] })
        void qc.invalidateQueries({ queryKey: ['hygiene-cis'] })
      }, 20_000)
    },
    onError: error => emitToast(errorText(error, 'Could not start the scan'), 'error'),
  })
  if (!canScan) return null
  return <button type="button" className="cv-btn cv-btn--primary" disabled={scan.isPending} onClick={() => scan.mutate()}>{scan.isPending ? 'Asking agents…' : 'Scan now'}</button>
}

function rateTone(rate: number): Tone {
  return rate >= 90 ? 'good' : rate >= 70 ? 'warn' : 'bad'
}

/** CIS-aligned hardening controls, from the Linux agents' posture checks. */
export function CisControls() {
  const query = useQuery<CisResponse>({ queryKey: ['hygiene-cis'], queryFn: () => api.get('/api/hygiene/cis').then(r => r.data), refetchInterval: 60_000 })
  const [open, setOpen] = useState<string | null>(null)
  if (query.isPending) return <Empty>Loading CIS controls…</Empty>
  if (query.isError || !query.data) return <Empty>Could not load CIS controls.</Empty>
  const data = query.data
  const assessed = data.hosts.filter(h => h.controls.some(c => c.status !== 'not_assessed')).length
  const failingHosts = (id: string) => data.hosts.filter(h => h.controls.find(c => c.id === id)?.status === 'fail')

  return (
    <section aria-label="CIS benchmark controls" className="cv-stack" style={{ gap: 8 }}>
      <SectionTitle>CIS-aligned controls · {assessed} of {data.hosts.length} hosts assessed</SectionTitle>
      <div className="cv-row" style={{ gap: 16, flexWrap: 'wrap' }}>
        <div className="cv-card" style={{ flex: '0 1 220px' }}>
          <span className="cv-eyebrow">Pass rate</span>
          {data.pass_rate == null ? <span className="cv-muted">No Linux host has reported yet.</span> : <>
            <span className={`cv-t-${rateTone(data.pass_rate)}`} style={{ fontSize: 32, fontWeight: 600 }}>{data.pass_rate}%</span>
            <Meter value={data.pass_rate} tone={rateTone(data.pass_rate)} />
          </>}
          <span className="cv-muted cv-small">Linux hosts only: Windows agents do not run these checks yet. Sections follow the CIS Linux benchmarks.</span>
        </div>
        <div className="cv-tablewrap" style={{ flex: '1 1 520px' }}>
          <table className="cv-table" style={{ minWidth: 560 }}>
            <thead><tr><th>Control</th><th>Section</th><th className="is-num">Pass</th><th className="is-num">Fail</th></tr></thead>
            <tbody>
              {data.catalog.map(control => {
                const t = data.controls[control.id]
                const failing = failingHosts(control.id)
                return <Fragment key={control.id}>
                  <tr style={{ cursor: failing.length ? 'pointer' : undefined }} onClick={() => failing.length && setOpen(open === control.id ? null : control.id)}>
                    <td>{control.title}</td>
                    <td className="cv-muted cv-small">{control.section}</td>
                    <td className="is-num cv-t-good">{t.pass}</td>
                    <td className="is-num">{t.fail ? <Chip tone="bad">{t.fail}</Chip> : <span className="cv-muted">0</span>}</td>
                  </tr>
                  {open === control.id && (
                    <tr><td colSpan={4}>
                      <ul className="cv-small" style={{ margin: 0, paddingLeft: 18 }}>
                        {failing.map(h => <li key={h.agent_id}><strong>{h.hostname ?? h.agent_id.slice(0, 8)}</strong>: {h.controls.find(c => c.id === control.id)?.evidence.join('; ')}</li>)}
                      </ul>
                    </td></tr>
                  )}
                </Fragment>
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  )
}
