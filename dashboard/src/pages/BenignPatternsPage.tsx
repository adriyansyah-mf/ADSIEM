import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, RefreshCw, Undo2, X } from 'lucide-react'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'
import { CanvasHeader, CanvasPage, Chip, Empty, type Tone } from '@/components/canvas/Canvas'

type Status = 'proposed' | 'approved' | 'rejected' | 'revoked'

interface Sample { alert_id: string; hostname: string | null; path: string }

interface BenignPattern {
  id: string
  group_id: string
  rule_title: string
  pattern: string
  status: Status
  alert_count: number
  host_count: number
  samples: Sample[]
  unsafe_reason: string | null
  last_seen_at: string | null
  decided_by: string | null
  decided_at: string | null
  decision_note: string | null
}

interface ListOut { items: BenignPattern[]; min_alerts: number; lookback_days: number }
interface LearnOut { alerts: number; proposed: number; updated: number }

const TONE: Record<Status, Tone> = { proposed: 'yellow', approved: 'good', rejected: 'muted', revoked: 'muted' }
const TABS: (Status | 'all')[] = ['proposed', 'approved', 'all']

function apiError(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : 'Request failed'
}

export default function BenignPatternsPage() {
  const qc = useQueryClient()
  const [tab, setTab] = useState<Status | 'all'>('proposed')
  const [notes, setNotes] = useState<Record<string, string>>({})

  const { data, isLoading, isError } = useQuery<ListOut>({
    queryKey: ['benign-patterns', tab],
    queryFn: () => api.get('/api/benign-patterns', { params: tab === 'all' ? {} : { status: tab } }).then(r => r.data),
  })
  const refresh = () => qc.invalidateQueries({ queryKey: ['benign-patterns'] })

  const learn = useMutation({
    mutationFn: () => api.post<LearnOut>('/api/benign-patterns/learn').then(r => r.data),
    onSuccess: r => {
      emitToast(`Read ${r.alerts} false-positive alerts: ${r.proposed} new, ${r.updated} updated`, 'success')
      void refresh()
    },
    onError: e => emitToast(apiError(e), 'error'),
  })
  const decide = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: 'approve' | 'reject' | 'revoke' }) =>
      api.post(`/api/benign-patterns/${id}/decision`, { decision, note: notes[id] ?? '' }),
    onSuccess: () => { void refresh() },
    onError: e => emitToast(apiError(e), 'error'),
  })

  return (
    <CanvasPage>
      <CanvasHeader
        title="Learned benign patterns"
        sub="Folders where analysts marked alerts of one rule as false positives. A pattern does nothing until you approve it. An approved pattern never hides alerts: the AI investigator treats matching files as likely benign, and the autonomous SOC hands such cases to a person instead of confirming them."
        actions={
          <button type="button" className="cv-btn" disabled={learn.isPending} onClick={() => learn.mutate()}>
            <RefreshCw size={13} /> Learn now
          </button>
        }
      />
      <div className="cv-body">
        <div className="cv-row" style={{ gap: 6 }}>
          {TABS.map(t => (
            <button key={t} type="button" onClick={() => setTab(t)}
              className={`cv-btn cv-btn--sm ${tab === t ? 'cv-btn--primary' : ''}`}>
              {t === 'all' ? 'All' : t[0].toUpperCase() + t.slice(1)}
            </button>
          ))}
        </div>
        {data && (
          <p className="cv-muted cv-small" style={{ margin: 0 }}>
            A pattern is proposed after {data.min_alerts} or more alerts of one rule were marked false positive in the
            same folder in the last {data.lookback_days} days. Web roots, executables and scripts, files without an
            extension and generic folders such as /tmp or Downloads are never proposed. Mark alerts as false positive
            on the alert page to teach it.
          </p>
        )}

        {isLoading && <Empty>Loading patterns…</Empty>}
        {isError && <Empty>Could not load the patterns.</Empty>}
        {data && data.items.length === 0 && (
          <Empty>{tab === 'proposed' ? 'Nothing to review.' : 'No patterns yet.'}</Empty>
        )}
        {data?.items.map(p => (
          <div key={p.id} className="cv-card">
            <div className="cv-row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <div className="cv-stack" style={{ minWidth: 0 }}>
                <span className="cv-mono" style={{ wordBreak: 'break-all' }}>{p.pattern}</span>
                <span className="cv-muted cv-small">
                  Rule: {p.rule_title} · {p.alert_count} false-positive alerts on {p.host_count} host{p.host_count === 1 ? '' : 's'}
                  {p.group_id !== 'default' && ` · group ${p.group_id}`}
                </span>
              </div>
              <Chip tone={TONE[p.status]}>{p.status}</Chip>
            </div>

            <details>
              <summary className="cv-small cv-muted" style={{ cursor: 'pointer' }}>Example files ({p.samples.length})</summary>
              <ul className="cv-small" style={{ margin: '6px 0 0', paddingLeft: 18 }}>
                {p.samples.map(s => (
                  <li key={s.alert_id + s.path}>
                    <span className="cv-mono" style={{ wordBreak: 'break-all' }}>{s.path}</span>
                    {s.hostname && <span className="cv-muted"> on {s.hostname}</span>}
                    {' · '}<Link to={`/alerts/${s.alert_id}`}>alert</Link>
                  </li>
                ))}
              </ul>
            </details>

            {p.unsafe_reason && (
              <p className="cv-t-bad cv-small" style={{ margin: 0 }}>Cannot be approved: {p.unsafe_reason.replace(/_/g, ' ')}</p>
            )}
            {p.decided_by && (
              <p className="cv-muted cv-small" style={{ margin: 0 }}>
                {p.status} by {p.decided_by}{p.decided_at && ` on ${new Date(p.decided_at).toLocaleString()}`}
                {p.decision_note && `: ${p.decision_note}`}
              </p>
            )}

            {(p.status === 'proposed' || p.status === 'approved') && (
              <div className="cv-row" style={{ gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                <input className="cv-input flex-1 min-w-48" placeholder="Note (optional): why this folder is benign"
                  value={notes[p.id] ?? ''} maxLength={500}
                  onChange={e => setNotes(n => ({ ...n, [p.id]: e.target.value }))} />
                {p.status === 'proposed' && (
                  <>
                    <button type="button" className="cv-btn cv-btn--sm cv-btn--primary"
                      disabled={decide.isPending || !!p.unsafe_reason}
                      onClick={() => decide.mutate({ id: p.id, decision: 'approve' })}>
                      <Check size={13} /> Approve
                    </button>
                    <button type="button" className="cv-btn cv-btn--sm" disabled={decide.isPending}
                      onClick={() => decide.mutate({ id: p.id, decision: 'reject' })}>
                      <X size={13} /> Reject
                    </button>
                  </>
                )}
                {p.status === 'approved' && (
                  <button type="button" className="cv-btn cv-btn--sm" disabled={decide.isPending}
                    onClick={() => decide.mutate({ id: p.id, decision: 'revoke' })}>
                    <Undo2 size={13} /> Revoke
                  </button>
                )}
              </div>
            )}
          </div>
        ))}
      </div>
    </CanvasPage>
  )
}
