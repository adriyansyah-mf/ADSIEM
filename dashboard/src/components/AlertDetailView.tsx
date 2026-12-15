import { useMemo, useState, type ReactNode } from 'react'
import JsonHighlight from '@/components/JsonHighlight'
import { Link, useNavigate } from 'react-router-dom'
import type { Alert, AlertDetail } from '@/types'
import SeverityBadge from './SeverityBadge'
import StatusBadge from './StatusBadge'
import { useUpdateAlert, useAddAlertNote, useAlertFeedback, useSubmitAlertFeedback } from '@/hooks/useAlerts'
import { useAlertCases, useCreateCase } from '@/hooks/useCases'
import { format, formatDistanceStrict } from 'date-fns'
import {
  X, ShieldOff, CheckCircle, Copy, Search, Server, Activity, Link2, FileText, Target, LayoutList, Braces, Info,
  ArrowLeft, Maximize2, FolderPlus, Briefcase, GitBranch,
} from 'lucide-react'
import ProcessTree from './ProcessTree'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import MarkdownNote from './MarkdownNote'
import AiFeedbackWidget from './AiFeedbackWidget'
import { MlFalsePositiveButton } from './MlFalsePositives'
import { WhitelistButton } from './WhitelistButton'
import NetworkActivity, { flowIps } from './NetworkActivity'

interface Props {
  alertId: string
  summary?: Alert            // row data to render while the full detail loads
  variant: 'page' | 'modal'
  onClose?: () => void       // modal only
}

const COMPLIANCE_LABELS: Record<string, string> = { pci_dss: 'PCI DSS', iso27001: 'ISO 27001', nist_800_53: 'NIST 800-53' }

type Tab = 'overview' | 'process' | 'table' | 'json'
type DocValue = string | number | boolean | null | undefined | string[]

const STATUS_OPTIONS = ['new', 'in_progress', 'acknowledged', 'below_threshold', 'resolved', 'false_positive']

// Wazuh-style numeric level next to our severity, so analysts used to Wazuh read it at a glance.
const LEVEL: Record<string, number> = { info: 3, low: 5, medium: 8, high: 12, critical: 15 }

/** The alert as one flat, Wazuh-like document: what the Table and JSON tabs show. */
function buildDocument(a: Alert, d?: AlertDetail): Record<string, DocValue> {
  const ctx = a.context ?? {}
  const doc: Record<string, DocValue> = {
    timestamp: d?.event?.timestamp ?? a.created_at,
    id: a.id,
    'agent.id': d?.agent?.id ?? a.agent_id,
    'agent.name': d?.agent?.hostname ?? a.hostname,
    'agent.version': d?.agent?.version,
    'agent.status': d?.agent?.status,
    'rule.id': ctx.rule_ref ?? d?.rule?.id,
    'rule.level': LEVEL[a.severity] ?? null,
    'rule.severity': a.severity,
    'rule.description': d?.rule?.title ?? a.title,
    'rule.groups': (ctx.tags ?? d?.rule?.tags ?? []).filter(t => !/^attack\.t\d/i.test(t)).map(t => t.replace(/^attack\./, '')),
    'rule.firedtimes': d?.rule_fired_24h,
    'rule.mitre.id': d?.mitre.map(m => m.id),
    'rule.mitre.technique': d?.mitre.map(m => m.name ?? m.id),
    'rule.mitre.tactic': d ? [...new Set(d.mitre.map(m => m.tactic).filter(Boolean) as string[])] : undefined,
    'decoder.name': d?.event?.decoder,
    location: d?.event?.location,
    'log.type': d?.event?.log_type,
    full_log: d?.event?.full_log,
    'alert.status': a.status,
    'alert.occurrences': (a.duplicate_count ?? 0) + 1,
    'alert.kill_chain_stage': a.kill_chain_stage,
    'alert.ai_verdict': a.ai_verdict,
    'source.ip': a.source_ip,
    'source.geo.country': a.source_ip_country,
  }
  if (ctx.correlation_hit_count != null) {
    doc['threshold.hits'] = ctx.correlation_hit_count
    doc['threshold.window_seconds'] = ctx.correlation_window
    doc['threshold.group_by'] = ctx.correlation_group_by
    doc['threshold.group'] = ctx.correlation_group
    if (ctx.correlation_type) doc['correlation.type'] = ctx.correlation_type
    if (ctx.correlation_rules?.length) doc['correlation.rules'] = ctx.correlation_rules
  }
  for (const [k, v] of Object.entries(d?.event?.data ?? {})) {
    doc[`data.${k}`] = typeof v === 'object' && v !== null ? JSON.stringify(v) : (v as DocValue)
  }
  if (d?.ueba) {
    doc['ueba.entity'] = `${d.ueba.entity_type}:${d.ueba.entity_value}`
    doc['ueba.risk_score'] = Math.round(d.ueba.risk_score)
    doc['ueba.anomaly_score'] = Number(d.ueba.anomaly_score.toFixed(4))
    doc['ueba.reasons'] = d.ueba.reasons.map(r => r.text)
    for (const [k, v] of Object.entries(d.ueba.features)) doc[`ueba.features.${k}`] = v
  }
  return Object.fromEntries(Object.entries(doc).filter(([, v]) =>
    v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0)))
}

/** A decoded field by its dotted name, stored flat ("file.hash.sha256") or nested. */
function eventField(d: AlertDetail | undefined, name: string): string | undefined {
  const data = d?.event?.data as Record<string, unknown> | undefined
  if (!data) return undefined
  let v: unknown = data[name]
  if (v === undefined) {
    v = name.split('.').reduce<unknown>((o, k) => (o && typeof o === 'object' ? (o as Record<string, unknown>)[k] : undefined), data)
  }
  return typeof v === 'string' || typeof v === 'number' ? String(v) : undefined
}

/** A value inside a quoted Lucene phrase: escape backslashes as well as quotes,
 *  so a value ending in "\" (a Windows path) cannot escape the closing quote. */
function quotePhrase(value: unknown): string {
  return String(value).replace(/[\\"]/g, '\\$&')
}

/** Lucene query for "find more events like this field" on the Logs page. */
function pivotQuery(field: string, value: DocValue): string | null {
  if (value === null || value === undefined || Array.isArray(value)) return null
  const v = quotePhrase(value)
  if (field.startsWith('data.')) return `decoded_fields.${field.slice(5)}:"${v}"`
  const direct: Record<string, string> = {
    location: 'location', 'decoder.name': 'decoder', 'log.type': 'log_type', 'agent.id': 'agent_id', 'source.ip': 'source_ip',
  }
  return direct[field] ? `${direct[field]}:"${v}"` : null
}

function copy(text: string) {
  navigator.clipboard?.writeText(text).catch(() => undefined)
}

function renderValue(v: DocValue): string {
  return Array.isArray(v) ? v.join(', ') : String(v)
}

// ─── Building blocks ─────────────────────────────────────────────

function Card({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <div title={hint}>
      <dt>{label}</dt>
      <dd className="font-semibold">{children}</dd>
    </div>
  )
}

function Section({ icon, title, children, right }: { icon: ReactNode; title: string; children: ReactNode; right?: ReactNode }) {
  return (
    <section className="cv-card">
      <div className="cv-card__head">
        <h2 className="cv-h3 cv-row">{icon} {title}</h2>
        {right && <span className="cv-muted cv-small">{right}</span>}
      </div>
      {children}
    </section>
  )
}

function KeyValues({ rows }: { rows: Array<[string, ReactNode]> }) {
  return (
    <div className="cv-kv">
      {rows.map(([k, v]) => (
        <div key={k}>
          <span>{k}</span>
          <span>{v}</span>
        </div>
      ))}
    </div>
  )
}

function DocumentTable({ doc, onPivot }: { doc: Record<string, DocValue>; onPivot: (q: string) => void }) {
  const [filter, setFilter] = useState('')
  const rows = Object.entries(doc).filter(([k, v]) =>
    !filter || k.toLowerCase().includes(filter.toLowerCase()) || renderValue(v).toLowerCase().includes(filter.toLowerCase()))
  return (
    <div className="cv-stack" style={{ gap: 8 }}>
      <input value={filter} onChange={e => setFilter(e.target.value)} placeholder="Filter fields…" aria-label="Filter fields"
        className="cv-input" />
      <div className="cv-tablewrap" style={{ maxHeight: '60vh', overflow: 'auto' }}>
        <table className="cv-table">
          <tbody>
            {rows.map(([k, v]) => {
              const q = pivotQuery(k, v)
              return (
                <tr key={k} className="group" style={{ verticalAlign: 'top' }}>
                  <td style={{ width: 56 }}>
                    <div className="cv-row opacity-0 group-hover:opacity-100 focus-within:opacity-100" style={{ gap: 6, flexWrap: 'nowrap' }}>
                      <button type="button" title="Copy value" aria-label={`Copy ${k}`} onClick={() => copy(renderValue(v))} className="cv-btn--link"><Copy size={12} /></button>
                      {q && <button type="button" title={`Search logs: ${q}`} aria-label={`Search logs for ${k}`} onClick={() => onPivot(q)} className="cv-btn--link"><Search size={12} /></button>}
                    </div>
                  </td>
                  <td className="cv-mono cv-muted" style={{ whiteSpace: 'nowrap' }}>{k}</td>
                  <td className="cv-mono" style={k === 'full_log' ? { whiteSpace: 'pre-wrap' } : undefined}>{renderValue(v)}</td>
                </tr>
              )
            })}
            {rows.length === 0 && <tr><td className="cv-muted" colSpan={3}>No field matches.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}

// ─── Overview ────────────────────────────────────────────────────

function Overview({ a, d, onPivot, wide }: { a: Alert; d?: AlertDetail; onPivot: (q: string) => void; wide?: boolean }) {
  const ctx = a.context ?? {}
  const data = d?.event?.data ?? {}
  const complianceRows = Object.entries(d?.compliance ?? {}).map(([fw, c]) => [fw, Object.entries(c).sort(([a, ba], [b, bb]) => ba === bb ? a.localeCompare(b, undefined, { numeric: true }) : ba === 'explicit' ? -1 : 1)] as const).filter(([, c]) => c.length > 0)
  const keyFields = ['source.ip', 'user.name', 'user.target', 'http.request.method', 'url.path', 'http.response.status_code',
    'user_agent.original', 'event.action', 'process.command_line', 'process.name', 'destination.ip', 'destination.port']
    .filter(k => data[k] !== undefined && data[k] !== null && data[k] !== '')
  return (
    <div className="cv-stack" style={{ gap: 12 }}>
      <dl className="cv-dl">
        <Card label="Level" hint="Wazuh-style level derived from severity">
          {LEVEL[a.severity] ?? '—'} <span className="cv-muted cv-small" style={{ fontWeight: 400 }}>({a.severity})</span>
        </Card>
        <Card label="Rule fired (24h)">{d ? d.rule_fired_24h || '—' : '…'}</Card>
        <Card label="Occurrences">
          {(a.duplicate_count ?? 0) + 1}
          {(a.duplicate_count ?? 0) > 0 && (
            <span className="cv-muted cv-small" style={{ display: 'block', fontWeight: 400 }}>last {formatDistanceStrict(new Date(a.updated_at), new Date())} ago</span>
          )}
        </Card>
        <Card label="Agent">
          {d?.agent ? (
            <span className="cv-row" style={{ gap: 6 }}><Server size={12} />{d.agent.hostname}
              <span className={`cv-chip ${d.agent.status === 'online' ? 'cv-chip--good' : 'cv-chip--muted'}`}>{d.agent.status}</span>
            </span>
          ) : <span className="cv-muted" style={{ fontWeight: 400 }}>{a.hostname ?? '—'}</span>}
        </Card>
      </dl>

      {/* on the full page, rule and event sit side by side */}
      <div className={wide ? 'cv-grid' : 'cv-stack'} style={wide ? { gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))' } : { gap: 12 }}>
      <Section icon={<Target size={13} />} title="Rule" right={d?.rule && <span className="cv-mono">{ctx.rule_ref ?? ''}</span>}>
        <div className="cv-stack" style={{ gap: 8 }}>
          <div style={{ fontWeight: 500 }}>{d?.rule?.title ?? (d?.ueba ? 'UEBA behavioural anomaly' : a.title)}</div>
          {d?.rule?.description && <p className="cv-muted cv-small" style={{ margin: 0, whiteSpace: 'pre-line' }}>{d.rule.description}</p>}
          {ctx.correlation_hit_count != null && (
            <div className="cv-chip cv-chip--info" style={{ whiteSpace: 'normal', fontWeight: 400, padding: '4px 8px' }}>
              Fired after <b>{ctx.correlation_hit_count}</b> {ctx.correlation_type ? ctx.correlation_type.replace('_', ' ') : 'matching events'}
              {ctx.correlation_window ? <> within <b>{ctx.correlation_window}s</b></> : null}
              {ctx.correlation_group && ctx.correlation_group !== '_all'
                ? <> for <span className="font-mono">{ctx.correlation_group_by ?? 'group'} = {ctx.correlation_group}</span></> : null}
            </div>
          )}
          {d && d.mitre.length > 0 && (
            <div className="cv-tablewrap">
              <table className="cv-table">
                <thead><tr><th>MITRE ID</th><th>Technique</th><th>Tactic</th></tr></thead>
                <tbody>
                  {d.mitre.map(m => (
                    <tr key={m.id}>
                      <td className="cv-mono">{m.url ? <a href={m.url} target="_blank" rel="noreferrer">{m.id}</a> : m.id}</td>
                      <td>{m.name ?? '—'}</td>
                      <td>{m.tactic ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {d?.rule && (
            <details className="cv-small">
              <summary className="cv-muted" style={{ cursor: 'pointer' }}>Rule definition</summary>
              <pre className="cv-pre" style={{ marginTop: 8, maxHeight: 240, overflow: 'auto' }}>{d.rule.content}</pre>
            </details>
          )}
        </div>
      </Section>

      {d?.event && (
        <Section icon={<FileText size={13} />} title="Event"
          right={<span className="cv-mono">{d.event.location ?? d.event.log_type}</span>}>
          <div className="cv-stack" style={{ gap: 8 }}>
            <pre className="cv-pre" style={{ maxHeight: 160, overflow: 'auto' }}>{d.event.full_log}</pre>
            <KeyValues rows={[
              ['Log type', <span className="cv-mono">{d.event.log_type ?? '—'}</span>],
              ['Location', <span className="cv-mono">{d.event.location ?? '— (agent < 1.4)'}</span>],
              ['Decoder', <span className="cv-mono">{d.event.decoder ?? 'none matched'}</span>],
              ...keyFields.map(k => [k, (
                <span className="cv-mono cv-row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                  {String(data[k])}
                  <button type="button" title="Search logs for this value" aria-label={`Search logs for ${k}`}
                    onClick={() => onPivot(`decoded_fields.${k}:"${quotePhrase(data[k])}"`)}
                    className="cv-btn--link"><Search size={11} /></button>
                </span>
              )] as [string, ReactNode]),
            ]} />
          </div>
        </Section>
      )}

      </div>

      {complianceRows.length > 0 && (
        <Section icon={<LayoutList size={13} />} title="Compliance">
          <div className="cv-stack" style={{ gap: 8 }}>
            {complianceRows.map(([fw, controls]) => (
              <div key={fw} className="cv-row" style={{ gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                <span className="cv-muted cv-small" style={{ minWidth: 96 }}>{COMPLIANCE_LABELS[fw] ?? fw}</span>
                {controls.slice(0, 8).map(([cid, basis]) => (
                  <Link key={cid} to={`/compliance?fw=${encodeURIComponent(fw)}&control=${encodeURIComponent(cid)}`}
                    title={basis === 'explicit' ? 'Mapped by the rule' : 'Derived from MITRE ATT&CK'}
                    className={`cv-chip cv-mono ${basis === 'explicit' ? 'cv-chip--info' : ''}`}
                    style={basis === 'explicit' ? undefined : { background: 'transparent', border: '1px solid currentColor' }}>
                    {cid}
                  </Link>
                ))}
                {controls.length > 8 && <Link to={`/compliance?fw=${encodeURIComponent(fw)}`} className="cv-muted cv-small">+{controls.length - 8} more</Link>}
              </div>
            ))}
          </div>
        </Section>
      )}

      {d?.ueba && (
        <Section icon={<Activity size={13} />} title="Behavioural anomaly (UEBA)"
          right={<span className="cv-mono">risk {d.ueba.risk_score.toFixed(0)}/100</span>}>
          <div className="cv-stack cv-small" style={{ gap: 8 }}>
            <div className="cv-mono">{d.ueba.entity_type} {d.ueba.entity_value}</div>
            <ul style={{ margin: 0, paddingLeft: 20 }}>{d.ueba.reasons.map((r, i) => <li key={i}>{r.text}</li>)}</ul>
            {d.ueba.ai_narrative && <div className="cv-card cv-card--accent" style={{ padding: 10 }}><span><b>AI ({d.ueba.ai_action}):</b> {d.ueba.ai_narrative}</span></div>}
          </div>
        </Section>
      )}

      {d && d.related.length > 0 && (
        <Section icon={<Link2 size={13} />} title={`Related alerts (same IP/host, ±24h)`} right={<span>{d.related.length}</span>}>
          <div className="cv-tablewrap" style={{ maxHeight: 220, overflow: 'auto' }}>
            <table className="cv-table">
              <tbody>
                {d.related.map(r => (
                  <tr key={r.id}>
                    <td style={{ width: 1 }}><SeverityBadge severity={r.severity} /></td>
                    <td className="cv-trunc" title={r.title}>{r.title}</td>
                    <td className="cv-muted" style={{ whiteSpace: 'nowrap' }}>{r.duplicate_count > 0 ? `×${r.duplicate_count + 1}` : ''}</td>
                    <td className="cv-muted" style={{ whiteSpace: 'nowrap' }}>{format(new Date(r.created_at), 'MM-dd HH:mm')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}
    </div>
  )
}

// ─── Case ────────────────────────────────────────────────────────

const CASE_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

/** What the analyst would otherwise retype: where, when, and what fired. */
function caseDescription(a: Alert): string {
  const lines = [
    `Opened from alert "${a.title}" (${a.severity}) at ${format(new Date(a.created_at), 'yyyy-MM-dd HH:mm:ss')}.`,
    a.hostname && `Host: ${a.hostname}`,
    a.source_ip && `Source IP: ${a.source_ip}${a.source_ip_country ? ` (${a.source_ip_country})` : ''}`,
    a.mitre_techniques?.length && `MITRE: ${a.mitre_techniques.join(', ')}`,
  ]
  return lines.filter(Boolean).join('\n')
}

/** Linked cases for this alert, and a form to open one by hand. */
function AlertCasePanel({ alert, onOpenCase }: { alert: Alert; onOpenCase: (id: string) => void }) {
  const { data: linked } = useAlertCases(alert.id)
  const createCase = useCreateCase()
  const [open, setOpen] = useState(false)
  const [title, setTitle] = useState(alert.title)
  const [severity, setSeverity] = useState<(typeof CASE_SEVERITIES)[number]>(
    (CASE_SEVERITIES as readonly string[]).includes(alert.severity) ? alert.severity as (typeof CASE_SEVERITIES)[number] : 'medium')
  const [description, setDescription] = useState(() => caseDescription(alert))
  const cases = linked?.items ?? []

  const submit = () => createCase.mutate(
    { title: title.trim(), severity, description: description.trim() || undefined, alert_id: alert.id },
    { onSuccess: (c) => { setOpen(false); onOpenCase(c.id) } },
  )

  return (
    <div className="cv-stack" style={{ gap: 8 }}>
      <h3 className="cv-h3">Case</h3>
      {cases.map((c) => (
        <button key={c.id} type="button" onClick={() => onOpenCase(c.id)} className="cv-btn" style={{ height: 'auto', padding: '6px 10px', justifyContent: 'flex-start', textAlign: 'left' }}>
          <Briefcase size={13} style={{ flexShrink: 0 }} />
          <span style={{ minWidth: 0, flex: 1, overflowWrap: 'anywhere' }}>{c.title}</span>
          <StatusBadge status={c.status} />
        </button>
      ))}
      {!open && (
        <button type="button" onClick={() => setOpen(true)} className="cv-btn">
          <FolderPlus size={13} /> {cases.length ? 'Create another case' : 'Create case'}
        </button>
      )}
      {open && (
        <form className="cv-card" style={{ padding: 10, gap: 8 }}
          onSubmit={(e) => { e.preventDefault(); if (title.trim()) submit() }}>
          <div className="cv-stack">
            <label htmlFor="case-title" className="cv-eyebrow">Title</label>
            <input id="case-title" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={255} required className="cv-input" />
          </div>
          <div className="cv-stack">
            <label htmlFor="case-severity" className="cv-eyebrow">Severity</label>
            <select id="case-severity" value={severity}
              onChange={(e) => setSeverity(e.target.value as (typeof CASE_SEVERITIES)[number])} className="cv-select">
              {CASE_SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div className="cv-stack">
            <label htmlFor="case-description" className="cv-eyebrow">Description</label>
            <textarea id="case-description" value={description} onChange={(e) => setDescription(e.target.value)} rows={5}
              className="cv-textarea cv-mono" />
          </div>
          <div className="cv-row">
            <button type="submit" disabled={!title.trim() || createCase.isPending} className="cv-btn cv-btn--primary">
              {createCase.isPending ? 'Creating…' : 'Create case'}
            </button>
            <button type="button" onClick={() => setOpen(false)} className="cv-btn">Cancel</button>
          </div>
        </form>
      )}
    </div>
  )
}

// ─── Modal ───────────────────────────────────────────────────────

/** Alert detail, shared by the full page (/alerts/:id) and the quick-look modal. */
export default function AlertDetailView({ alertId, summary, variant, onClose }: Props) {
  const { data: detail, isError } = useQuery<AlertDetail>({
    queryKey: ['alert-detail', alertId],
    queryFn: () => api.get(`/api/alerts/${alertId}`).then(r => r.data),
  })
  const alert = detail ?? summary
  if (!alert) {
    return (
      <div className="cv-card cv-muted">
        {isError ? 'Alert not found, or you do not have access to it.' : 'Loading alert…'}
      </div>
    )
  }
  return <AlertDetailBody alert={alert} detail={detail} variant={variant} onClose={onClose} />
}

function AlertDetailBody({ alert, detail, variant, onClose }: {
  alert: Alert; detail?: AlertDetail; variant: Props['variant']; onClose?: () => void
}) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [tab, setTab] = useState<Tab>('overview')
  const [note, setNote] = useState('')
  const [fpSuggestion, setFpSuggestion] = useState<{ entity_type: string; entity_value: string } | null>(null)
  const [suppressDone, setSuppressDone] = useState(false)
  const isPage = variant === 'page'
  const doc = useMemo(() => buildDocument(alert, detail), [alert, detail])
  // a static ML detection: offer to mark the file as a false positive for every agent
  const mlSha = detail?.event?.log_type === 'ml_detection' ? eventField(detail, 'file.hash.sha256') : undefined

  const updateAlert = useUpdateAlert()
  const addNote = useAddAlertNote()
  const { data: feedback, isLoading: feedbackLoading } = useAlertFeedback(alert.id)
  const submitFeedback = useSubmitAlertFeedback(alert.id)

  const { data: usersData } = useQuery({
    queryKey: ['users-list'],
    queryFn: () => api.get('/api/users', { params: { page_size: 100 } }).then(r => r.data),
  })
  const users: Array<{ id: string; username: string }> = usersData?.items ?? []

  const createSuppression = useMutation({
    mutationFn: (body: { entity_type: string; entity_value: string; reason: string }) =>
      api.post('/api/suppressions', body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['suppressions'] })
      setSuppressDone(true)
      setFpSuggestion(null)
    },
  })

  const refresh = () => qc.invalidateQueries({ queryKey: ['alert-detail', alert.id] })

  const handleStatusChange = (newStatus: string) => {
    updateAlert.mutate(
      { id: alert.id, data: { status: newStatus } },
      {
        onSuccess: (data: any) => {
          refresh()
          if (data?.fp_suppression_suggestion) setFpSuggestion(data.fp_suppression_suggestion)
        },
      }
    )
  }

  const handleAssigneeChange = (assigneeId: string) => {
    updateAlert.mutate({ id: alert.id, data: { assignee_id: assigneeId || undefined } }, { onSuccess: refresh })
  }

  const pivot = (q: string) => {
    onClose?.()
    navigate(`/logs?q=${encodeURIComponent(q)}`)
  }

  const tabs: Array<[Tab, string, ReactNode]> = [
    ['overview', 'Overview', <Info size={13} />],
    ['process', 'Process tree', <GitBranch size={13} />],
    ['table', 'Table', <LayoutList size={13} />],
    ['json', 'JSON', <Braces size={13} />],
  ]

  const content = (
    <div className={isPage ? 'cv-stack' : 'ad-modal'} style={isPage ? { gap: 14 } : undefined} onClick={(e) => e.stopPropagation()}>
      {/* Header */}
      <div className={`cv-stack ${isPage ? '' : 'ad-modal__head'}`} style={{ gap: 10 }}>
        <div className="cv-row cv-row--between" style={{ alignItems: 'flex-start', flexWrap: 'nowrap' }}>
          <div className="cv-stack" style={{ gap: 6, flex: 1 }}>
            <h2 style={{ margin: 0, fontSize: isPage ? 20 : 16, fontWeight: 600, overflowWrap: 'anywhere' }}>{alert.title}</h2>
            <div className="cv-row cv-muted cv-small">
              <SeverityBadge severity={alert.severity} />
              <StatusBadge status={alert.status} />
              <span>{format(new Date(alert.created_at), 'yyyy-MM-dd HH:mm:ss')}</span>
              {alert.source_ip && <span className="cv-mono">{alert.source_ip}{alert.source_ip_country ? ` (${alert.source_ip_country})` : ''}</span>}
              {alert.source_ip && <WhitelistButton value={alert.source_ip} reason={`Trusted from alert: ${alert.title}`.slice(0, 500)} />}
              {(alert.context?.trusted_ioc?.length ?? 0) > 0 && (
                <span className="cv-chip cv-chip--good" title={alert.context?.trusted_ioc?.map(t => `${t.matched} is covered by ${t.value}${t.reason ? ` (${t.reason})` : ''}`).join('; ')}>
                  Trusted IoC: never auto-blocked
                </span>
              )}
              {alert.kill_chain_stage && alert.kill_chain_stage !== 'Unknown' && (
                <span className="cv-chip cv-chip--muted">{alert.kill_chain_stage}</span>
              )}
              {alert.ai_verdict && <span className="cv-chip cv-chip--info">AI: {alert.ai_verdict}</span>}
            </div>
          </div>
          {!isPage && (
            <div className="cv-row" style={{ flexWrap: 'nowrap' }}>
              <button type="button" onClick={() => { onClose?.(); navigate(`/alerts/${alert.id}`) }} className="cv-btn cv-btn--sm">
                <Maximize2 size={12} /> Open full page
              </button>
              <button type="button" onClick={onClose} aria-label="Close" className="cv-btn cv-btn--sm"><X size={14} /></button>
            </div>
          )}
        </div>
        <NetworkActivity since={alert.created_at} ips={flowIps([alert.source_ip,
          ...['destination.ip', 'dst_ip', 'DestinationIp', 'dstip', 'source.ip', 'src_ip', 'SourceIp']
            .map(k => alert.context?.matched_fields?.[k])])} />
        <div className="cv-row cv-row--between">
          <div className="cv-seg" role="group" aria-label="Alert detail view">
            {tabs.map(([key, label, icon]) => (
              <button key={key} type="button" aria-pressed={tab === key} onClick={() => setTab(key)}
                style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                {icon}{label}
              </button>
            ))}
          </div>
          {tab === 'json' && (
            <button type="button" onClick={() => copy(JSON.stringify(doc, null, 2))} className="cv-btn cv-btn--sm">
              <Copy size={12} /> Copy JSON
            </button>
          )}
        </div>
      </div>

      {/* Body */}
      <div className={`cv-cols ${isPage ? '' : 'ad-modal__body'}`}>
        <div className="cv-main">
          {tab === 'overview' && <Overview a={alert} d={detail} onPivot={pivot} wide={isPage} />}
          {tab === 'process' && <ProcessTree alertId={alert.id} />}
          {tab === 'table' && <DocumentTable doc={doc} onPivot={pivot} />}
          {tab === 'json' && (
            <JsonHighlight value={doc} style={{ maxHeight: '65vh', overflow: 'auto' }} />
          )}
        </div>

        {/* Triage side panel */}
        <aside className="cv-side" style={isPage ? { position: 'sticky', top: 16 } : undefined}>
          <section className="cv-card">
            <h2 className="cv-h3">Triage</h2>
            <div className="cv-stack">
              <label htmlFor="alert-status" className="cv-eyebrow">Status</label>
              <select id="alert-status" value={alert.status} onChange={(e) => handleStatusChange(e.target.value)} className="cv-select">
                {STATUS_OPTIONS.map((s) => <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>)}
              </select>
            </div>
            <div className="cv-stack">
              <label htmlFor="alert-assignee" className="cv-eyebrow">Assignee</label>
              <select id="alert-assignee" value={alert.assignee_id ?? ''} onChange={(e) => handleAssigneeChange(e.target.value)} className="cv-select">
                <option value="">Unassigned</option>
                {users.map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}
              </select>
            </div>

            <AlertCasePanel key={alert.id} alert={alert} onOpenCase={(id) => { onClose?.(); navigate(`/cases/${id}`) }} />
          </section>

          {fpSuggestion && !suppressDone && (
            <div className="cv-banner" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 8 }}>
              <strong className="cv-row" style={{ gap: 6 }}><ShieldOff size={13} /> Create suppression?</strong>
              <span className="cv-small">
                Suppress future alerts for <span className="cv-mono">{fpSuggestion.entity_type}: {fpSuggestion.entity_value}</span>
              </span>
              <div className="cv-row">
                <button type="button" className="cv-btn cv-btn--primary"
                  onClick={() => createSuppression.mutate({ ...fpSuggestion, reason: 'Confirmed false positive' })}
                  disabled={createSuppression.isPending}>Yes, suppress</button>
                <button type="button" onClick={() => setFpSuggestion(null)} className="cv-btn">Dismiss</button>
              </div>
            </div>
          )}
          {mlSha && /^[0-9a-fA-F]{64}$/.test(mlSha) && (
            <MlFalsePositiveButton sha256={mlSha} engine={eventField(detail, 'ml.engine')}
              path={eventField(detail, 'file.path')}
              onMarked={() => { if (alert.status !== 'false_positive') handleStatusChange('false_positive') }} />
          )}
          {suppressDone && (
            <div className="cv-card" style={{ borderColor: '#1F4A33' }}>
              <span className="cv-chip cv-chip--good" style={{ alignSelf: 'flex-start' }}><CheckCircle size={13} /> Suppression rule created.</span>
            </div>
          )}

          {alert.ai_verdict && (
            <section className="cv-card" id="feedback">
              <div className="cv-card__head">
                <h2 className="cv-h3">AI verdict</h2>
                <span className="cv-chip cv-chip--info">{alert.ai_verdict.replace(/_/g, ' ')}</span>
              </div>
              <AiFeedbackWidget
                aiVerdict={alert.ai_verdict}
                feedback={feedback}
                isLoading={feedbackLoading}
                onSubmit={body => submitFeedback.mutate(body)}
                isSubmitting={submitFeedback.isPending}
              />
            </section>
          )}

          <section className="cv-card">
            <h2 className="cv-h3">Notes ({alert.notes.length})</h2>
            {alert.notes.length > 0 && (
              <div className="cv-stack" style={{ gap: 8, maxHeight: 288, overflow: 'auto' }}>
                {alert.notes.map((n) => (
                  <div key={n.id} className="cv-stack" style={{ padding: 8, borderRadius: 4, background: '#1A1F2B', fontSize: 12 }}>
                    <span className="cv-muted" style={{ fontSize: 11 }}>{format(new Date(n.created_at), 'yyyy-MM-dd HH:mm')}</span>
                    <MarkdownNote content={n.content} />
                  </div>
                ))}
              </div>
            )}
            <form className="cv-row" style={{ flexWrap: 'nowrap' }} onSubmit={(e) => {
              e.preventDefault()
              if (!note) return
              addNote.mutate({ id: alert.id, content: note }, { onSuccess: refresh })
              setNote('')
            }}>
              <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add a note…" aria-label="Add a note"
                className="cv-input" style={{ flex: 1 }} />
              <button type="submit" disabled={!note} className="cv-btn cv-btn--primary">Add</button>
            </form>
          </section>
        </aside>
      </div>
    </div>
  )

  if (isPage) return content
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-2" onClick={onClose}>
      {content}
    </div>
  )
}
