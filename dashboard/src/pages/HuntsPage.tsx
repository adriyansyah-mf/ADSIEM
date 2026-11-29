import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { format } from 'date-fns'
import MarkdownNote from '@/components/MarkdownNote'
import { HuntSchedules, IOC_TYPES } from '@/components/HuntSchedules'
import { useHunts, useStartHunt, useUpdateHunt, useWatch, useWatchlist, type HuntChange } from '@/hooks/useHunts'
import WatchlistView from '@/components/HuntWatchlist'
import { huntError, useHuntSchedules } from '@/hooks/useHuntSchedules'
import { useAuthStore } from '@/stores/auth'
import { CanvasHeader, CanvasPage, Chip, Empty, Seg, SectionTitle, severityTone, type Tone } from '@/components/canvas/Canvas'
import type { HuntVerdict, ThreatHunt } from '@/types'

type Filter = 'active' | 'done' | 'all'

function parseAnalysis(value: string | null): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(value ?? 'null')
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null
  } catch { return null }
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []
}

const TYPE_LABEL: Record<string, string> = { ip: 'IP address', hostname: 'Host', user: 'User', hash: 'File hash' }
const STATUS: Record<ThreatHunt['status'], { label: string; tone: Tone }> = {
  pending: { label: 'QUEUED', tone: 'muted' },
  running: { label: 'IN PROGRESS', tone: 'info' },
  done: { label: 'CONCLUDED', tone: 'good' },
  failed: { label: 'FAILED', tone: 'bad' },
}

export const VERDICT: Record<HuntVerdict, { label: string; tone: Tone; hint: string }> = {
  confirmed: { label: 'CONFIRMED', tone: 'bad', hint: 'The hypothesis held: malicious activity was found' },
  benign: { label: 'BENIGN', tone: 'good', hint: 'Explained, expected activity' },
  inconclusive: { label: 'INCONCLUSIVE', tone: 'warn', hint: 'Not enough evidence either way' },
}

function resultLine(hunt: ThreatHunt): { text: string; tone: string } {
  if (hunt.status === 'pending' || hunt.status === 'running') return { text: 'Collecting…', tone: 'cv-t-info' }
  if (hunt.status === 'failed') return { text: 'Failed', tone: 'cv-t-bad' }
  const hits = hunt.alert_count + hunt.event_count + hunt.fim_count
  if (!hits) return { text: 'No hits', tone: 'cv-t-good' }
  return { text: `${hits.toLocaleString('en-US')} hit${hits === 1 ? '' : 's'}`, tone: hunt.risk_level === 'critical' ? 'cv-t-bad' : 'cv-t-warn' }
}

function huntRef(hunt: ThreatHunt) {
  return `HNT-${hunt.id.replace(/-/g, '').slice(0, 6).toUpperCase()}`
}

function eventsQuery(hunt: ThreatHunt) {
  const value = hunt.ioc_value.includes(' ') ? `"${hunt.ioc_value}"` : hunt.ioc_value
  switch (hunt.ioc_type) {
    case 'ip': return `source_ip:${value}`
    case 'user': return `user_name:${value}`
    default: return value
  }
}

export default function HuntsPage() {
  const [params, setParams] = useSearchParams()
  const view = params.get('view') === 'schedules' ? 'schedules' : params.get('view') === 'watchlist' ? 'watchlist' : 'hunts'
  const query = useHunts()
  const schedules = useHuntSchedules()
  const watchlist = useWatchlist()
  const start = useStartHunt()
  const canHunt = useAuthStore(state => state.hasRole('analyst'))
  const [filter, setFilter] = useState<Filter>('all')
  const [showForm, setShowForm] = useState(false)
  const [iocType, setIocType] = useState('ip')
  const [iocValue, setIocValue] = useState('')
  const [hypothesis, setHypothesis] = useState('')
  const [formError, setFormError] = useState('')

  const hunts = Array.isArray(query.data) ? query.data : []
  const visible = useMemo(() => hunts.filter(hunt => filter === 'all'
    || (filter === 'active' ? hunt.status === 'pending' || hunt.status === 'running' : hunt.status === 'done' || hunt.status === 'failed')), [hunts, filter])
  const selectedId = params.get('hunt') ?? visible[0]?.id
  const selected = hunts.find(hunt => hunt.id === selectedId) ?? null
  const select = (id: string) => setParams(current => { const next = new URLSearchParams(current); next.set('hunt', id); return next }, { replace: true })

  const launch = (type: string, value: string, why?: string) => {
    setFormError('')
    start.mutate({ ioc_type: type, ioc_value: value, ...(why ? { hypothesis: why } : {}) }, {
      onSuccess: hunt => {
        setIocValue(''); setHypothesis(''); setShowForm(false); setFilter('all')
        setParams(current => { const next = new URLSearchParams(current); next.delete('view'); next.set('hunt', hunt.id); return next }, { replace: true })
      },
      onError: error => setFormError(huntError(error)),
    })
  }

  const tabs = [
    { to: '/hunts', label: 'Hunts', count: hunts.length || null, active: view === 'hunts' },
    { to: '/retro-hunt', label: 'Retro-hunt (IoC sweep)' },
    { to: '/hunts?view=watchlist', label: 'Watchlist', count: watchlist.data?.length || null, active: view === 'watchlist' },
    { to: '/hunts?view=schedules', label: 'Schedules', count: schedules.data?.length ?? null, active: view === 'schedules' },
  ]

  return (
    <CanvasPage>
      <CanvasHeader
        title="Threat hunting"
        sub="Trace an indicator across alerts, endpoint events and file integrity history, with an AI read of what it finds"
        tabs={tabs}
        actions={canHunt && view === 'hunts' && (
          <button type="button" className="cv-btn cv-btn--primary" aria-expanded={showForm} onClick={() => setShowForm(value => !value)}>
            {showForm ? 'Cancel' : 'New hunt'}
          </button>
        )}
      />

      {view === 'schedules' ? (
        <div className="cv-body"><HuntSchedules /></div>
      ) : view === 'watchlist' ? (
        <div className="cv-body"><WatchlistView canEdit={canHunt} onHunt={(type, value) => launch(type, value)} hunting={start.isPending} /></div>
      ) : (
        <div className="cv-split">
          <aside className="cv-list" aria-label="Hunt library">
            <div className="cv-list__tools">
              {showForm && (
                <form className="cv-stack" style={{ gap: 8 }} onSubmit={event => {
                  event.preventDefault()
                  const value = iocValue.trim()
                  if (!value) { setFormError('Enter an indicator value.'); return }
                  launch(iocType, value, hypothesis.trim())
                }}>
                  <select className="cv-select" aria-label="Indicator type" value={iocType} onChange={event => setIocType(event.target.value)}>
                    {IOC_TYPES.map(type => <option key={type.value} value={type.value}>{type.label}</option>)}
                  </select>
                  <input className="cv-input cv-mono" aria-label="Indicator value" autoFocus value={iocValue} onChange={event => setIocValue(event.target.value)}
                    placeholder={iocType === 'ip' ? '192.0.2.42' : iocType === 'hostname' ? 'finance-server' : iocType === 'user' ? 'alex.morgan' : 'SHA256 hash'} />
                  <textarea className="cv-textarea" aria-label="Hypothesis" rows={3} maxLength={4000} value={hypothesis} onChange={event => setHypothesis(event.target.value)}
                    placeholder="Hypothesis (optional): what do you expect to find, and why?" />
                  <button type="submit" className="cv-btn cv-btn--primary" disabled={start.isPending}>{start.isPending ? 'Starting…' : 'Start hunt'}</button>
                  {formError && <p role="alert" className="cv-t-bad cv-small" style={{ margin: 0 }}>{formError}</p>}
                </form>
              )}
              <Seg label="Hunt status" value={filter} onChange={setFilter}
                options={[{ value: 'active', label: 'Active' }, { value: 'done', label: 'Concluded' }, { value: 'all', label: 'All' }]} />
            </div>
            {visible.map(hunt => {
              const analysis = parseAnalysis(hunt.analysis)
              const technique = strings(analysis?.mitre_techniques)[0]
              const result = resultLine(hunt)
              return (
                <button key={hunt.id} type="button" className="cv-list__item" aria-current={hunt.id === selected?.id} onClick={() => select(hunt.id)}>
                  <span className="cv-list__title"><span className="cv-muted">{TYPE_LABEL[hunt.ioc_type] ?? hunt.ioc_type}:</span> <span className="cv-mono" style={{ fontSize: 13 }}>{hunt.ioc_value}</span></span>
                  <span className="cv-list__meta">
                    {technique && <span className="cv-mono">{technique}</span>}
                    <span>{format(new Date(hunt.created_at), 'dd MMM HH:mm')}</span>
                    <span className={result.tone}>{result.text}</span>
                    {hunt.verdict && <Chip tone={VERDICT[hunt.verdict].tone}>{VERDICT[hunt.verdict].label}</Chip>}
                  </span>
                </button>
              )
            })}
            {query.isPending && <Empty>Loading hunts…</Empty>}
            {query.isError && <Empty>Could not load hunts.</Empty>}
            {!query.isPending && !query.isError && visible.length === 0 && <Empty>{hunts.length ? 'No hunts in this view.' : 'No hunts yet. Start one with “New hunt”.'}</Empty>}
          </aside>

          <section className="cv-pane" aria-label="Hunt workspace">
            {selected ? <HuntWorkspace key={selected.id} hunt={selected} canHunt={canHunt} rerun={() => launch(selected.ioc_type, selected.ioc_value, selected.hypothesis ?? undefined)} rerunning={start.isPending} />
              : <Empty>Select a hunt, or start a new one.</Empty>}
          </section>
        </div>
      )}
    </CanvasPage>
  )
}

function HuntWorkspace({ hunt, canHunt, rerun, rerunning }: {
  readonly hunt: ThreatHunt
  readonly canHunt: boolean
  readonly rerun: () => void
  readonly rerunning: boolean
}) {
  const analysis = parseAnalysis(hunt.analysis)
  const narrative = typeof analysis?.attack_narrative === 'string' ? analysis.attack_narrative : null
  const techniques = strings(analysis?.mitre_techniques)
  const actions = strings(analysis?.recommended_actions)
  const phase = typeof analysis?.kill_chain_phase === 'string' ? analysis.kill_chain_phase.replace(/_/g, ' ') : null
  const status = hunt.verdict ? VERDICT[hunt.verdict] : STATUS[hunt.status]
  const update = useUpdateHunt(hunt.id)
  const [changeError, setChangeError] = useState('')
  const change = (value: HuntChange, done?: () => void) => {
    setChangeError('')
    update.mutate(value, { onSuccess: () => done?.(), onError: error => setChangeError(huntError(error)) })
  }
  const findings = hunt.findings ?? []
  const pinned = new Set(findings.map(finding => finding.ref?.id).filter(Boolean))
  const pending = hunt.status === 'pending' || hunt.status === 'running'
  const timeline = hunt.timeline ?? []
  const duration = hunt.completed_at ? Math.max(0, (Date.parse(hunt.completed_at) - Date.parse(hunt.created_at)) / 1000) : null

  return <>
    <div className="cv-row cv-row--between" style={{ alignItems: 'flex-start' }}>
      <div className="cv-stack">
        <p className="cv-eyebrow">Indicator hunt · {huntRef(hunt)}</p>
        <h2 style={{ margin: '2px 0 0', fontSize: 17, fontWeight: 600, overflowWrap: 'anywhere' }}>
          Where else has {TYPE_LABEL[hunt.ioc_type]?.toLowerCase() ?? 'indicator'} <span className="cv-mono" style={{ fontSize: 16 }}>{hunt.ioc_value}</span> appeared?
        </h2>
      </div>
      <Chip tone={status.tone}>{status.label}</Chip>
    </div>

    <Hypothesis hunt={hunt} canEdit={canHunt} busy={update.isPending} save={(text, done) => change({ kind: 'hypothesis', hypothesis: text }, done)} />

    <dl className="cv-dl" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))' }}>
      <div><dt>Technique</dt><dd>{techniques.length ? techniques.slice(0, 2).join(', ') : '—'}</dd></div>
      <div><dt>Scope</dt><dd>Group {hunt.group_id} · stored history</dd></div>
      <div><dt>Risk</dt><dd>{hunt.risk_level && hunt.risk_level !== 'unknown' ? <Chip tone={severityTone(hunt.risk_level)}>{hunt.risk_level}</Chip> : '—'}</dd></div>
      <div><dt>Kill chain</dt><dd style={{ textTransform: 'capitalize' }}>{phase ?? '—'}</dd></div>
    </dl>

    <div className="cv-row cv-row--between">
      <h3 className="cv-h3">What was searched</h3>
      <span className="cv-muted cv-small">
        Started {format(new Date(hunt.created_at), 'dd MMM HH:mm')}{duration != null ? ` · ${duration < 60 ? `${duration.toFixed(1)} s` : `${Math.round(duration / 60)} min`}` : ''}
        {' · '}{hunt.alert_count} alerts, {hunt.event_count} events, {hunt.fim_count} FIM records
      </span>
    </div>
    <pre className="cv-pre">{`${hunt.ioc_type} = "${hunt.ioc_value}"\n| match alerts, endpoint events, file integrity records\n| ai: summarise, map to ATT&CK, recommend actions`}</pre>
    <div className="cv-row">
      {canHunt && <button type="button" className="cv-btn" disabled={rerunning || pending} onClick={rerun}>{rerunning ? 'Starting…' : 'Run again'}</button>}
      {canHunt && <WatchButton hunt={hunt} />}
      <Link className="cv-btn" to="/hunts?view=schedules">Schedule</Link>
      <Link className="cv-btn" to={`/events?q=${encodeURIComponent(eventsQuery(hunt))}&range=30d`}>Open in Search</Link>
      <Link className="cv-btn" to={`/rules?new=1&query=${encodeURIComponent(eventsQuery(hunt))}`}>Promote to detection rule</Link>
    </div>

    <h3 className="cv-h3">Results · {timeline.length} {timeline.length === 1 ? 'row' : 'rows'}</h3>
    <div className="cv-tablewrap">
      <table className="cv-table" style={{ minWidth: 560 }}>
        <thead><tr><th>Time</th><th>Type</th><th>What</th><th>Host</th><th>Source IP</th>{canHunt && <th aria-label="Pin" />}</tr></thead>
        <tbody>
          {timeline.slice(0, 100).map((entry, index) => (
            <tr key={`${entry.id}-${index}`}>
              <td className="cv-mono cv-dim" style={{ whiteSpace: 'nowrap' }}>{format(new Date(entry.time), 'dd MMM HH:mm:ss')}</td>
              <td>{entry.type === 'alert' ? <Chip tone={severityTone(entry.severity)}>{entry.severity ?? 'alert'}</Chip> : <Chip>event</Chip>}</td>
              <td style={{ overflowWrap: 'anywhere' }}>
                {entry.type === 'alert'
                  ? <Link to={`/alerts?alert=${entry.id}`} style={{ color: '#E8ECF2' }}>{entry.title}</Link>
                  : <span className="cv-dim">{entry.category ?? 'activity'} / {entry.action ?? 'unknown'}{entry.user ? ` · ${entry.user}` : ''}</span>}
              </td>
              <td className="cv-mono">{entry.hostname ?? '—'}</td>
              <td className="cv-mono">{entry.source_ip ?? '—'}</td>
              {canHunt && <td>
                {pinned.has(entry.id) ? <span className="cv-muted cv-small">Pinned</span> : (
                  <button type="button" className="cv-btn cv-btn--sm" disabled={update.isPending}
                    onClick={() => change({ kind: 'add-finding', text: describeRow(entry), ref_type: entry.type, ref_id: entry.id })}>Pin</button>
                )}
              </td>}
            </tr>
          ))}
        </tbody>
      </table>
      {pending && <Empty>{hunt.status === 'pending' ? 'Waiting in the queue…' : 'Hunt in progress; results appear as they come in.'}</Empty>}
      {!pending && timeline.length === 0 && <Empty>No related history was found for this indicator.</Empty>}
    </div>

    <h3 className="cv-h3">Findings{findings.length ? ` · ${findings.length} pinned` : ''}</h3>
    <AnalystFindings hunt={hunt} canEdit={canHunt} busy={update.isPending}
      add={(text, done) => change({ kind: 'add-finding', text }, done)} remove={id => change({ kind: 'remove-finding', finding_id: id })} />
    {hunt.status === 'failed' && <p className="cv-t-bad" style={{ margin: 0 }}>{narrative ?? 'This hunt failed. Run it again to retry.'}</p>}
    {hunt.status === 'done' && (
      <div className="cv-card">
        <div className="cv-row cv-small cv-muted">
          <span className="cv-mono">{hunt.completed_at ? format(new Date(hunt.completed_at), 'HH:mm') : ''}</span>
          <span>AI analyst · verify against the evidence before acting</span>
        </div>
        {narrative ? <MarkdownNote content={narrative} /> : hunt.analysis && !analysis ? <pre className="cv-pre">{hunt.analysis}</pre> : <span className="cv-muted">No narrative was returned.</span>}
        {actions.length > 0 && (
          <>
            <SectionTitle>Recommended next steps</SectionTitle>
            <ol style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 4 }}>
              {actions.map((action, index) => <li key={index}>{action}</li>)}
            </ol>
          </>
        )}
      </div>
    )}
    {pending && <span className="cv-muted">The AI read appears when the hunt completes.</span>}

    <h3 className="cv-h3">Verdict</h3>
    <Verdict hunt={hunt} canEdit={canHunt} busy={update.isPending}
      conclude={(verdict, note) => change({ kind: 'conclude', verdict, conclusion: note })} reopen={() => change({ kind: 'reopen' })} />
    {changeError && <p role="alert" className="cv-t-bad cv-small" style={{ margin: 0 }}>{changeError}</p>}
  </>
}

type TimelineEntry = NonNullable<ThreatHunt['timeline']>[number]

function describeRow(entry: TimelineEntry) {
  const where = [entry.hostname, entry.source_ip].filter(Boolean).join(' / ')
  const what = entry.type === 'alert'
    ? `Alert “${entry.title ?? 'untitled'}”`
    : `${entry.category ?? 'Activity'} / ${entry.action ?? 'unknown'}${entry.user ? ` by ${entry.user}` : ''}`
  return `${what}${where ? ` on ${where}` : ''} at ${format(new Date(entry.time), 'dd MMM HH:mm:ss')}`
}

function Hypothesis({ hunt, canEdit, busy, save }: {
  readonly hunt: ThreatHunt
  readonly canEdit: boolean
  readonly busy: boolean
  readonly save: (text: string, done: () => void) => void
}) {
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState(hunt.hypothesis ?? '')
  if (editing) return (
    <form className="cv-card cv-stack" style={{ gap: 8 }} onSubmit={event => { event.preventDefault(); save(draft.trim(), () => setEditing(false)) }}>
      <label className="cv-eyebrow" htmlFor={`hyp-${hunt.id}`}>Hypothesis</label>
      <textarea id={`hyp-${hunt.id}`} className="cv-textarea" rows={3} maxLength={4000} autoFocus value={draft}
        onChange={event => setDraft(event.target.value)} placeholder="What do you expect to find, and why?" />
      <div className="cv-row">
        <button type="submit" className="cv-btn cv-btn--primary cv-btn--sm" disabled={busy}>{busy ? 'Saving…' : 'Save'}</button>
        <button type="button" className="cv-btn cv-btn--sm" onClick={() => { setDraft(hunt.hypothesis ?? ''); setEditing(false) }}>Cancel</button>
      </div>
    </form>
  )
  return (
    <div className="cv-card cv-card--accent">
      <div className="cv-row cv-row--between">
        <span className="cv-eyebrow">Hypothesis</span>
        {canEdit && <button type="button" className="cv-btn cv-btn--link cv-small" onClick={() => setEditing(true)}>{hunt.hypothesis ? 'Edit' : 'Add hypothesis'}</button>}
      </div>
      {hunt.hypothesis
        ? <p style={{ margin: '4px 0 0', whiteSpace: 'pre-wrap' }}>{hunt.hypothesis}</p>
        : <p className="cv-muted cv-small" style={{ margin: '4px 0 0' }}>No hypothesis written. State what this hunt should prove or rule out.</p>}
    </div>
  )
}

function AnalystFindings({ hunt, canEdit, busy, add, remove }: {
  readonly hunt: ThreatHunt
  readonly canEdit: boolean
  readonly busy: boolean
  readonly add: (text: string, done: () => void) => void
  readonly remove: (id: string) => void
}) {
  const [draft, setDraft] = useState('')
  const findings = hunt.findings ?? []
  return (
    <div className="cv-stack" style={{ gap: 8 }}>
      {findings.map(finding => (
        <div key={finding.id} className="cv-card">
          <div className="cv-row cv-row--between cv-small cv-muted">
            <span>
              {finding.author} · <span className="cv-mono">{format(new Date(finding.created_at), 'dd MMM HH:mm')}</span>
              {finding.ref && <> · {finding.ref.type === 'alert' ? <Link to={`/alerts?alert=${finding.ref.id}`}>alert</Link> : 'event'}</>}
            </span>
            {canEdit && <button type="button" className="cv-btn cv-btn--link cv-small" disabled={busy} onClick={() => remove(finding.id)}>Remove</button>}
          </div>
          <p style={{ margin: '4px 0 0', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{finding.text}</p>
        </div>
      ))}
      {!findings.length && <span className="cv-muted cv-small">No analyst findings yet. Pin rows from the results, or write one below.</span>}
      {canEdit && (
        <form className="cv-row" style={{ alignItems: 'flex-start' }} onSubmit={event => {
          event.preventDefault()
          if (draft.trim()) add(draft.trim(), () => setDraft(''))
        }}>
          <textarea className="cv-textarea" aria-label="New finding" rows={2} maxLength={4000} style={{ flex: 1 }} value={draft}
            onChange={event => setDraft(event.target.value)} placeholder="What did you learn from these results?" />
          <button type="submit" className="cv-btn" disabled={busy || !draft.trim()}>Add finding</button>
        </form>
      )}
    </div>
  )
}

function Verdict({ hunt, canEdit, busy, conclude, reopen }: {
  readonly hunt: ThreatHunt
  readonly canEdit: boolean
  readonly busy: boolean
  readonly conclude: (verdict: HuntVerdict, note: string) => void
  readonly reopen: () => void
}) {
  const [verdict, setVerdict] = useState<HuntVerdict>('inconclusive')
  const [note, setNote] = useState('')
  if (hunt.verdict) {
    const shown = VERDICT[hunt.verdict]
    return (
      <div className={`cv-card${hunt.verdict === 'confirmed' ? ' cv-card--bad' : ''}`}>
        <div className="cv-row cv-row--between">
          <span className="cv-row">
            <Chip tone={shown.tone}>{shown.label}</Chip>
            {hunt.concluded_at && <span className="cv-muted cv-small">Concluded {format(new Date(hunt.concluded_at), 'dd MMM HH:mm')}</span>}
          </span>
          {canEdit && <button type="button" className="cv-btn cv-btn--sm" disabled={busy} onClick={reopen}>Reopen</button>}
        </div>
        {hunt.conclusion
          ? <p style={{ margin: '6px 0 0', whiteSpace: 'pre-wrap' }}>{hunt.conclusion}</p>
          : <p className="cv-muted cv-small" style={{ margin: '6px 0 0' }}>{shown.hint}.</p>}
      </div>
    )
  }
  if (hunt.status === 'pending' || hunt.status === 'running') return <span className="cv-muted">Conclude the hunt once the results are in.</span>
  if (!canEdit) return <span className="cv-muted">Not concluded yet.</span>
  const needsNote = verdict === 'confirmed' && !note.trim()
  return (
    <form className="cv-card cv-stack" style={{ gap: 8 }} onSubmit={event => { event.preventDefault(); if (!needsNote) conclude(verdict, note.trim()) }}>
      <Seg label="Verdict" value={verdict} onChange={setVerdict}
        options={[{ value: 'confirmed', label: 'Confirmed' }, { value: 'benign', label: 'Benign' }, { value: 'inconclusive', label: 'Inconclusive' }]} />
      <span className="cv-muted cv-small">{VERDICT[verdict].hint}.</span>
      <textarea className="cv-textarea" aria-label="Conclusion" rows={3} maxLength={4000} value={note} onChange={event => setNote(event.target.value)}
        placeholder={verdict === 'confirmed' ? 'Required: what was confirmed, and what was done about it' : 'Conclusion (optional)'} />
      <div className="cv-row">
        <button type="submit" className="cv-btn cv-btn--primary" disabled={busy || needsNote}>{busy ? 'Saving…' : 'Conclude hunt'}</button>
      </div>
    </form>
  )
}

function WatchButton({ hunt }: { readonly hunt: ThreatHunt }) {
  const watchlist = useWatchlist()
  const watch = useWatch()
  const [error, setError] = useState('')
  const value = hunt.ioc_type === 'hostname' || hunt.ioc_type === 'hash' ? hunt.ioc_value.toLowerCase() : hunt.ioc_value
  const watched = watchlist.data?.some(entry => entry.entity_type === hunt.ioc_type && entry.value === value)
  if (watched) return <Link className="cv-btn" to="/hunts?view=watchlist">On watchlist</Link>
  return <>
    <button type="button" className="cv-btn" disabled={watch.isPending || watchlist.isPending}
      onClick={() => {
        setError('')
        watch.mutate({ entity_type: hunt.ioc_type, value: hunt.ioc_value, hunt_id: hunt.id, reason: hunt.hypothesis ?? undefined },
          { onError: e => setError(huntError(e)) })
      }}>
      {watch.isPending ? 'Adding…' : 'Watch indicator'}
    </button>
    {error && <span role="alert" className="cv-t-bad cv-small">{error}</span>}
  </>
}
