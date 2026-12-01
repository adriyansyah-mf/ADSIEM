import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { format } from 'date-fns'
import {
  AlertTriangle, Ban, Check, Copy, FileText, Globe, Loader2, Lock, Network, ShieldOff, ShieldX, Skull, Star, Syringe,
} from 'lucide-react'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'

interface TreeEvent {
  id: string
  kind: 'file' | 'network' | 'dns' | 'malware' | 'access'
  target?: string
  time: string
  path?: string
  action?: string
  destination?: string
  port?: string
  direction?: string
  query?: string
  answers?: string
  label?: string
  sha256?: string
}

interface ProcessNode {
  id: string
  pid: string
  ppid: string
  image: string
  command_line: string
  parent_image: string
  user: string
  integrity: string
  sha256: string
  start: string | null
  parent_id: string | null
  depth: number
  anchor?: boolean
  synthetic?: boolean
  exited?: string
  exit_code?: string
  events?: TreeEvent[]
  counts?: Partial<Record<'file' | 'network' | 'dns' | 'malware' | 'access', number>>
}

interface TreeAgent {
  id: string
  hostname: string
  status: string
  is_isolated: boolean
  version: string | null
}

interface Tree {
  anchor: string | null
  nodes: ProcessNode[]
  notes: string[]
  agent: TreeAgent | null
}

const base = (p: string) => p.split(/[\\/]/).pop() || p

function when(t?: string | null) {
  if (!t) return ''
  try { return format(new Date(t), 'MMM d HH:mm:ss') } catch { return t }
}

function apiError(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : 'Request failed'
}

/** A button that asks once more before it acts. */
function ConfirmButton({ icon, label, confirm, danger, disabled, onConfirm }: {
  icon: React.ReactNode; label: string; confirm: string; danger?: boolean; disabled?: boolean; onConfirm: () => void
}) {
  const [armed, setArmed] = useState(false)
  if (armed) {
    return (
      <div className="cv-banner cv-small" role="alertdialog" aria-label={label}
        style={{ width: '100%', flexDirection: 'column', alignItems: 'stretch', gap: 8 }}>
        <div className="cv-row" style={{ flexWrap: 'nowrap', alignItems: 'flex-start', gap: 6 }}>
          <AlertTriangle size={13} style={{ flexShrink: 0, marginTop: 2 }} /> <span>{confirm}</span>
        </div>
        <div className="cv-row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" onClick={() => setArmed(false)} className="cv-btn cv-btn--sm">Cancel</button>
          <button type="button" onClick={() => { setArmed(false); onConfirm() }}
            className={`cv-btn cv-btn--sm ${danger ? 'cv-btn--danger' : 'cv-btn--primary'}`}>
            {label}
          </button>
        </div>
      </div>
    )
  }
  return (
    <button type="button" onClick={() => setArmed(true)} disabled={disabled}
      className={`cv-btn cv-btn--sm ${danger ? 'cv-btn--danger' : ''}`}>
      {icon} {label}
    </button>
  )
}

function Row({ n, selected, onSelect, indent, last }: {
  n: ProcessNode; selected: boolean; onSelect: () => void; indent: number; last: boolean
}) {
  const c = n.counts ?? {}
  return (
    <button type="button" onClick={onSelect} aria-current={selected}
      className={`pt-row ${selected ? 'is-active' : ''}`}
      style={{ paddingLeft: 8 + indent * 18 }}>
      {indent > 0 && <span className="cv-muted cv-mono">{last ? '└' : '├'}</span>}
      {n.anchor ? <Star size={12} className="pt-anchor" style={{ flexShrink: 0 }} />
        : <span className={`pt-dot ${n.synthetic ? 'pt-dot--synthetic' : ''}`} />}
      <span className={`pt-row__name ${n.synthetic ? 'cv-muted' : ''}`}>{n.image ? base(n.image) : 'unknown'}</span>
      <span className="cv-muted cv-mono">{n.pid}</span>
      <span className="pt-row__counts cv-muted">
        {!!c.malware && <span className="cv-t-bad"><ShieldX size={11} />{c.malware}</span>}
        {!!c.file && <span><FileText size={11} />{c.file}</span>}
        {!!c.network && <span><Network size={11} />{c.network}</span>}
        {!!c.dns && <span><Globe size={11} />{c.dns}</span>}
        {!!c.access && <span className="cv-t-warn"><Syringe size={11} />{c.access}</span>}
        {n.exited && <span title={`exited ${when(n.exited)}`}>✕</span>}
      </span>
    </button>
  )
}

function EventLine({ e }: { e: TreeEvent }) {
  const icon = e.kind === 'file' ? <FileText size={11} /> : e.kind === 'dns' ? <Globe size={11} />
    : e.kind === 'malware' ? <ShieldX size={11} className="cv-t-bad" />
      : e.kind === 'access' ? <Syringe size={11} className="cv-t-warn" /> : <Network size={11} />
  const text = e.kind === 'file' ? `${e.action || 'file'} ${e.path}`
    : e.kind === 'dns' ? `${e.query}${e.answers ? ` → ${e.answers}` : ''}`
      : e.kind === 'malware' ? `known malware ${e.label} (${e.action}) ${e.path ?? ''}`
        : e.kind === 'access' ? (e.action === 'remote_thread' ? `started a thread in ${e.target}`
          : `opened ${e.target} (${e.action})`)
          : `${e.direction === 'inbound' ? '←' : '→'} ${e.destination}${e.port ? `:${e.port}` : ''}`
  return (
    <div className="cv-row cv-small" style={{ flexWrap: 'nowrap', alignItems: 'flex-start' }}>
      <span className="cv-mono cv-muted" style={{ flexShrink: 0 }}>{when(e.time).split(' ').pop()}</span>
      <span style={{ flexShrink: 0, paddingTop: 2 }}>{icon}</span>
      <span className="cv-mono">{text}</span>
    </div>
  )
}

function Details({ n, agent }: { n: ProcessNode; agent: TreeAgent | null }) {
  const qc = useQueryClient()
  const [copied, setCopied] = useState(false)
  const task = useMutation({
    mutationFn: (body: { task_type: string; params: Record<string, unknown> }) =>
      api.post('/api/tasks', { agent_id: agent!.id, ...body }).then(r => r.data),
    onSuccess: (_, v) => emitToast(`${v.task_type.replace('_', ' ')} sent to ${agent!.hostname}`, 'success'),
    onError: e => emitToast(apiError(e), 'error'),
  })
  const addHash = useMutation({
    mutationFn: () => api.post('/api/malware-hashes', { hashes: [n.sha256], label: base(n.image), reference: `${agent?.hostname ?? ''}:${n.image}` }),
    onSuccess: () => emitToast('Hash added: every agent now checks it', 'success'),
    onError: e => emitToast(apiError(e), 'error'),
  })
  const isolate = useMutation({
    mutationFn: () => api.post(`/api/agents/${agent!.id}/isolate`),
    onSuccess: () => { emitToast(`Isolation requested for ${agent!.hostname}`, 'success'); qc.invalidateQueries({ queryKey: ['process-tree'] }) },
    onError: e => emitToast(apiError(e), 'error'),
  })
  const real = !n.synthetic && !!n.pid
  const busy = task.isPending || addHash.isPending || isolate.isPending

  return (
    <div className="cv-stack" style={{ gap: 12 }}>
      <div className="cv-stack" style={{ gap: 6 }}>
        <div className="cv-row" style={{ gap: 6, fontWeight: 600, overflowWrap: 'anywhere', flexWrap: 'nowrap' }}>
          {n.anchor && <Star size={13} className="pt-anchor" style={{ flexShrink: 0 }} />}{n.image || 'unknown image'}
        </div>
        {n.command_line && <pre className="cv-pre">{n.command_line}</pre>}
      </div>
      <div className="cv-kv">
        <div><span>PID</span><span className="cv-mono">{n.pid || '?'}{n.ppid ? ` (parent ${n.ppid})` : ''}</span></div>
        {n.user && <div><span>User</span><span className="cv-mono">{n.user}{n.integrity ? ` · ${n.integrity}` : ''}</span></div>}
        {n.start && <div><span>Started</span><span>{when(n.start)}</span></div>}
        {n.exited && <div><span>Exited</span><span>{when(n.exited)}{n.exit_code ? ` (code ${n.exit_code})` : ''}</span></div>}
        {n.sha256 && <div>
          <span>SHA-256</span>
          <span><button type="button" title="Copy SHA-256" className="cv-btn--link cv-mono" style={{ display: 'inline', textAlign: 'right' }}
            onClick={() => { navigator.clipboard?.writeText(n.sha256); setCopied(true); setTimeout(() => setCopied(false), 1200) }}>
            {n.sha256} {copied ? <Check size={11} style={{ display: 'inline' }} /> : <Copy size={11} style={{ display: 'inline', opacity: 0.6 }} />}</button></span>
        </div>}
      </div>
      {n.synthetic && (
        <p className="cv-small cv-muted" style={{ margin: 0 }}>No process start was recorded for this one; it is shown from what its child or the alert says.</p>
      )}

      {agent && (
        <div className="cv-stack pt-section" style={{ gap: 8 }}>
          <h3 className="cv-h3">Respond on {agent.hostname}</h3>
          <div className="cv-row">
            <ConfirmButton icon={<Skull size={13} />} label="Kill process" danger disabled={!real || !!n.exited || busy}
              confirm={`Kill PID ${n.pid} on ${agent.hostname}? The agent kills whatever process has this PID now; if ${base(n.image)} already exited, the PID may belong to something else.`}
              onConfirm={() => task.mutate({ task_type: 'kill_process', params: { pid: Number(n.pid) } })} />
            <ConfirmButton icon={<Lock size={13} />} label="Quarantine file" disabled={!n.image || busy}
              confirm={`Lock ${n.image} on ${agent.hostname} so it cannot be read or run? Restore it from the agent's tasks with restore_file.`}
              onConfirm={() => task.mutate({ task_type: 'quarantine_file', params: { path: n.image } })} />
            <ConfirmButton icon={<Ban size={13} />} label="Known malware" disabled={!n.sha256 || busy}
              confirm="Add this SHA-256 to Malware hashes? Every agent then detects it, or blocks it if the action is block."
              onConfirm={() => addHash.mutate()} />
            {agent.is_isolated ? (
              <span className="cv-chip cv-chip--bad" style={{ padding: '4px 8px' }}><ShieldOff size={13} /> Host isolated</span>
            ) : (
              <ConfirmButton icon={<ShieldOff size={13} />} label="Isolate host" danger disabled={busy}
                confirm={`Cut ${agent.hostname} off the network except the SIEM server? Users and services on it lose connectivity until you lift isolation on the Agents page.`}
                onConfirm={() => isolate.mutate()} />
            )}
          </div>
          {!n.sha256 && <p className="cv-small cv-muted" style={{ margin: 0 }}>No SHA-256 for this process (only Sysmon and known-malware events carry one).</p>}
        </div>
      )}

      {(n.events?.length ?? 0) > 0 && (
        <div className="cv-stack pt-section">
          <h3 className="cv-h3">Activity</h3>
          {n.events!.map(e => <EventLine key={e.id} e={e} />)}
        </div>
      )}
    </div>
  )
}

export default function ProcessTree({ alertId }: { alertId: string }) {
  const { data, isLoading, error } = useQuery<Tree>({
    queryKey: ['process-tree', alertId],
    queryFn: () => api.get(`/api/alerts/${alertId}/process-tree`).then(r => r.data),
  })
  const [selected, setSelected] = useState<string | null>(null)

  const rows = useMemo(() => {
    if (!data) return []
    const kids = new Map<string | null, ProcessNode[]>()
    for (const n of data.nodes) {
      const list = kids.get(n.parent_id) ?? []
      list.push(n)
      kids.set(n.parent_id, list)
    }
    const out: { n: ProcessNode; indent: number; last: boolean }[] = []
    const walk = (n: ProcessNode, indent: number, last: boolean) => {
      out.push({ n, indent, last })
      const cs = kids.get(n.id) ?? []
      cs.forEach((c, i) => walk(c, indent + 1, i === cs.length - 1))
    }
    const roots = kids.get(null) ?? []
    roots.forEach((r, i) => walk(r, 0, i === roots.length - 1))
    return out
  }, [data])

  if (isLoading) return <div className="cv-empty" aria-busy="true"><Loader2 size={16} className="animate-spin" style={{ display: 'inline' }} /></div>
  if (error || !data) return <p className="cv-empty cv-t-bad">Could not load the process tree.</p>
  if (data.nodes.length === 0) {
    return <p className="cv-empty">{data.notes[0] ?? 'No process to show.'}</p>
  }
  const current = data.nodes.find(n => n.id === (selected ?? data.anchor)) ?? data.nodes[0]

  return (
    <div className="cv-stack" style={{ gap: 12 }}>
      {data.notes.map(t => <p key={t} className="cv-small cv-muted" style={{ margin: 0 }}>{t}</p>)}
      <div className="pt-layout">
        <div className="cv-card" style={{ padding: 6, gap: 2 }}>
          {rows.map(({ n, indent, last }) => (
            <Row key={n.id} n={n} indent={indent} last={last} selected={n.id === current.id} onSelect={() => setSelected(n.id)} />
          ))}
        </div>
        <div className="cv-card">
          <Details key={current.id} n={current} agent={data.agent} />
        </div>
      </div>
    </div>
  )
}
