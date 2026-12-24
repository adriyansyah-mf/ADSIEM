import { CanvasModal } from '@/components/canvas/Modal'
import { useState } from 'react'
import { format } from 'date-fns'
import { Shield, Plus, Trash2, Edit2, Play, CheckCircle, XCircle, Loader2, ToggleLeft, ToggleRight, Download } from 'lucide-react'
import { CanvasHeader, CanvasPage, Chip } from '@/components/canvas/Canvas'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { useYaraRules, useCreateYaraRule, useUpdateYaraRule, useToggleYaraRule, useDeleteYaraRule, useYaraScan, useYaraMemoryScan, useSeedBuiltinRules, useYaraScanTasks } from '@/hooks/useYara'
import type { Agent, AgentTask, YaraRule } from '@/types'

const DEFAULT_RULE = `rule new_rule {
    meta:
        description = "My custom rule"
    strings:
        $s1 = "suspicious string"
        $s2 = /regex_pattern/
    condition:
        any of them
}`

function describeTarget(task: AgentTask): string {
  const p = task.params as { path?: string; recursive?: boolean; pid?: number }
  if (task.task_type === 'memory_scan') return p.pid ? `memory of pid ${p.pid}` : 'memory of every process'
  return `${p.path ?? '?'}${p.recursive ? ' (recursive)' : ''}`
}

function RecentScans({ agents }: { agents: Agent[] }) {
  const { data: tasks = [], isLoading } = useYaraScanTasks()
  const [open, setOpen] = useState<string | null>(null)
  if (isLoading) return <Loader2 size={14} className="animate-spin" />
  if (tasks.length === 0) return null
  const host = (id: string | null) => agents.find(a => a.id === id)?.hostname ?? id?.slice(0, 8) ?? '?'
  return (
    <div className="space-y-1 pt-1 border-t border-border">
      <p className="text-xs cv-muted uppercase font-semibold pt-2">Recent scans</p>
      {tasks.map((t, i) => {
        // the newest scan shows its result; older ones open on click
        const expanded = open === t.id || (open === null && i === 0)
        const running = t.status !== 'done' && t.status !== 'failed'
        const matches = (t.result as { matches?: unknown[] } | null)?.matches?.length ?? 0
        return (
          <div key={t.id} className="text-xs">
            <button onClick={() => setOpen(expanded ? '' : t.id)}
              className="flex items-center gap-2 w-full text-left py-1 hover:text-primary">
              {running ? <Loader2 size={12} className="animate-spin shrink-0" />
                : t.status === 'failed' ? <XCircle size={12} className="text-destructive shrink-0" />
                : matches > 0 ? <XCircle size={12} className="text-red-400 shrink-0" />
                : <CheckCircle size={12} className="text-emerald-400 shrink-0" />}
              <span className="font-medium">{host(t.agent_id)}</span>
              <span className="font-mono cv-muted truncate">{describeTarget(t)}</span>
              <span className="ml-auto cv-muted shrink-0">
                {running ? t.status : t.status === 'failed' ? 'failed' : `${matches} match${matches === 1 ? '' : 'es'}`}
                {' · '}{format(new Date(t.created_at), 'dd MMM HH:mm')}
              </span>
            </button>
            {expanded && <div className="pl-5 pb-2"><ScanResultView task={t} /></div>}
          </div>
        )
      })}
    </div>
  )
}

function ScanResultView({ task }: { task: AgentTask }) {
  if (task.status === 'failed') return <p className="text-xs text-destructive">{task.error}</p>
  if (task.status !== 'done') return (
    <div className="flex items-center gap-2 text-xs cv-muted">
      <Loader2 size={12} className="animate-spin" /> {task.status === 'running' ? 'Scanning…' : 'Waiting for the agent…'}
    </div>
  )
  const memory = task.task_type === 'memory_scan'
  const result = task.result as {
    scanned_files?: number
    skipped_files?: number
    processes_scanned?: number
    processes_skipped?: number
    bytes_scanned?: number
    matches: Array<{
      rule_name: string; file?: string; matched_strings: string[]
      pid?: number; process?: string; address?: string; region?: string; region_path?: string
    }>
    rule_errors?: Array<{ rule: string; error: string }>
    warnings?: string[]
  } | null
  if (!result) return null
  return (
    <div className="space-y-2 mt-2">
      <p className="text-xs cv-muted">
        {memory
          ? <>Scanned {result.processes_scanned} processes ({Math.round((result.bytes_scanned ?? 0) / 1048576)} MiB){result.processes_skipped ? `, ${result.processes_skipped} not readable` : ''}</>
          : <>Scanned {result.scanned_files} files{result.skipped_files ? ` (${result.skipped_files} skipped)` : ''}</>}
        {' '}· {result.matches?.length ?? 0} matches
      </p>
      {(result.rule_errors ?? []).map((e, i) => (
        <p key={`e${i}`} className="text-xs text-amber-400 font-mono">Rule {e.rule} not loaded: {e.error}</p>
      ))}
      {(result.warnings ?? []).map((w, i) => (
        <p key={`w${i}`} className="text-xs text-amber-400">{w}</p>
      ))}
      {(result.matches ?? []).length === 0
        ? <p className="text-xs text-emerald-400">No matches found.</p>
        : (result.matches ?? []).map((m, i) => (
            <div key={i} className="cv-card cv-card--bad text-xs font-mono">
              <div className="font-bold text-red-400">{m.rule_name}</div>
              {memory
                ? <div className="cv-muted">pid {m.pid} {m.process} · {m.address} in {m.region}{m.region_path ? ` ${m.region_path}` : ''}</div>
                : <div className="cv-muted">{m.file}</div>}
              {m.matched_strings?.map((s, j) => <div key={j} className="text-yellow-400">{s}</div>)}
            </div>
          ))}
    </div>
  )
}

export default function YaraPage() {
  const { data: rules = [], isLoading } = useYaraRules()
  const { data: agents = [] } = useQuery<Agent[]>({
    queryKey: ['agents-all'],
    queryFn: () => api.get('/api/agents', { params: { page_size: 100 } }).then(r => r.data.items),
  })
  const createRule = useCreateYaraRule()
  const updateRule = useUpdateYaraRule()
  const toggleRule = useToggleYaraRule()
  const deleteRule = useDeleteYaraRule()
  const scan = useYaraScan()
  const memScan = useYaraMemoryScan()
  const seedBuiltins = useSeedBuiltinRules()

  const [showForm, setShowForm] = useState(false)
  const [editTarget, setEditTarget] = useState<YaraRule | null>(null)
  const [formName, setFormName] = useState('')
  const [formDesc, setFormDesc] = useState('')
  const [formContent, setFormContent] = useState(DEFAULT_RULE)
  const [scanAgent, setScanAgent] = useState('')
  const [scanPath, setScanPath] = useState('/tmp')
  const [scanRecursive, setScanRecursive] = useState(true)
  const [scanTarget, setScanTarget] = useState<'files' | 'memory'>('files')
  const [scanPid, setScanPid] = useState('0')

  const openForm = (rule?: YaraRule) => {
    if (rule) {
      setEditTarget(rule); setFormName(rule.name); setFormDesc(rule.description ?? ''); setFormContent(rule.content)
    } else {
      setEditTarget(null); setFormName(''); setFormDesc(''); setFormContent(DEFAULT_RULE)
    }
    setShowForm(true)
  }

  const saveRule = async () => {
    if (!formName || !formContent) return
    if (editTarget) {
      await updateRule.mutateAsync({ id: editTarget.id, name: formName, description: formDesc || undefined, content: formContent })
    } else {
      await createRule.mutateAsync({ name: formName, description: formDesc || undefined, content: formContent })
    }
    setShowForm(false)
  }

  const handleScan = async () => {
    if (!scanAgent) return
    // the new task shows in Recent scans: the mutations invalidate ['tasks']
    if (scanTarget === 'memory') {
      await memScan.mutateAsync({ agent_id: scanAgent, pid: Math.max(0, parseInt(scanPid, 10) || 0) })
    } else {
      await scan.mutateAsync({ agent_id: scanAgent, path: scanPath, recursive: scanRecursive })
    }
  }

  return (
    <CanvasPage>
      <CanvasHeader title="YARA rules" sub="Rules agents run on new and changed files in temp, download and web folders."
        actions={<>
          <button type="button" onClick={() => seedBuiltins.mutate()} disabled={seedBuiltins.isPending} className="cv-btn"><Download size={13} /> Seed built-ins</button>
          <button type="button" onClick={() => openForm()} className="cv-btn cv-btn--primary"><Plus size={13} /> New rule</button>
        </>} />
      <div className="cv-body space-y-5">

      <p className="text-xs cv-muted">
        Enabled rules also run on every agent as files are created or changed in temp, download and web
        directories; matches raise a “YARA Rule Matched On Endpoint” alert at the rule’s meta severity (or score).
      </p>

      {/* Scan panel */}
      <div className="cv-card">
        <p className="text-xs cv-muted uppercase font-semibold">Run Scan</p>
        <div className="flex gap-3 flex-wrap items-end">
          <div className="space-y-1">
            <p className="text-xs cv-muted">Agent</p>
            <select value={scanAgent} onChange={e => setScanAgent(e.target.value)}
              className="cv-select min-w-[180px]">
              <option value="">Select agent…</option>
              {agents.filter(a => a.status === 'online').map(a => <option key={a.id} value={a.id}>{a.hostname}</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <p className="text-xs cv-muted">Target</p>
            <select value={scanTarget} onChange={e => setScanTarget(e.target.value as 'files' | 'memory')}
              className="cv-select">
              <option value="files">Files</option>
              <option value="memory">Process memory</option>
            </select>
          </div>
          {scanTarget === 'files' ? <>
            <div className="space-y-1">
              <p className="text-xs cv-muted">Path</p>
              <input value={scanPath} onChange={e => setScanPath(e.target.value)}
                className="cv-input font-mono w-40" />
            </div>
            <label className="flex items-center gap-1.5 text-sm cursor-pointer select-none">
              <input type="checkbox" checked={scanRecursive} onChange={e => setScanRecursive(e.target.checked)} className="rounded" />
              Recursive
            </label>
          </> : (
            <div className="space-y-1">
              <p className="text-xs cv-muted">PID (0 = every process)</p>
              <input value={scanPid} onChange={e => setScanPid(e.target.value.replace(/[^0-9]/g, ''))} inputMode="numeric"
                className="cv-input font-mono w-32" />
            </div>
          )}
          <button onClick={handleScan} disabled={!scanAgent || scan.isPending || memScan.isPending}
            className="cv-btn cv-btn--primary">
            {scan.isPending || memScan.isPending ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
            Scan
          </button>
        </div>
        <RecentScans agents={agents} />
      </div>

      {/* Rule editor modal */}
      {showForm && (
        <CanvasModal title={editTarget ? 'Edit Rule' : 'New YARA Rule'} onClose={() => setShowForm(false)} width={672} footer={<>
              <button onClick={() => setShowForm(false)} className="cv-btn">Cancel</button>
              <button onClick={saveRule} disabled={!formName || !formContent || createRule.isPending || updateRule.isPending}
                className="cv-btn cv-btn--primary">
                {createRule.isPending || updateRule.isPending ? 'Saving…' : 'Save Rule'}
              </button>
        </>}>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <p className="text-xs cv-muted mb-1">Name *</p>
              <input value={formName} onChange={e => setFormName(e.target.value)}
                className="cv-input w-full font-mono" />
            </div>
            <div>
              <p className="text-xs cv-muted mb-1">Description</p>
              <input value={formDesc} onChange={e => setFormDesc(e.target.value)}
                className="cv-input w-full" />
            </div>
          </div>
          <div>
            <p className="text-xs cv-muted mb-1">Rule Content *</p>
            <textarea value={formContent} onChange={e => setFormContent(e.target.value)} rows={14}
              className="cv-textarea w-full font-mono resize-y" />
          </div>
        </CanvasModal>
      )}

      {/* Rules list */}
      {isLoading ? <div className="cv-muted text-sm">Loading…</div> : (
        <div className="space-y-2">
          {rules.length === 0 && (
            <div className="cv-card text-center cv-muted text-sm">
              No YARA rules yet. Add one or seed built-ins.
            </div>
          )}
          {rules.map(rule => (
            <div key={rule.id} className={`rounded-lg border bg-card p-4 space-y-2 ${rule.is_enabled ? 'border-border' : 'border-border/40 opacity-60'}`}>
              <div className="flex items-center gap-2">
                <Shield size={14} className={rule.is_enabled ? 'text-primary' : 'text-muted-foreground'} />
                <span className="font-semibold text-sm">{rule.name}</span>
                {rule.cip_newer_available && <Chip tone="info">Versi pusat lebih baru</Chip>}
                {rule.description && <span className="text-xs cv-muted">— {rule.description}</span>}
                <div className="flex gap-1 ml-auto">
                  <button onClick={() => toggleRule.mutate(rule.id)} title={rule.is_enabled ? 'Disable' : 'Enable'}
                    className="cv-icon-btn">
                    {rule.is_enabled ? <ToggleRight size={16} className="text-primary" /> : <ToggleLeft size={16} className="cv-muted" />}
                  </button>
                  <button onClick={() => openForm(rule)} className="cv-icon-btn">
                    <Edit2 size={14} />
                  </button>
                  <button onClick={() => { if (window.confirm(`Delete rule "${rule.name}"?`)) deleteRule.mutate(rule.id) }} className="cv-icon-btn cv-icon-btn--danger">
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
              <details>
                <summary className="text-xs cv-muted cursor-pointer">View rule · created {format(new Date(rule.created_at), 'yyyy-MM-dd')}</summary>
                <pre className="cv-pre text-xs font-mono max-h-40 overflow-auto whitespace-pre">{rule.content}</pre>
              </details>
            </div>
          ))}
        </div>
      )}
      </div>
    </CanvasPage>
  )
}
