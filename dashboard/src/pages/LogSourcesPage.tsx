import { useState, useMemo } from 'react'
import { Link, useParams, useNavigate } from 'react-router-dom'
import { useAgent, useLogSources, useAddLogSource, useUpdateLogSource, useDeleteLogSource } from '@/hooks/useAgents'
import { useDecoders } from '@/hooks/useDecoders'
import StatusBadge from '@/components/StatusBadge'
import { Trash2, Plus, ArrowLeft, ToggleLeft, ToggleRight } from 'lucide-react'
import { CanvasHeader, CanvasPage } from '@/components/canvas/Canvas'
import type { LogSource } from '@/types'

export default function LogSourcesPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { data: agent } = useAgent(id!)
  const { data: sources, isLoading } = useLogSources(id!)
  const addSource = useAddLogSource(id!)
  const updateSource = useUpdateLogSource(id!)
  const deleteSource = useDeleteLogSource(id!)

  // Build log type list dynamically from active decoders
  const { data: decoderPages } = useDecoders(1, 200)
  const LOG_TYPES = useMemo(() => {
    const fromDecoders = (decoderPages?.items ?? [])
      .filter(d => d.is_enabled)
      .map(d => ({ value: d.log_type, label: d.log_type }))
    const seen = new Set<string>()
    const unique = fromDecoders.filter(t => seen.has(t.value) ? false : (seen.add(t.value), true))
    unique.sort((a, b) => a.value.localeCompare(b.value))
    unique.push({ value: 'custom', label: 'custom — type manually' })
    return unique
  }, [decoderPages])

  const [path, setPath] = useState('')
  const [logType, setLogType] = useState('')
  const [customType, setCustomType] = useState('')
  const [error, setError] = useState('')

  const resolvedType = logType === 'custom' ? customType : logType

  const handleAdd = () => {
    if (!path.trim()) { setError('Path is required'); return }
    if (!resolvedType.trim()) { setError('Log type is required'); return }
    setError('')
    addSource.mutate(
      { path: path.trim(), log_type: resolvedType.trim(), is_enabled: true },
      { onSuccess: () => { setPath(''); setLogType(''); setCustomType('') } },
    )
  }

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') handleAdd()
  }

  return (
    <CanvasPage>
      <CanvasHeader title="Log sources" tabs={[]}
        crumb={<><Link to="/agents">Agents</Link> / {agent?.hostname ?? 'agent'} / Log sources</>}
        sub={agent ? <>{agent.name} · <span className="cv-mono">{agent.hostname}</span> <StatusBadge status={agent.status} /></> : undefined}
        actions={<button type="button" onClick={() => navigate('/agents')} className="cv-btn"><ArrowLeft size={14} /> Back to agents</button>} />
      <div className="cv-body" style={{ maxWidth: 900 }}>

      {/* Add form */}
      <div className="cv-card mb-6">
        <h2 className="text-sm font-semibold mb-3">Add Log Source</h2>
        <div className="flex flex-col gap-2">
          <input
            value={path}
            onChange={(e) => setPath(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="/var/log/auth.log  or  /opt/device/*.log"
            className="cv-input w-full font-mono"
          />
          <div className="flex gap-2">
            <select
              value={logType}
              onChange={(e) => setLogType(e.target.value)}
              className="cv-select flex-1"
            >
              <option value="">— Select log type —</option>
              {LOG_TYPES.map(t => (
                <option key={t.value} value={t.value}>{t.label}</option>
              ))}
            </select>
            {logType === 'custom' && (
              <input
                value={customType}
                onChange={(e) => setCustomType(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder="my_log_type"
                className="cv-input w-40"
              />
            )}
            <button
              onClick={handleAdd}
              disabled={addSource.isPending}
              className="cv-btn cv-btn--primary"
            >
              <Plus size={14} />
              {addSource.isPending ? 'Adding…' : 'Add'}
            </button>
          </div>
          {error && <p className="text-xs text-destructive">{error}</p>}
          {addSource.isError && (
            <p className="text-xs text-destructive">Failed to add source. Check path and try again.</p>
          )}
        </div>
      </div>

      {/* Sources list */}
      <div>
        <h2 className="text-sm font-semibold mb-2 cv-muted uppercase tracking-wide">
          Active Sources ({(sources ?? []).length})
        </h2>
        {isLoading ? (
          <div className="cv-muted text-sm">Loading…</div>
        ) : (sources ?? []).length === 0 ? (
          <div className="cv-empty cv-card">
            No log sources configured. Add one above.
          </div>
        ) : (
          <div className="space-y-2">
            {(sources ?? []).map((s: LogSource) => (
              <div key={s.id}
                className="cv-card flex-row items-center justify-between">
                <div>
                  <div className="font-mono text-sm">{s.path}</div>
                  <div className="text-xs cv-muted mt-0.5">{s.log_type}</div>
                </div>
                <div className="flex items-center gap-3">
                  <button
                    onClick={() => updateSource.mutate({ sourceId: s.id, data: { ...s, is_enabled: !s.is_enabled } })}
                    className="flex items-center gap-1 text-xs cv-muted hover:text-foreground"
                    title={s.is_enabled ? 'Disable' : 'Enable'}
                  >
                    {s.is_enabled
                      ? <ToggleRight size={18} className="text-green-500" />
                      : <ToggleLeft size={18} />}
                  </button>
                  <StatusBadge status={s.is_enabled ? 'online' : 'offline'} />
                  <button
                    onClick={() => { if (confirm(`Remove ${s.path}?`)) deleteSource.mutate(s.id) }}
                    className="text-destructive hover:opacity-70 ml-1"
                    title="Remove"
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <p className="mt-6 text-xs cv-muted">
        Changes are picked up by the agent on the next heartbeat (default every 30 s).
        Glob patterns are supported, e.g. <span className="font-mono">/opt/device/*.log</span> for daily-rotating files.
      </p>
      </div>
    </CanvasPage>
  )
}
