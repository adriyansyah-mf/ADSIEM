import { useState } from 'react'
import { format } from 'date-fns'
import { FilePlus, FilePen, FileX, RefreshCw, Plus, Trash2, ToggleLeft, ToggleRight } from 'lucide-react'
import { CanvasHeader, CanvasPage } from '@/components/canvas/Canvas'
import { useFimEvents, useFimPaths, useAddFimPath, useToggleFimPath, useDeleteFimPath } from '@/hooks/useFim'
import type { FimEvent, FimWatchPath } from '@/types'

const TYPE_META = {
  CREATE: { label: 'CREATE', color: 'text-emerald-400', bg: 'bg-emerald-900/30 border-emerald-700' },
  MODIFY: { label: 'MODIFY', color: 'text-yellow-400', bg: 'bg-yellow-900/30 border-yellow-700' },
  DELETE: { label: 'DELETE', color: 'text-red-400',    bg: 'bg-red-900/30 border-red-700' },
  RENAME: { label: 'RENAME', color: 'text-blue-400',   bg: 'bg-blue-900/30 border-blue-700' },
} as const

function TypeBadge({ type }: { type: string }) {
  const m = TYPE_META[type as keyof typeof TYPE_META] ?? { label: type, color: 'text-muted-foreground', bg: 'bg-muted/30 border-border' }
  return (
    <span className={`inline-block text-xs font-mono px-2 py-0.5 rounded border ${m.bg} ${m.color}`}>
      {m.label}
    </span>
  )
}

function WatchPathsPanel() {
  const { data: paths = [] } = useFimPaths()
  const addPath = useAddFimPath()
  const togglePath = useToggleFimPath()
  const deletePath = useDeleteFimPath()
  const [newPath, setNewPath] = useState('')

  const handleAdd = () => {
    const p = newPath.trim()
    if (!p) return
    addPath.mutate(p, { onSuccess: () => setNewPath('') })
  }

  return (
    <div className="cv-card">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold">Watch Paths</h2>
        <span className="text-xs cv-muted">Agents update on next heartbeat (~30s)</span>
      </div>

      <div className="flex gap-2">
        <input
          value={newPath}
          onChange={e => setNewPath(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && handleAdd()}
          placeholder="/path/to/watch"
          className="cv-input flex-1 font-mono"
        />
        <button
          onClick={handleAdd}
          disabled={addPath.isPending || !newPath.trim()}
          className="cv-btn cv-btn--primary"
        >
          <Plus size={12} /> Add
        </button>
      </div>

      <div className="space-y-1">
        {paths.map(p => <WatchPathRow key={p.id} path={p} onToggle={() => togglePath.mutate(p.id)} onDelete={() => deletePath.mutate(p.id)} />)}
        {paths.length === 0 && <p className="text-xs cv-muted py-2">No paths configured.</p>}
      </div>
    </div>
  )
}

function WatchPathRow({ path, onToggle, onDelete }: { path: FimWatchPath; onToggle: () => void; onDelete: () => void }) {
  return (
    <div className={`flex items-center gap-2 px-3 py-1.5 rounded border text-sm ${path.is_enabled ? 'border-border bg-muted/20' : 'border-border/40 bg-muted/5 opacity-60'}`}>
      <span className="flex-1 font-mono text-xs">{path.path}</span>
      <button onClick={onToggle} className="cv-muted hover:text-foreground transition-colors" title={path.is_enabled ? 'Disable' : 'Enable'}>
        {path.is_enabled ? <ToggleRight size={16} className="text-emerald-400" /> : <ToggleLeft size={16} />}
      </button>
      <button onClick={onDelete} className="cv-muted hover:text-destructive transition-colors" title="Remove">
        <Trash2 size={14} />
      </button>
    </div>
  )
}

export default function FimPage() {
  const [filterType, setFilterType] = useState<string>('')
  const [search, setSearch] = useState('')

  const { data = [], isLoading, refetch, isFetching } = useFimEvents(
    filterType ? { event_type: filterType } : undefined
  )

  const filtered = search
    ? data.filter(e => e.path.toLowerCase().includes(search.toLowerCase()))
    : data

  const counts = data.reduce<Record<string, number>>((acc, e) => {
    acc[e.event_type] = (acc[e.event_type] ?? 0) + 1
    return acc
  }, {})

  return (
    <CanvasPage>
      <CanvasHeader title="File integrity" sub="Files and folders the agents watch, and every create, change and delete under them."
        actions={<button type="button" onClick={() => refetch()} disabled={isFetching} className="cv-btn">
          <RefreshCw size={13} className={isFetching ? 'animate-spin' : ''} /> Refresh
        </button>} />
      <div className="cv-body space-y-5">

      <WatchPathsPanel />

      {/* Stats */}
      <div className="grid grid-cols-4 gap-3">
        {(['CREATE', 'MODIFY', 'DELETE', 'RENAME'] as const).map(t => {
          const m = TYPE_META[t]
          const icons = { CREATE: FilePlus, MODIFY: FilePen, DELETE: FileX, RENAME: RefreshCw }
          const Icon = icons[t]
          return (
            <button
              key={t}
              onClick={() => setFilterType(filterType === t ? '' : t)}
              className={`rounded-lg border p-4 text-left transition-all ${filterType === t ? m.bg + ' ' + m.color : 'bg-card border-border hover:bg-muted/50'}`}
            >
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-medium">{t}</span>
                <Icon size={14} />
              </div>
              <div className="text-2xl font-bold">{counts[t] ?? 0}</div>
            </button>
          )
        })}
      </div>

      {/* Search */}
      <div className="flex gap-3">
        <input
          value={search}
          onChange={e => setSearch(e.target.value)}
          placeholder="Filter by path…"
          className="cv-input flex-1"
        />
        {filterType && (
          <button onClick={() => setFilterType('')} className="cv-btn cv-btn--sm">
            Clear: {filterType}
          </button>
        )}
      </div>

      {/* Event table */}
      <div className="cv-tablewrap">
        <table className="cv-table">
          <thead>
            <tr>
              <th className="tracking-wider text-[11px] whitespace-nowrap">Time</th>
              <th className="tracking-wider text-[11px] whitespace-nowrap">Type</th>
              <th className="tracking-wider text-[11px] whitespace-nowrap">Path</th>
              <th className="tracking-wider text-[11px] whitespace-nowrap">SHA-256</th>
              <th className="is-num tracking-wider text-[11px] whitespace-nowrap">Size</th>
            </tr>
          </thead>
          <tbody>
            {isLoading && <tr><td colSpan={5} className="text-center cv-muted">Loading…</td></tr>}
            {!isLoading && filtered.length === 0 && (
              <tr><td colSpan={5} className="text-center cv-muted">No FIM events yet.</td></tr>
            )}
            {filtered.map(ev => <FimRow key={ev.id} ev={ev} />)}
          </tbody>
        </table>
      </div>

      <p className="text-xs cv-muted">
        Showing {filtered.length} events · Refreshes every 15s
      </p>
      </div>
    </CanvasPage>
  )
}

function FimRow({ ev }: { ev: FimEvent }) {
  const [expanded, setExpanded] = useState(false)
  return (
    <>
      <tr className="transition-colors cursor-pointer hover:border-l-2 hover:border-l-cyan-500/40" onClick={() => setExpanded(x => !x)}>
        <td className="font-mono cv-muted whitespace-nowrap">
          {format(new Date(ev.detected_at), 'MM-dd HH:mm:ss')}
        </td>
        <td><TypeBadge type={ev.event_type} /></td>
        <td className="font-mono max-w-sm truncate">{ev.path}</td>
        <td className="font-mono cv-muted">
          {ev.sha256 ? ev.sha256.slice(0, 16) + '…' : '—'}
        </td>
        <td className="is-num cv-muted">
          {ev.size_bytes != null ? formatBytes(ev.size_bytes) : '—'}
        </td>
      </tr>
      {expanded && (
        <tr>
          <td colSpan={5}>
            <div className="grid grid-cols-2 gap-4 text-xs">
              <div><span className="cv-muted">Full path: </span><span className="font-mono">{ev.path}</span></div>
              {ev.sha256 && <div><span className="cv-muted">SHA-256: </span><span className="font-mono break-all">{ev.sha256}</span></div>}
              <div><span className="cv-muted">Agent ID: </span><span className="font-mono">{ev.agent_id}</span></div>
              <div><span className="cv-muted">Detected: </span><span>{format(new Date(ev.detected_at), 'yyyy-MM-dd HH:mm:ss')}</span></div>
            </div>
          </td>
        </tr>
      )}
    </>
  )
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}
