import { useEffect, useState } from 'react'
import { formatDistanceToNow } from 'date-fns'
import DataTable from '@/components/DataTable'
import YamlEditor from '@/components/YamlEditor'
import {
  useDecoders, useCreateDecoder, useUpdateDecoder, useDeleteDecoder, useTestDecoder, useToggleDecoder,
} from '@/hooks/useDecoders'
import { CanvasHeader, CanvasPage } from '@/components/canvas/Canvas'
import { Plus, Pencil, Trash2, ToggleLeft, ToggleRight } from 'lucide-react'
import type { Decoder } from '@/types'

const DEFAULT_DECODER = `name: new_decoder
log_type: linux_auth
type: regex
priority: 100
enabled: true
pattern: 'Failed password for (?P<user>\\S+) from (?P<src_ip>\\S+)'
fields:
  event.category: authentication
  event.action: login_failed
  user.name: user
  source.ip: src_ip
`

function DecoderTestPanel({
  yamlContent,
  testDecoder,
}: {
  yamlContent: string
  testDecoder: ReturnType<typeof useTestDecoder>
}) {
  const [rawLog, setRawLog] = useState('')
  const [result, setResult] = useState<{ matched: boolean; decoded_fields?: Record<string, unknown> } | null>(null)

  const handleTest = () => {
    if (!rawLog.trim()) return
    testDecoder.mutate(
      { content: yamlContent, raw_message: rawLog },
      {
        onSuccess: (r) => setResult(r),
      }
    )
  }

  return (
    <div className="border-t border-border px-4 py-3 space-y-2 bg-muted/20">
      <div className="text-xs font-semibold text-muted-foreground uppercase tracking-widest">
        Test Panel — Paste Raw Log
      </div>
      <textarea
        value={rawLog}
        onChange={(e) => setRawLog(e.target.value)}
        placeholder="Paste a raw log line here..."
        rows={2}
        className="w-full px-3 py-2 rounded border border-border bg-background text-sm font-mono focus:outline-none focus:ring-1 focus:ring-primary resize-y"
      />
      <div className="flex items-center gap-3">
        <button
          onClick={handleTest}
          disabled={testDecoder.isPending || !rawLog.trim()}
          className="px-4 py-1.5 rounded border border-border text-sm hover:bg-muted disabled:opacity-40"
        >
          {testDecoder.isPending ? 'Testing…' : 'Run Test'}
        </button>
        {result !== null && (
          <span className={`text-sm font-semibold ${result.matched ? 'text-green-400' : 'text-red-400'}`}>
            {result.matched ? 'Match' : 'No match'}
          </span>
        )}
      </div>
      {result?.matched && result.decoded_fields && (
        <pre className="text-xs font-mono text-muted-foreground bg-background rounded border border-border px-3 py-2 overflow-auto">
          {JSON.stringify(result.decoded_fields, null, 2)}
        </pre>
      )}
    </div>
  )
}

type Shown = 'all' | 'enabled' | 'disabled'

const SHOWN: { key: Shown; label: string }[] = [
  { key: 'all', label: 'All' }, { key: 'enabled', label: 'Enabled' }, { key: 'disabled', label: 'Disabled' },
]

export default function DecodersPage() {
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(25)
  const [search, setSearch] = useState('')
  const [q, setQ] = useState('')
  const [shown, setShown] = useState<Shown>('all')
  useEffect(() => {
    const t = setTimeout(() => { setQ(search.trim()); setPage(1) }, 300)
    return () => clearTimeout(t)
  }, [search])
  const enabled = shown === 'all' ? undefined : shown === 'enabled'
  const { data, isLoading } = useDecoders(page, pageSize, { q, enabled })
  const createDecoder = useCreateDecoder()
  const updateDecoder = useUpdateDecoder()
  const deleteDecoder = useDeleteDecoder()
  const toggleDecoder = useToggleDecoder()
  const testDecoder = useTestDecoder()
  const [editing, setEditing] = useState<Decoder | null>(null)
  const [creating, setCreating] = useState(false)
  const [yamlContent, setYamlContent] = useState('')

  const open = (r: Decoder) => { setEditing(r); setYamlContent(r.content) }
  const close = () => { setEditing(null); setCreating(false) }
  // the editor stays open on a rejected save (invalid YAML, a name in use) so nothing typed is lost
  const handleSave = () => {
    if (editing) {
      updateDecoder.mutate({ id: editing.id, data: { content: yamlContent } }, { onSuccess: close })
    } else {
      // name, log type, priority and enabled are read from the YAML by the server
      createDecoder.mutate({ content: yamlContent, name: 'new', log_type: 'unknown' }, { onSuccess: close })
    }
  }
  const filtered = Boolean(q) || enabled !== undefined

  const columns = [
    { key: 'name', header: 'Name', render: (r: Decoder) => (
      <span className={r.is_enabled ? 'font-medium' : 'text-muted-foreground'}>{r.name}</span>
    )},
    { key: 'log_type', header: 'Log type', render: (r: Decoder) => <span className="font-mono text-xs">{r.log_type}</span> },
    { key: 'priority', header: 'Priority', render: (r: Decoder) => <span className="font-mono text-xs">{r.priority}</span> },
    { key: 'enabled', header: 'Enabled', render: (r: Decoder) => (
      <button onClick={(e) => { e.stopPropagation(); toggleDecoder.mutate({ id: r.id, is_enabled: !r.is_enabled }) }}
        title={r.is_enabled ? 'Disable' : 'Enable'} aria-label={`${r.is_enabled ? 'Disable' : 'Enable'} ${r.name}`}
        disabled={toggleDecoder.isPending} className="p-1 rounded hover:bg-muted transition-colors disabled:opacity-50">
        {r.is_enabled ? <ToggleRight size={16} className="text-primary" /> : <ToggleLeft size={16} className="text-muted-foreground" />}
      </button>
    )},
    { key: 'updated_at', header: 'Updated', render: (r: Decoder) => (
      <span className="text-xs text-muted-foreground" title={new Date(r.updated_at).toLocaleString()}>
        {formatDistanceToNow(new Date(r.updated_at), { addSuffix: true })}
      </span>
    )},
    { key: 'actions', header: '', render: (r: Decoder) => (
      <div className="flex gap-1 justify-end" onClick={(e) => e.stopPropagation()}>
        <button onClick={() => open(r)} title="Edit" aria-label={`Edit ${r.name}`}
          className="p-1 rounded hover:bg-muted transition-colors"><Pencil size={14} /></button>
        <button onClick={() => {
          if (window.confirm(`Delete decoder "${r.name}"? Logs it decoded will no longer get its fields.`)) deleteDecoder.mutate(r.id)
        }} title="Delete" aria-label={`Delete ${r.name}`}
          className="p-1 rounded hover:bg-muted text-destructive transition-colors"><Trash2 size={14} /></button>
      </div>
    )},
  ]

  return (
    <CanvasPage>
      <CanvasHeader title="Decoders"
        sub="Parsers that turn raw log lines into fields rules can match."
        actions={<>
          {data && <span className="text-sm text-muted-foreground">{data.total.toLocaleString()} total</span>}
          <button type="button" onClick={() => { setCreating(true); setYamlContent(DEFAULT_DECODER) }}
            className="cv-btn cv-btn--primary"><Plus size={14} /> New decoder</button>
        </>} />
      <div className="cv-body space-y-5">
      <p className="text-xs text-muted-foreground max-w-3xl">
        For each log, the enabled decoders of its log type are tried by priority, lowest first, and the first that matches
        is used. Name, log type, priority and enabled are read from the YAML. Workers pick up changes within a minute.
      </p>

      <div className="flex flex-wrap gap-1 border-b border-border" role="tablist">
        {SHOWN.map(tab => (
          <button key={tab.key} role="tab" aria-selected={shown === tab.key}
            onClick={() => { setShown(tab.key); setPage(1) }}
            className={`px-3 py-1.5 text-sm border-b-2 -mb-px ${shown === tab.key
              ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground'}`}>
            {tab.label}
          </button>
        ))}
      </div>

      {isLoading ? <div className="text-muted-foreground text-sm">Loading…</div> : (
        <DataTable
          columns={columns}
          data={data?.items ?? []}
          total={data?.total ?? 0}
          page={page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={(s) => { setPageSize(s); setPage(1) }}
          onSearch={setSearch}
          initialSearch={search}
          searchPlaceholder="Name or log type"
          onRowClick={open}
          exportFilename="decoders.csv"
          emptyTitle={filtered ? 'No decoders match' : 'No decoders yet'}
          emptyDescription={filtered ? 'Try another name, log type or tab.' : 'Add one with New Decoder.'}
        />
      )}
      {(editing || creating) && (
        <YamlEditor
          title={editing ? `Edit: ${editing.name}` : 'New Decoder'}
          value={yamlContent}
          onChange={setYamlContent}
          onSave={handleSave}
          onClose={close}
          footer={
            <DecoderTestPanel
              key={editing?.id ?? 'new'}
              yamlContent={yamlContent}
              testDecoder={testDecoder}
            />
          }
        />
      )}
      </div>
    </CanvasPage>
  )
}
