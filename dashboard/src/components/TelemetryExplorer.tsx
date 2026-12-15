import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { RefreshCw, Search } from 'lucide-react'
import { format } from 'date-fns'
import { decodeCols, decodeFilters, encodeCols, encodeFilters, flatten } from '@/lib/discoverState'
import QueryBuilder, { EMPTY_GROUP, type Group } from '@/components/QueryBuilder'
import { FieldSidebar } from '@/components/FieldSidebar'
import FilterPills from '@/components/FilterPills'
import { DocTable, type DocRow } from '@/components/DocTable'
import { DocDetail } from '@/components/DocDetail'
import { TelemetryDetails, type TelemetryRecord } from '@/components/TelemetryDetails'
import { useCursorPagination } from '@/hooks/useCursorPagination'
import { useTelemetryFacets, useTelemetryRecords, type TimeWindow } from '@/hooks/useTelemetryRecords'
import { useAgents } from '@/hooks/useAgents'
import { useSearchFields } from '@/hooks/useSearchFields'
import { api } from '@/api/client'
import SavedSearchBar from '@/components/SavedSearchBar'
import QueryInput from '@/components/QueryInput'
import AddToCaseDialog from '@/components/AddToCaseDialog'
import { useAuthStore } from '@/stores/auth'
import { CanvasHeader, CanvasPage, Empty } from '@/components/canvas/Canvas'

type Kind = 'logs' | 'events'
const FIELDS: Readonly<Record<Kind, string[]>> = {
  logs: ['log_type', 'raw_message', 'agent_id', 'created_at', 'decoded_fields.source.ip', 'decoded_fields.user.name'],
  events: ['event_category', 'event_action', 'source_ip', 'user_name', 'group_id', 'created_at', 'decoded_fields.source.ip', 'decoded_fields.user.name'],
}

const RANGES = [
  { value: '15m', label: 'Last 15 minutes', ms: 15 * 60_000 },
  { value: '1h', label: 'Last hour', ms: 3_600_000 },
  { value: '4h', label: 'Last 4 hours', ms: 4 * 3_600_000 },
  { value: '24h', label: 'Last 24 hours', ms: 24 * 3_600_000 },
  { value: '7d', label: 'Last 7 days', ms: 7 * 86_400_000 },
  { value: '30d', label: 'Last 30 days', ms: 30 * 86_400_000 },
] as const

const MODES = [
  { to: '/logs', label: 'Logs' },
  { to: '/events', label: 'Endpoint events' },
  { to: '/live-events', label: 'Live tail' },
]

export default function TelemetryExplorer({ kind }: { readonly kind: Kind }) {
  const [params, setParams] = useSearchParams()
  const search = params.get('q') ?? ''
  const range = RANGES.find(item => item.value === params.get('range')) ?? RANGES[3]
  const from = params.get('from')
  const to = params.get('to')
  const filtersParam = params.get('filters')
  const colsParam = params.get('cols')
  const [draft, setDraft] = useState(search)
  const [showBuilder, setShowBuilder] = useState(false)
  const [builderDraft, setBuilderDraft] = useState<Group>(EMPTY_GROUP)
  const [preferredPageSize, setPreferredPageSize] = useState(50)
  // The relative window is anchored when the query changes, so pages and the chart agree.
  const [anchor, setAnchor] = useState(() => Date.now())
  useEffect(() => { setDraft(search) }, [search])

  // Applied filters and columns live in the URL — a Discover view is a shareable link.
  const defaultCols = useMemo(() => FIELDS[kind].slice(0, 2), [kind])
  const applied = useMemo(() => decodeFilters(filtersParam), [filtersParam])
  const cols = useMemo(() => decodeCols(colsParam, defaultCols), [colsParam, defaultCols])
  const filterTree = encodeFilters(applied) ?? undefined
  const timeWindow: TimeWindow = useMemo(() => from
    ? { since: from, until: to ?? undefined }
    : { since: new Date(anchor - range.ms).toISOString() }, [from, to, anchor, range.ms])

  const patch = (changes: Record<string, string | null>) => setParams(current => {
    const next = new URLSearchParams(current)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    return next
  })
  const runSearch = (value: string) => { setAnchor(Date.now()); patch({ q: value.trim() || null }) }
  const setFilters = (next: Group) => patch({ filters: encodeFilters(next) })
  const setCols = (next: string[]) => patch({ cols: encodeCols(next) })

  // A facet/column value click appends one condition to the top-level group.
  const onFilter = (field: string, value: string, negate: boolean) =>
    setFilters({ ...applied, children: [...applied.children, { field, operator: 'equals', value, negate }] })
  const onExists = (field: string) =>
    setFilters({ ...applied, children: [...applied.children, { field, operator: 'exists', value: '' }] })

  const toggleColumn = (field: string) =>
    setCols(cols.includes(field) ? cols.filter(c => c !== field) : [...cols, field])
  const moveColumn = (field: string, direction: 'left' | 'right') => {
    const i = cols.indexOf(field)
    const j = direction === 'left' ? i - 1 : i + 1
    if (i < 0 || j < 0 || j >= cols.length) return
    const next = [...cols]
    ;[next[i], next[j]] = [next[j], next[i]]
    setCols(next)
  }

  // Query-bar autocomplete: field names until the token has ':', then values of that field.
  const { data: searchFields = [] } = useSearchFields(kind)
  const suggest = async (token: string): Promise<string[]> => {
    const colon = token.indexOf(':')
    if (colon < 0) {
      const needle = token.replace(/^[-+]/, '').toLowerCase()
      if (!needle) return []
      const names = searchFields.map(f => f.name)
      const starts = names.filter(n => n.toLowerCase().startsWith(needle))
      const contains = names.filter(n => !n.toLowerCase().startsWith(needle) && n.toLowerCase().includes(needle))
      return [...starts, ...contains].slice(0, 10).map(n => `${n}:`)
    }
    const lead = /^[-+]/.exec(token)?.[0] ?? ''
    const field = token.slice(lead.length, colon)
    const prefix = token.slice(colon + 1)
    if (!searchFields.some(f => f.name === field && f.aggregatable)) return []
    // Quotes, wildcards, escapes and comparison/range operators are not plain value text: skip rather than ask the server.
    if (prefix.length > 64 || /["\\<>@&~#*?[\]{}()^!=]/.test(prefix)) return []
    const response = await api.get(`/api/${kind}/suggest`, {
      params: { field, prefix: prefix || undefined, search: search || undefined, filter_tree: filterTree, since: timeWindow.since, until: timeWindow.until },
    })
    const rows: { value: string }[] = Array.isArray(response.data) ? response.data : []
    return rows.map(r => r.value).filter(Boolean)
      .map(v => `${lead}${field}:${/^[A-Za-z0-9_.\-/]+$/.test(v) ? v : `"${v.replace(/(["\\])/g, '\\$1')}"`}`)
  }

  const toggleBuilder = () => { if (!showBuilder) setBuilderDraft(applied); setShowBuilder(value => !value) }

  const agents = useAgents(1, 500)
  const agentName = useMemo(() => {
    const map = new Map((agents.data?.items ?? []).map(agent => [agent.id, agent.hostname || agent.name]))
    return (id: string | null | undefined) => (id && map.get(id)) || id || '—'
  }, [agents.data])

  const facets = useTelemetryFacets(kind, search || undefined, filterTree, timeWindow)
  const histogram = facets.data?.histogram ?? []
  const peak = Math.max(1, ...histogram.map(bar => bar.count))
  const zoomTo = (index: number) => {
    const bar = histogram[index]
    const next = histogram[index + 1]
    if (!bar) return
    const start = new Date(bar.t)
    const end = next ? new Date(next.t) : new Date(facets.data?.until ?? Date.now())
    patch({ from: start.toISOString(), to: end.toISOString() })
  }

  const ruleHref = `/rules?new=1${search ? `&query=${encodeURIComponent(search)}` : ''}`
  const rangeLabel = from ? `${format(new Date(from), 'dd MMM HH:mm')} – ${to ? format(new Date(to), 'HH:mm') : 'now'}` : range.label

  return (
    <CanvasPage>
      <CanvasHeader
        title="Search"
        crumb={MODES.find(mode => mode.to === `/${kind}`)?.label}
        sub={kind === 'logs' ? 'Original messages from agents and syslog devices' : 'Decoded endpoint activity: process, network, logon and DNS events'}
        tabs={MODES}
        actions={<>
          <SavedSearchBar kind={kind} query={search} filterTree={filterTree} columns={cols} onLoad={saved => {
            setDraft(saved.query); setAnchor(Date.now())
            const loaded = (saved.filter_tree as Group | null) ?? EMPTY_GROUP
            const savedCols = saved.columns && saved.columns.length ? saved.columns : defaultCols
            patch({ q: saved.query.trim() || null, filters: encodeFilters(loaded), cols: encodeCols(savedCols) })
          }} />
          <Link className="cv-btn" to={ruleHref}>Save as rule</Link>
          <Link className="cv-btn" to="/dashboards">Add to dashboard</Link>
        </>}
      >
        <form className="cv-querybar" onSubmit={event => { event.preventDefault(); runSearch(draft) }}>
          <label htmlFor="telemetry-query" className="sr-only">Query</label>
          <div className="cv-querybar__input">
            <Search size={16} aria-hidden="true" />
            <QueryInput id="telemetry-query" value={draft} onChange={setDraft} suggest={suggest} spellCheck={false} autoComplete="off"
              placeholder={kind === 'logs' ? 'log_type:linux_auth AND raw_message:"Failed password"' : 'event_action:login_failed AND user_name:root'} />
          </div>
          <select className="cv-select cv-querybar__range" aria-label="Time range" value={from ? 'custom' : range.value}
            onChange={event => { setAnchor(Date.now()); patch({ range: event.target.value, from: null, to: null }) }}>
            {from && <option value="custom">{rangeLabel}</option>}
            {RANGES.map(item => <option key={item.value} value={item.value}>{item.label}</option>)}
          </select>
          <button type="submit" className="cv-btn cv-btn--primary cv-querybar__go">Search</button>
        </form>
        <div className="cv-filters" style={{ paddingBottom: 4, flexWrap: 'wrap' }}>
          <span className="cv-muted">Filters</span>
          {from && <span className="cv-filter">time = {rangeLabel}<button type="button" aria-label="Remove time zoom" onClick={() => patch({ from: null, to: null })}>×</button></span>}
          {search && <span className="cv-filter">query<button type="button" aria-label="Clear query" onClick={() => { setDraft(''); runSearch('') }}>×</button></span>}
          <button type="button" className="cv-filter cv-filter--add" aria-expanded={showBuilder} onClick={toggleBuilder}>+ Add filter</button>
          <span className="cv-muted" style={{ marginLeft: 'auto' }}>Lucene: field:value, AND / OR / NOT, quoted phrases, wildcards</span>
        </div>
        <FilterPills kind={kind} tree={applied} onChange={setFilters} />
        {showBuilder && (
          <div className="cv-card" style={{ marginBottom: 12, marginTop: 8 }}>
            <QueryBuilder node={builderDraft} onChange={setBuilderDraft} fields={FIELDS[kind]} />
            <div className="cv-row">
              <button type="button" className="cv-btn cv-btn--primary" onClick={() => { setFilters(builderDraft); setShowBuilder(false) }}>Apply filters</button>
              <button type="button" className="cv-btn" onClick={() => { setBuilderDraft(EMPTY_GROUP); setFilters(EMPTY_GROUP) }}>Reset</button>
            </div>
          </div>
        )}
      </CanvasHeader>

      <div className="cv-split">
        <FieldSidebar kind={kind} columns={cols} onToggleColumn={toggleColumn} onFilter={onFilter} onExists={onExists}
          query={search || undefined} filterTree={filterTree} window={timeWindow} />

        <section className="cv-pane" aria-label="Results">
          <div className="cv-row cv-row--between" style={{ alignItems: 'baseline' }}>
            <p style={{ margin: 0, fontSize: 14 }}>
              <strong style={{ fontVariantNumeric: 'tabular-nums' }}>{facets.data ? facets.data.total.toLocaleString('en-US') : '–'}</strong>{' '}
              <span className="cv-dim">{kind === 'logs' ? 'log lines' : 'events'}{facets.data ? ` · ${(facets.data.took_ms / 1000).toFixed(2)} s` : ''}</span>
            </p>
            <span className="cv-muted cv-small">Click a bar to zoom the time range</span>
          </div>
          <div className="cv-hist" role="img" aria-label={`Event count histogram, ${rangeLabel}`}>
            {histogram.map((bar, index) => (
              <span key={bar.t} title={`${format(new Date(bar.t), 'dd MMM HH:mm')} · ${bar.count.toLocaleString('en-US')}`}
                style={{ height: `${bar.count ? Math.max(3, (bar.count / peak) * 100) : 0}%`, cursor: 'zoom-in' }}
                onClick={() => zoomTo(index)} />
            ))}
          </div>
          <TelemetryResults key={JSON.stringify([kind, search, filterTree, timeWindow])} kind={kind} search={search} filterTree={filterTree}
            timeWindow={timeWindow} cols={cols} agentName={agentName} onFilter={onFilter} onToggleColumn={toggleColumn} onMoveColumn={moveColumn}
            initialPageSize={preferredPageSize} onPageSizeChange={setPreferredPageSize} />
        </section>
      </div>
    </CanvasPage>
  )
}

/** A case note that pins one log line or event: when, where, the key fields and its id. */
function caseNote(row: TelemetryRecord, kind: Kind, agentName: (id: string | null | undefined) => string) {
  const at = 'raw_message' in row ? row.received_at : row.created_at
  const lines = [`**${kind === 'logs' ? 'Log' : 'Event'} from Search** · ${format(new Date(at), 'dd MMM yyyy HH:mm:ss xxx')} · host \`${agentName(row.agent_id)}\``]
  if ('raw_message' in row) {
    lines.push('', '```', (row.raw_message ?? '').slice(0, 2000), '```')
  } else {
    const fields: [string, unknown][] = [['action', row.event_action], ['category', row.event_category], ['user', row.user_name], ['source_ip', row.source_ip],
      ...flatten(row.decoded_fields).slice(0, 15)]
    lines.push('', ...fields.filter(([, v]) => v !== null && v !== undefined && v !== '').map(([k, v]) => `- ${k}: \`${String(v).replace(/`/g, "'").slice(0, 300)}\``))
  }
  lines.push('', `id \`${row.id}\``)
  return lines.join('\n')
}

/** A new query remounts this boundary so old search_after cursors cannot leak. */
function TelemetryResults({ kind, search, filterTree, timeWindow, cols, agentName, onFilter, onToggleColumn, onMoveColumn, initialPageSize, onPageSizeChange }: {
  readonly kind: Kind; readonly search: string; readonly filterTree?: string; readonly timeWindow: TimeWindow
  readonly cols: readonly string[]
  readonly agentName: (id: string | null | undefined) => string
  readonly onFilter: (field: string, value: string, negate: boolean) => void
  readonly onToggleColumn: (field: string) => void
  readonly onMoveColumn: (field: string, direction: 'left' | 'right') => void
  readonly initialPageSize: number; readonly onPageSizeChange: (size: number) => void
}) {
  const pagination = useCursorPagination(initialPageSize)
  const resolveCell = (field: string, value: unknown) => field === 'agent_id' ? agentName(value as string | null | undefined) : undefined
  const { page, pageSize, after, onPageData, goToPage, changePageSize } = pagination
  const [selected, setSelected] = useState<TelemetryRecord | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const [addingToCase, setAddingToCase] = useState<TelemetryRecord | null>(null)
  const canAddToCase = useAuthStore(state => state.hasRole('analyst'))
  const query = useTelemetryRecords<TelemetryRecord>(kind, pageSize, after, search || undefined, filterTree, timeWindow, cols)
  useEffect(() => { if (!query.isPlaceholderData) onPageData(query.data?.next_after) }, [query.data?.next_after, query.isPlaceholderData, onPageData])
  const loading = query.isPending || query.isPlaceholderData
  const items = (query.data?.items ?? []) as DocRow[]
  const openRow = items.find(row => row.id === open) ?? null

  return <>
    <DocTable rows={items} cols={cols} onToggleColumn={onToggleColumn} onMoveColumn={onMoveColumn}
      onFilter={onFilter} onSelect={row => setOpen(open === row.id ? null : row.id)} resolveCell={resolveCell} />
    {query.isError && (
      <div className="cv-empty">
        Could not load {kind}. Your query is kept; check its syntax and try again.{' '}
        <button type="button" className="cv-btn cv-btn--link" onClick={() => { void query.refetch() }}>Retry</button>
      </div>
    )}
    {!query.isError && loading && <Empty>Loading {kind}…</Empty>}
    {!query.isError && !loading && items.length === 0 && <Empty>{search || filterTree ? 'Nothing matches. Widen the time range or remove a filter.' : `No ${kind} in this time range.`}</Empty>}
    {openRow && (
      <div className="cv-card" style={{ marginTop: 12 }}>
        <div className="cv-row" style={{ gap: 12, marginBottom: 8, fontSize: 12.5 }}>
          <button type="button" className="cv-btn cv-btn--link" onClick={() => setSelected(openRow)}>Open evidence view</button>
          {canAddToCase && <button type="button" className="cv-btn cv-btn--link" onClick={() => setAddingToCase(openRow)}>Add to case</button>}
          <button type="button" className="cv-btn cv-btn--link" style={{ marginLeft: 'auto' }} onClick={() => setOpen(null)}>Close detail</button>
        </div>
        <DocDetail row={openRow} cols={cols} onToggleColumn={onToggleColumn} onFilter={onFilter} />
      </div>
    )}
    <div className="cv-row cv-row--between cv-small cv-muted">
      <span>
        {query.isFetching ? 'Updating…' : query.data ? `Page ${page} · ${items.length} shown · updated ${format(new Date(query.dataUpdatedAt), 'HH:mm:ss')}` : ''}
      </span>
      <div className="cv-row">
        <button type="button" className="cv-btn cv-btn--sm" disabled={query.isFetching} onClick={() => { void query.refetch() }}><RefreshCw size={13} /> Refresh</button>
        <select className="cv-select cv-btn--sm" aria-label="Results per page" value={pageSize} disabled={query.isFetching} onChange={event => {
          const size = Number(event.target.value)
          changePageSize(size)
          onPageSizeChange(size)
        }}>
          {[25, 50, 100].map(size => <option key={size} value={size}>{size} / page</option>)}
        </select>
        <button type="button" className="cv-btn cv-btn--sm" disabled={page <= 1 || query.isFetching} onClick={() => goToPage(page - 1)}>Previous</button>
        <button type="button" className="cv-btn cv-btn--sm" disabled={query.isFetching || query.isError || !query.data?.next_after} onClick={() => goToPage(page + 1)}>Next</button>
      </div>
    </div>
    {selected && <TelemetryDetails record={selected} onClose={() => setSelected(null)} />}
    {addingToCase && <AddToCaseDialog subject={`${kind === 'logs' ? 'Log' : 'Event'} at ${format(new Date('raw_message' in addingToCase ? addingToCase.received_at : addingToCase.created_at), 'dd MMM HH:mm:ss')} on ${agentName(addingToCase.agent_id)}`}
      note={caseNote(addingToCase, kind, agentName)} onClose={() => setAddingToCase(null)} />}
  </>
}
