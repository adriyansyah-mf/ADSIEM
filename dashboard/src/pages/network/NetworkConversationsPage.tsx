import { useNavigate } from 'react-router-dom'
import { Download, RefreshCw } from 'lucide-react'
import { CanvasHeader, CanvasPage } from '@/components/canvas/Canvas'
import { FilterRow, FlowTable, hostLink, num, toCsv, useExporters, useFilters, useFlows, useTabs, windowLabel } from './shared'

const LIMIT = 500

export default function NetworkConversationsPage() {
  const navigate = useNavigate()
  const { filters, set, params, query } = useFilters()
  const tabs = useTabs(query)
  const flows = useFlows(params, { size: LIMIT })
  const exporters = useExporters()
  const rows = flows.data?.items ?? []
  const download = () => {
    const url = URL.createObjectURL(new Blob([toCsv(rows)], { type: 'text/csv' }))
    const a = Object.assign(document.createElement('a'), { href: url, download: 'network-conversations.csv' })
    a.click()
    URL.revokeObjectURL(url)
  }
  return <CanvasPage>
    <CanvasHeader title="Network flows" tabs={tabs}
      sub="Per-minute conversations between two addresses on one service, largest first. Click an address to open its host view"
      actions={<>
        {flows.isFetching && <span className="cv-muted cv-small">Updating…</span>}
        <button type="button" className="cv-btn" onClick={() => { void flows.refetch() }}><RefreshCw size={14} /> Refresh</button>
        <button type="button" className="cv-btn" disabled={!rows.length} onClick={download}><Download size={14} /> Export CSV</button>
      </>} />
    <div className="cv-pane">
      <FilterRow filters={filters} set={set} exporters={exporters.data?.exporters ?? []} />
      <div className="cv-row cv-row--between cv-small">
        <span className="cv-muted">{flows.data ? <>{num(flows.data.total)} conversation-minutes {windowLabel(filters.hours)}
          {flows.data.total > rows.length && <> · showing the {num(rows.length)} largest</>}</> : '…'}</span>
        <span className="cv-muted">NetFlow is one-way: a session shows as a request row and a response row</span>
      </div>
      <FlowTable rows={rows} agents={flows.data?.agents} loading={flows.isLoading} error={flows.isError} onPickIp={ip => navigate(hostLink(ip, query))} />
    </div>
  </CanvasPage>
}
