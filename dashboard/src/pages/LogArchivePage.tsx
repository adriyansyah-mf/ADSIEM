import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, Loader2, ShieldAlert, ShieldCheck } from 'lucide-react'
import { format } from 'date-fns'
import { api } from '@/api/client'
import { CanvasHeader, CanvasPage } from '@/components/canvas/Canvas'

// The worker's daily log archive, read-only (server-api/app/api/routes/log_archive.py).
// Nothing here restores, edits or deletes a file: restore stays a CLI task on the server.

interface ArchiveFile {
  day: string; part: number; seq: number; file: string; records: number
  bytes: number | null; first: string | null; last: string | null; sha256: string
}
interface ChainListing { files: ArchiveFile[]; unreadable: string[]; missing_days: string[] }
interface ChainVerdict { files: number; problems: string[]; missing_days: string[]; ok: boolean }
interface VerifyStatus {
  state: 'running' | 'done' | 'error'; mode: 'links' | 'full'; started_at: string
  finished_at?: string; by?: string; progress?: string; error?: string
  result?: { ok: boolean; logs: ChainVerdict; alerts: ChainVerdict }
}
interface Archive { available: boolean; chains: Record<'logs' | 'alerts', ChainListing>; verify: VerifyStatus | null }

const CHAINS: ['logs' | 'alerts', string][] = [['logs', 'Logs'], ['alerts', 'Alerts']]

function size(n: number | null): string {
  if (n == null) return 'missing'
  if (n < 1024) return `${n} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let v = n / 1024, u = 0
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++ }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[u]}`
}

function VerifyPanel({ status }: { readonly status: VerifyStatus | null }) {
  const qc = useQueryClient()
  const start = useMutation({
    mutationFn: (mode: 'links' | 'full') => api.post('/api/archive/verify', { mode }).then(r => r.data),
    onSettled: () => qc.invalidateQueries({ queryKey: ['archive'] }),
  })
  const running = status?.state === 'running' || start.isPending
  const verdict = status?.result
  return (
    <section className="space-y-2" aria-label="Verification">
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="cv-btn" disabled={running} onClick={() => start.mutate('links')}
          title="Checks the chain between the .sum files. Takes seconds.">
          <ShieldCheck size={14} /> Verify chain
        </button>
        <button type="button" className="cv-btn" disabled={running} onClick={() => start.mutate('full')}
          title="Also recomputes the sha256 of every archived file. Reads the whole archive; can take minutes.">
          <ShieldCheck size={14} /> Verify chain and file contents
        </button>
        {running && <span className="text-sm cv-muted flex items-center gap-1"><Loader2 size={14} className="animate-spin" />
          {status?.progress ?? 'starting'}</span>}
        {start.isError && <span role="alert" className="text-sm text-destructive">
          {(start.error as { response?: { status?: number } })?.response?.status === 409 ? 'A verification is already running.' : 'Could not start the verification.'}</span>}
      </div>
      {status?.state === 'error' && <p role="alert" className="text-sm text-destructive">Verification failed: {status.error}</p>}
      {status?.state === 'done' && verdict && (
        <div className={`rounded border p-3 text-sm ${verdict.ok ? 'border-green-600/40' : 'border-red-600/50'}`}>
          <p className="flex items-center gap-1 font-medium">
            {verdict.ok ? <ShieldCheck size={14} /> : <ShieldAlert size={14} />}
            {verdict.ok ? 'Archive intact' : 'Problems found'}
            <span className="cv-muted font-normal">
              {' '}· {status.mode === 'full' ? 'chain and file contents' : 'chain only'} · {format(new Date(status.finished_at ?? status.started_at), 'yyyy-MM-dd HH:mm')}
              {status.by && ` · by ${status.by}`}
            </span>
          </p>
          {CHAINS.map(([c, label]) => {
            const v = verdict[c]
            return <div key={c} className="mt-1">
              <span className="cv-muted">{label}: {v.files.toLocaleString()} files</span>
              {v.missing_days.length > 0 && <p className="text-destructive">No archive for {v.missing_days.join(', ')}</p>}
              {v.problems.map(p => <p key={p} className="text-destructive font-mono break-all">{p}</p>)}
            </div>
          })}
        </div>
      )}
    </section>
  )
}

export default function LogArchivePage() {
  const [busy, setBusy] = useState<string | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const query = useQuery<Archive>({
    queryKey: ['archive'],
    queryFn: () => api.get('/api/archive').then(r => r.data),
    refetchInterval: q => (q.state.data?.verify?.state === 'running' ? 2_000 : 60_000),
  })

  const download = async (chain: string, name: string) => {
    setBusy(name); setFailed(null)
    let href: string | null = null
    try {
      const res = await api.get(`/api/archive/files/${chain}/${name}`, { responseType: 'blob' })
      href = URL.createObjectURL(res.data)
      const a = document.createElement('a')
      a.href = href
      a.download = name
      a.click()
    } catch {
      setFailed(name)
    } finally {
      if (href) URL.revokeObjectURL(href)
      setBusy(null)
    }
  }

  const data = query.data
  const logs = data?.chains.logs.files ?? []
  const total = CHAINS.reduce((n, [c]) => n + (data?.chains[c].files.reduce((s, f) => s + (f.bytes ?? 0), 0) ?? 0), 0)
  return (
    <CanvasPage>
      <CanvasHeader title="Log archive" crumb="Log archive"
        sub="One compressed file per day, each tied to the one before by its checksum. Read-only." />
      <div className="cv-body space-y-4">
        <p className="text-xs cv-muted max-w-3xl">
          Raw logs and alerts move here each day before they are purged from search. A file holds a whole day of raw
          logs, so downloads and verifications are recorded in the audit log. Each <span className="font-mono">.sum</span> file
          holds the checksum an auditor can check a download against. Restoring a day into search is done on the server
          (<span className="font-mono">python -m worker.archive restore</span>).
        </p>
        {query.isLoading ? <div className="text-sm cv-muted">Loading...</div>
          : query.isError || !data ? <div className="text-sm text-destructive">Could not load the archive.</div>
          : !data.available ? <div className="text-sm text-destructive">The archive folder is not available to the API. Check that the archive volume is mounted.</div>
          : <>
            <p className="text-sm">
              {logs.length.toLocaleString()} log files{logs.length > 0 && <> from {logs[logs.length - 1].day} to {logs[0].day}</>}
              <span className="cv-muted"> · {size(total)} in total</span>
              {data.chains.logs.missing_days.length > 0 && <span className="text-destructive"> · no archive for {data.chains.logs.missing_days.length} day(s): {data.chains.logs.missing_days.join(', ')}</span>}
            </p>
            <VerifyPanel status={data.verify} />
            {failed && <p role="alert" className="text-sm text-destructive">Could not download {failed}.</p>}
            {CHAINS.map(([c, label]) => {
              const files = data.chains[c].files
              if (files.length === 0 && data.chains[c].unreadable.length === 0) return null
              return <div key={c} className="space-y-1">
                <h2 className="text-sm font-medium">{label}</h2>
                {data.chains[c].unreadable.length > 0 && <p className="text-sm text-destructive">Unreadable checksum files: {data.chains[c].unreadable.join(', ')}</p>}
                <div className="cv-tablewrap">
                  <table className="cv-table">
                    <thead><tr className="text-[11px] tracking-wider">
                      <th>Day</th><th>Events</th><th>Size</th><th>Covers</th><th>sha256</th><th aria-label="Download" />
                    </tr></thead>
                    <tbody>
                      {files.map(f => (
                        <tr key={f.file}>
                          <td className="whitespace-nowrap tabular-nums">{f.day}{f.part > 1 && <span className="cv-muted"> · part {f.part}</span>}</td>
                          <td className="tabular-nums">{f.records.toLocaleString()}</td>
                          <td className={`tabular-nums whitespace-nowrap ${f.bytes == null ? 'text-destructive' : ''}`}>{size(f.bytes)}</td>
                          <td className="cv-muted whitespace-nowrap tabular-nums">{f.first && f.last ? `${f.first.slice(11, 16)} – ${f.last.slice(11, 16)} UTC` : '—'}</td>
                          <td className="font-mono cv-muted" title={f.sha256}>{f.sha256.slice(0, 12)}…</td>
                          <td className="whitespace-nowrap text-right">
                            <button type="button" className="ui-button ui-button--quiet" disabled={busy !== null || f.bytes == null}
                              onClick={() => void download(c, f.file)}>
                              {busy === f.file ? <Loader2 size={14} className="animate-spin" /> : <Download size={14} />} Download
                            </button>
                            <button type="button" className="ui-button ui-button--quiet" disabled={busy !== null}
                              onClick={() => void download(c, f.file.replace('.ndjson.gz', '.sum'))}>.sum</button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            })}
          </>}
      </div>
    </CanvasPage>
  )
}
