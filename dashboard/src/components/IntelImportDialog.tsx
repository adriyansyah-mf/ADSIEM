import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { apiError } from '@/hooks/useWebProtection'
import { WorkspaceDialog } from '@/components/WorkspaceDialog'
import { Chip, Empty, type Tone } from '@/components/canvas/Canvas'

type Destination = 'ip_blocks' | 'web_blocks' | 'malware_hashes'

interface ParsedIndicator {
  value: string
  kind: 'ip' | 'cidr' | 'domain' | 'url' | 'sha256' | 'sha1' | 'md5'
  normalized: string | null
  destination: Destination | null
  reason: string | null
  note: string | null
}

interface ParseResult {
  format: 'csv' | 'stix' | 'text'
  indicators: ParsedIndicator[]
  counts: Record<Destination | 'unsupported', number>
  skipped: number
  skipped_samples: string[]
  truncated: boolean
}

interface Outcome { destination: Destination; sent: number; done: number; errors: { value: string; detail: string }[] }

const DEST: Record<Destination, { label: string; tone: Tone; hint: string }> = {
  ip_blocks: { label: 'IP blocklist', tone: 'bad', hint: 'Agents drop traffic to and from these addresses' },
  web_blocks: { label: 'Web protection', tone: 'warn', hint: 'Agents block these domains (a URL blocks its whole domain)' },
  malware_hashes: { label: 'Malware hashes', tone: 'info', hint: 'Agents block or report these files on execution' },
}
const FORMAT_LABEL = { csv: 'CSV', stix: 'STIX 2.x', text: 'plain text' }
const CHUNK = 500
const PREVIEW_ROWS = 200

function chunks<T>(items: T[], size: number): T[][] {
  const out: T[][] = []
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size))
  return out
}

function expiry(days: string): string | undefined {
  return days ? new Date(Date.now() + Number(days) * 86_400_000).toISOString() : undefined
}

/** Paste or upload indicators (text, CSV or STIX), check the preview, then send
 * each group to its own blocklist. Each endpoint keeps its own permission check. */
export default function IntelImportDialog({ onClose }: { readonly onClose: () => void }) {
  const qc = useQueryClient()
  const [content, setContent] = useState('')
  const [format, setFormat] = useState<'auto' | 'csv' | 'stix' | 'text'>('auto')
  const [fileName, setFileName] = useState('')
  const [preview, setPreview] = useState<ParseResult | null>(null)
  const [include, setInclude] = useState<Record<Destination, boolean>>({ ip_blocks: true, web_blocks: true, malware_hashes: true })
  const [reason, setReason] = useState('')
  const [days, setDays] = useState('90')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [outcomes, setOutcomes] = useState<Outcome[] | null>(null)

  const readFile = (file: File | undefined) => {
    if (!file) return
    if (file.size > 2_000_000) { setError('The file is larger than 2 MB. Split it and import the parts.'); return }
    setError('')
    setFileName(file.name)
    void file.text().then(text => {
      setContent(text)
      if (/\.json$|\.stix/i.test(file.name)) setFormat('stix')
      else if (/\.csv$|\.tsv$/i.test(file.name)) setFormat('csv')
    })
  }

  const parse = async () => {
    setBusy(true); setError('')
    try {
      const response = await api.post<ParseResult>('/api/intel/parse', { content, format })
      setPreview(response.data)
      if (!reason) setReason(fileName ? `Imported from ${fileName}` : 'Imported indicator list')
    } catch (e) {
      setError(apiError(e, 'Could not read these indicators.'))
    } finally { setBusy(false) }
  }

  const commit = async () => {
    if (!preview) return
    setBusy(true); setError('')
    const results: Outcome[] = []
    const values = (destination: Destination) => [...new Set(preview.indicators
      .filter(item => item.destination === destination && item.normalized).map(item => item.normalized as string))]
    const note = reason.trim().slice(0, 500)
    for (const destination of ['ip_blocks', 'web_blocks', 'malware_hashes'] as const) {
      const list = values(destination)
      if (!include[destination] || !list.length) continue
      const outcome: Outcome = { destination, sent: list.length, done: 0, errors: [] }
      try {
        if (destination === 'malware_hashes') {
          await api.post('/api/malware-hashes', { hashes: list, label: note.slice(0, 100), reference: 'Indicator import' })
          outcome.done = list.length
        } else {
          const url = destination === 'ip_blocks' ? '/api/ip-blocks/bulk' : '/api/web-blocks/bulk'
          for (const part of chunks(list, CHUNK)) {
            const response = await api.post<{ done: number; errors: Outcome['errors'] }>(url, { action: 'block', values: part, reason: note, expires_at: expiry(days) })
            outcome.done += response.data.done
            outcome.errors.push(...response.data.errors)
          }
        }
      } catch (e) {
        outcome.errors.push({ value: `${list.length - outcome.done} not sent`, detail: apiError(e, 'The request failed') })
      }
      results.push(outcome)
    }
    setOutcomes(results)
    setBusy(false)
    void qc.invalidateQueries({ queryKey: ['ip-blocks'] })
    void qc.invalidateQueries({ queryKey: ['intel-total'] })
    void qc.invalidateQueries({ queryKey: ['web-protection'] })
    void qc.invalidateQueries({ queryKey: ['malware-hashes'] })
    void qc.invalidateQueries({ queryKey: ['iocs'] })
  }

  const selected = preview ? (Object.keys(DEST) as Destination[]).filter(d => include[d]).reduce((sum, d) => sum + preview.counts[d], 0) : 0

  return (
    <WorkspaceDialog title="Add indicators" wide busy={busy} onClose={onClose}
      description="Paste a list or upload a CSV or STIX 2.x file. Nothing is blocked until you confirm the preview.">
      {outcomes ? (
        <div className="cv-stack" style={{ gap: 12 }}>
          {outcomes.length === 0 && <Empty>Nothing was selected to import.</Empty>}
          {outcomes.map(outcome => (
            <div key={outcome.destination} className={`cv-card${outcome.errors.length ? ' cv-card--warn' : ''}`}>
              <div className="cv-row cv-row--between">
                <strong>{DEST[outcome.destination].label}</strong>
                <span className={outcome.errors.length ? 'cv-t-warn' : 'cv-t-good'}>{outcome.done.toLocaleString('en-US')} of {outcome.sent.toLocaleString('en-US')} added</span>
              </div>
              {outcome.errors.length > 0 && (
                <ul className="cv-small" style={{ margin: '6px 0 0', paddingLeft: 18 }}>
                  {outcome.errors.slice(0, 8).map((item, index) => <li key={index}><span className="cv-mono">{item.value}</span>: {item.detail}</li>)}
                  {outcome.errors.length > 8 && <li className="cv-muted">and {outcome.errors.length - 8} more</li>}
                </ul>
              )}
            </div>
          ))}
          <div className="cv-row"><button type="button" className="cv-btn cv-btn--primary" onClick={onClose}>Done</button></div>
        </div>
      ) : !preview ? (
        <form className="cv-stack" style={{ gap: 10 }} onSubmit={event => { event.preventDefault(); if (content.trim()) void parse() }}>
          <textarea className="cv-textarea cv-mono" aria-label="Indicators" rows={10} value={content} autoFocus
            onChange={event => { setContent(event.target.value); setFileName('') }}
            placeholder={'203.0.113.9\nevil[.]example\nhxxps://login-micros0ft[.]com/auth\n9f2c…a41e (SHA-256)'} />
          <div className="cv-row" style={{ flexWrap: 'wrap' }}>
            <label className="cv-btn" style={{ cursor: 'pointer' }}>
              Upload file
              <input type="file" accept=".csv,.tsv,.txt,.json,.stix,.stix2" className="sr-only" onChange={event => readFile(event.target.files?.[0])} />
            </label>
            {fileName && <span className="cv-muted cv-small">{fileName}</span>}
            <select className="cv-select" aria-label="Format" value={format} onChange={event => setFormat(event.target.value as typeof format)}>
              <option value="auto">Format: detect</option><option value="text">Plain text</option><option value="csv">CSV</option><option value="stix">STIX 2.x JSON</option>
            </select>
            <span style={{ flex: 1 }} />
            <button type="button" className="cv-btn" onClick={onClose}>Cancel</button>
            <button type="submit" className="cv-btn cv-btn--primary" disabled={busy || !content.trim()}>{busy ? 'Reading…' : 'Preview'}</button>
          </div>
          <p className="cv-muted cv-small" style={{ margin: 0 }}>
            Defanged values (hxxp, [.]) are restored. A CSV needs a column named indicator, value, ioc, ip, domain, url or hash; a description column becomes the reason.
          </p>
          {error && <p role="alert" className="cv-t-bad cv-small" style={{ margin: 0 }}>{error}</p>}
        </form>
      ) : (
        <div className="cv-stack" style={{ gap: 12 }}>
          <p className="cv-muted cv-small" style={{ margin: 0 }}>
            Read as {FORMAT_LABEL[preview.format]}: {preview.indicators.length.toLocaleString('en-US')} indicators
            {preview.skipped > 0 && <>, {preview.skipped.toLocaleString('en-US')} values skipped (e.g. <span className="cv-mono">{preview.skipped_samples.slice(0, 3).join(', ')}</span>)</>}
            {preview.truncated && <span className="cv-t-warn">; only the first {preview.indicators.length.toLocaleString('en-US')} are kept</span>}.
          </p>
          <div className="cv-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 8 }}>
            {(Object.keys(DEST) as Destination[]).map(destination => (
              <label key={destination} className="cv-card" style={{ cursor: preview.counts[destination] ? 'pointer' : 'default', opacity: preview.counts[destination] ? 1 : 0.5 }}>
                <span className="cv-row">
                  <input type="checkbox" checked={include[destination] && preview.counts[destination] > 0} disabled={!preview.counts[destination]}
                    onChange={event => setInclude(current => ({ ...current, [destination]: event.target.checked }))} />
                  <strong>{DEST[destination].label}</strong>
                  <Chip tone={DEST[destination].tone}>{preview.counts[destination].toLocaleString('en-US')}</Chip>
                </span>
                <span className="cv-muted cv-small">{DEST[destination].hint}</span>
              </label>
            ))}
          </div>
          {preview.counts.unsupported > 0 && <p className="cv-t-warn cv-small" style={{ margin: 0 }}>{preview.counts.unsupported} indicators cannot be blocked (see the notes below) and will be left out.</p>}

          <div className="cv-tablewrap" style={{ maxHeight: 320, overflow: 'auto' }}>
            <table className="cv-table" style={{ minWidth: 640 }}>
              <thead><tr><th>Type</th><th>Indicator</th><th>Goes to</th><th>Note</th></tr></thead>
              <tbody>
                {preview.indicators.slice(0, PREVIEW_ROWS).map((item, index) => (
                  <tr key={`${item.value}-${index}`}>
                    <td><Chip>{item.kind}</Chip></td>
                    <td className="cv-mono" style={{ overflowWrap: 'anywhere', maxWidth: 280 }}>{item.value}</td>
                    <td>{item.destination ? DEST[item.destination].label : <span className="cv-t-warn">Not blockable</span>}</td>
                    <td className="cv-small" style={{ overflowWrap: 'anywhere' }}>{[item.note, item.reason].filter(Boolean).join(' · ') || <span className="cv-dim">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {preview.indicators.length > PREVIEW_ROWS && <Empty>and {(preview.indicators.length - PREVIEW_ROWS).toLocaleString('en-US')} more</Empty>}
            {preview.indicators.length === 0 && <Empty>No indicators were found in this input.</Empty>}
          </div>

          <div className="cv-row" style={{ flexWrap: 'wrap', alignItems: 'flex-end' }}>
            <input className="cv-input" aria-label="Reason" style={{ flex: '2 1 260px' }} maxLength={500} value={reason} onChange={event => setReason(event.target.value)} placeholder="Reason recorded on each block" />
            <select className="cv-select" aria-label="Block expiry" value={days} onChange={event => setDays(event.target.value)}>
              <option value="30">IP and web blocks expire in 30 days</option><option value="90">… in 90 days</option><option value="365">… in a year</option><option value="">Never expire</option>
            </select>
          </div>
          {error && <p role="alert" className="cv-t-bad cv-small" style={{ margin: 0 }}>{error}</p>}
          <div className="cv-row">
            <button type="button" className="cv-btn" disabled={busy} onClick={() => setPreview(null)}>Back</button>
            <span style={{ flex: 1 }} />
            <button type="button" className="cv-btn cv-btn--primary" disabled={busy || selected === 0} onClick={() => void commit()}>
              {busy ? 'Importing…' : `Import ${selected.toLocaleString('en-US')} indicators`}
            </button>
          </div>
        </div>
      )}
    </WorkspaceDialog>
  )
}
