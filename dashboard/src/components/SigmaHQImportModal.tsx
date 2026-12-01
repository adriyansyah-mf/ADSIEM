import { useRef, useState } from 'react'
import { Download, Upload } from 'lucide-react'
import { CanvasModal } from '@/components/canvas/Modal'
import { useImportSigmaHQ, useUploadSigmaHQ } from '@/hooks/useRules'
import type { SigmaHQImportResult } from '@/types'

const RULESETS = [
  { value: 'core', label: 'Core', hint: 'stable/test, high & critical — the recommended baseline (~1.4k rules)' },
  { value: 'core+', label: 'Core+', hint: 'adds medium level' },
  { value: 'core++', label: 'Core++', hint: 'adds experimental rules' },
  { value: 'emerging_threats', label: 'Emerging threats', hint: 'campaign / CVE specific add-on' },
  { value: 'all', label: 'All rules', hint: 'everything except deprecated (~3.3k rules)' },
]
const LEVELS = ['critical', 'high', 'medium', 'low', 'informational']
const STATUSES = ['stable', 'test', 'experimental']

function toggle(list: string[], v: string) {
  return list.includes(v) ? list.filter(x => x !== v) : [...list, v]
}

export default function SigmaHQImportModal({ onClose }: { onClose: () => void }) {
  const [ruleset, setRuleset] = useState('core')
  const [levels, setLevels] = useState(['critical', 'high'])
  const [statuses, setStatuses] = useState(['stable', 'test'])
  const [result, setResult] = useState<SigmaHQImportResult | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)
  const importRules = useImportSigmaHQ()
  const uploadRules = useUploadSigmaHQ()
  const busy = importRules.isPending || uploadRules.isPending

  const runImport = () =>
    importRules.mutate({ ruleset, enable_levels: levels, enable_statuses: statuses }, { onSuccess: setResult })

  const runUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    uploadRules.mutate({ file, enable_levels: levels, enable_statuses: statuses }, {
      onSuccess: setResult,
      onSettled: () => { if (fileRef.current) fileRef.current.value = '' },
    })
  }

  const chip = (active: boolean) =>
    `cv-btn cv-btn--sm ${active ? 'cv-btn--on' : ''}`

  return (
    <CanvasModal title="Import SigmaHQ rules" onClose={onClose} locked={busy} width={576} footer={<>
          <input ref={fileRef} type="file" accept=".zip" className="hidden" onChange={runUpload} />
          <button onClick={() => fileRef.current?.click()} disabled={busy}
            title="For servers without internet access: upload a release zip from github.com/SigmaHQ/sigma/releases"
            className="cv-btn">
            <Upload size={14} /> Upload zip
          </button>
          <button onClick={runImport} disabled={busy}
            className="cv-btn cv-btn--primary">
            <Download size={14} /> {busy ? 'Importing…' : 'Import latest release'}
          </button>
        </>}>
          <p className="cv-muted text-xs">
            Imports the official <a className="underline" href="https://github.com/SigmaHQ/sigma" target="_blank" rel="noreferrer">SigmaHQ</a> release.
            Running it again updates rules to the latest release; rules you edited here are kept as they are.
          </p>

          <div>
            <div className="text-xs font-semibold mb-1">Ruleset</div>
            <div className="space-y-1">
              {RULESETS.map(r => (
                <label key={r.value} className="flex items-start gap-2 cursor-pointer">
                  <input type="radio" name="ruleset" checked={ruleset === r.value} onChange={() => setRuleset(r.value)} className="mt-1" />
                  <span><span className="font-medium">{r.label}</span> <span className="cv-muted text-xs">— {r.hint}</span></span>
                </label>
              ))}
            </div>
          </div>

          <div>
            <div className="text-xs font-semibold mb-1">Enable new rules with level</div>
            <div className="flex flex-wrap gap-1">
              {LEVELS.map(l => <button key={l} onClick={() => setLevels(toggle(levels, l))} className={chip(levels.includes(l))}>{l}</button>)}
            </div>
            <div className="text-xs font-semibold mt-2 mb-1">and status</div>
            <div className="flex flex-wrap gap-1">
              {STATUSES.map(s => <button key={s} onClick={() => setStatuses(toggle(statuses, s))} className={chip(statuses.includes(s))}>{s}</button>)}
            </div>
            <p className="cv-muted text-xs mt-1">
              Other rules are imported disabled, as are rules for log sources this platform doesn't collect (cloud, macOS, …).
            </p>
          </div>

          {result && (
            <div className="cv-card cv-card--accent text-xs">
              <div className="font-semibold">Imported {result.release}</div>
              <div>
                {result.total} rules · <b>{result.created}</b> new · <b>{result.updated}</b> updated · {result.unchanged} unchanged
                {result.kept_local_edits > 0 && <> · {result.kept_local_edits} kept (edited locally)</>}
              </div>
              <div>{result.enabled} new rules enabled · {result.not_collected} not collected · {result.rejected} rejected</div>
              {result.rejected_examples.map((r, i) => <div key={i} className="text-destructive font-mono break-all">{r}</div>)}
            </div>
          )}
    </CanvasModal>
  )
}
