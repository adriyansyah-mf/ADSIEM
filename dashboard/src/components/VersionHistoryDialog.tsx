import { useMemo, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { format } from 'date-fns'
import { api } from '@/api/client'
import { apiError } from '@/hooks/useWebProtection'
import { WorkspaceDialog } from '@/components/WorkspaceDialog'
import { Chip, Empty, Seg } from '@/components/canvas/Canvas'

export interface ContentVersion {
  version: number
  content: string
  summary: string | null
  author: string | null
  created_at: string | null
  current: boolean
}

type DiffLine = { kind: 'same' | 'add' | 'del'; text: string }
const MAX_DIFF_LINES = 4000

/** Line diff by longest common subsequence: fine for rules and workflow
 * graphs, which are at most a few hundred lines. */
export function diffLines(before: string, after: string): DiffLine[] | null {
  const a = before.split('\n')
  const b = after.split('\n')
  if (a.length + b.length > MAX_DIFF_LINES) return null
  const lcs: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0))
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1])
    }
  }
  const out: DiffLine[] = []
  let i = 0
  let j = 0
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) { out.push({ kind: 'same', text: a[i] }); i++; j++ }
    else if (lcs[i + 1][j] >= lcs[i][j + 1]) out.push({ kind: 'del', text: a[i++] })
    else out.push({ kind: 'add', text: b[j++] })
  }
  while (i < a.length) out.push({ kind: 'del', text: a[i++] })
  while (j < b.length) out.push({ kind: 'add', text: b[j++] })
  return out
}

/** Keep changed lines and 3 lines of context around them. */
function hunks(lines: DiffLine[]): (DiffLine | { kind: 'gap'; count: number })[] {
  const keep = lines.map(() => false)
  lines.forEach((line, index) => {
    if (line.kind === 'same') return
    for (let k = Math.max(0, index - 3); k <= Math.min(lines.length - 1, index + 3); k++) keep[k] = true
  })
  const out: (DiffLine | { kind: 'gap'; count: number })[] = []
  let gap = 0
  lines.forEach((line, index) => {
    if (keep[index]) {
      if (gap) { out.push({ kind: 'gap', count: gap }); gap = 0 }
      out.push(line)
    } else gap++
  })
  if (gap) out.push({ kind: 'gap', count: gap })
  return out
}

const LINE_STYLE = {
  add: { background: 'rgba(63, 185, 120, 0.14)', color: '#8FE0B0' },
  del: { background: 'rgba(240, 90, 90, 0.14)', color: '#F2A0A0' },
  same: { color: '#9AA3B2' },
} as const

/** Saved versions of a rule or playbook: pick one, compare it, restore it. */
export default function VersionHistoryDialog<T>({ title, listUrl, restoreUrl, canRestore, onRestored, onClose }: {
  readonly title: string
  readonly listUrl: string
  readonly restoreUrl: (version: number) => string
  readonly canRestore: boolean
  readonly onRestored: (data: T) => void
  readonly onClose: () => void
}) {
  const query = useQuery<{ versions: ContentVersion[] }>({
    queryKey: ['content-versions', listUrl],
    queryFn: () => api.get(listUrl).then(r => r.data),
  })
  const versions = query.data?.versions ?? []
  const current = versions.find(v => v.current) ?? versions[0]
  const [picked, setPicked] = useState<number | null>(null)
  const [against, setAgainst] = useState<'current' | 'previous'>('current')
  const chosen = versions.find(v => v.version === picked) ?? versions.find(v => !v.current) ?? versions[0]
  const index = chosen ? versions.indexOf(chosen) : -1
  const base = against === 'previous' ? versions[index + 1] : current
  const restore = useMutation({
    mutationFn: (version: number) => api.post<T>(restoreUrl(version)).then(r => r.data),
    onSuccess: data => { onRestored(data); onClose() },
  })

  const diff = useMemo(() => {
    if (!chosen || !base || base === chosen) return null
    // base -> chosen: against "current" this is what restoring the chosen version would change
    return diffLines(base.content, chosen.content)
  }, [chosen, base])
  const changed = diff ? diff.filter(line => line.kind !== 'same').length : 0

  return (
    <WorkspaceDialog title={title} wide busy={restore.isPending} onClose={onClose}
      description="Every saved change is kept. Restoring saves the old content as a new version.">
      {query.isPending && <Empty>Loading versions…</Empty>}
      {query.isError && <Empty>Could not load the version history.</Empty>}
      {query.data && (
        <div className="cv-row" style={{ alignItems: 'stretch', flexWrap: 'wrap', gap: 12 }}>
          <ol className="cv-stack" aria-label="Versions" style={{ listStyle: 'none', margin: 0, padding: 0, gap: 4, flex: '0 1 230px', maxHeight: 460, overflow: 'auto' }}>
            {versions.map(version => (
              <li key={version.version}>
                <button type="button" className="cv-list__item" aria-current={version === chosen}
                  style={{ width: '100%', textAlign: 'left' }} onClick={() => setPicked(version.version)}>
                  <span className="cv-list__title">
                    v{version.version} {version.current && <Chip tone="good">CURRENT</Chip>}
                  </span>
                  <span className="cv-list__meta">
                    <span>{version.author ?? 'system'}</span>
                    {version.created_at && <span className="cv-mono">{format(new Date(version.created_at), 'dd MMM yyyy HH:mm')}</span>}
                  </span>
                  {version.summary && version.summary !== 'Current' && <span className="cv-muted cv-small">{version.summary}</span>}
                </button>
              </li>
            ))}
          </ol>

          <section className="cv-stack" aria-label="Changes" style={{ flex: '1 1 420px', minWidth: 0, gap: 8 }}>
            {chosen && <>
              <div className="cv-row cv-row--between" style={{ flexWrap: 'wrap' }}>
                <Seg label="Compare with" value={against} onChange={setAgainst}
                  options={[{ value: 'current', label: 'Current' }, { value: 'previous', label: 'Previous version' }]} />
                {canRestore && !chosen.current && (
                  <button type="button" className="cv-btn cv-btn--primary" disabled={restore.isPending}
                    onClick={() => { if (window.confirm(`Restore version ${chosen.version}? It is saved as a new version.`)) restore.mutate(chosen.version) }}>
                    {restore.isPending ? 'Restoring…' : `Restore v${chosen.version}`}
                  </button>
                )}
              </div>
              <span className="cv-muted cv-small">
                {!base || base === chosen ? (chosen.current ? 'This is the current version.' : 'This is the oldest version kept.')
                  : `v${base.version} → v${chosen.version}: ${changed} line${changed === 1 ? '' : 's'} differ`}
              </span>
              {restore.isError && <p role="alert" className="cv-t-bad cv-small" style={{ margin: 0 }}>{apiError(restore.error, 'Could not restore this version.')}</p>}
              <pre className="cv-pre" style={{ maxHeight: 400, overflow: 'auto', margin: 0, padding: 0 }}>
                {diff
                  ? hunks(diff).map((line, i) => line.kind === 'gap'
                    ? <div key={i} className="cv-dim" style={{ padding: '2px 10px', fontStyle: 'italic' }}>⋯ {line.count} unchanged line{line.count === 1 ? '' : 's'}</div>
                    : <div key={i} style={{ ...LINE_STYLE[line.kind], padding: '0 10px', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
                      {line.kind === 'add' ? '+ ' : line.kind === 'del' ? '- ' : '  '}{line.text}
                    </div>)
                  : <div style={{ padding: '8px 10px', whiteSpace: 'pre-wrap' }}>{chosen.content}</div>}
              </pre>
            </>}
          </section>
        </div>
      )}
    </WorkspaceDialog>
  )
}
