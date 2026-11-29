import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { FlaskConical, Layers } from 'lucide-react'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'

export interface StagedPolicy {
  ring: 0 | 1
  version: string
  staged_by: string | null
  staged_at: string | null
  rings: Record<'0' | '1' | '2', number>
}

interface Simulation {
  changes: { setting: string; from: unknown; to: unknown }[]
  exclusions_added: number
  exclusions_removed: number
  rings: Record<'0' | '1' | '2', number>
  alerts: { days: number; scanned: number; hidden: number; truncated: boolean
    samples: { id: string; title: string; hostname: string | null; created_at: string | null }[]
    by_exclusion: { kind: string; value: string; hidden: number }[] }
  unchanged: boolean
}

const RING = ['ring 0 (canary)', 'rings 0 and 1 (early)']

function detail(e: unknown, fallback: string) {
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof d === 'string' ? d : fallback
}

function show(value: unknown) {
  if (value === null || value === undefined) return 'not set'
  return typeof value === 'object' ? JSON.stringify(value) : String(value)
}

/** Try a policy change before every agent gets it: simulate what it changes
 * and hides, then stage it to the canary ring, widen it, and promote it. */
export default function PolicyRollout({ group, staged, draft, canEdit }: {
  readonly group: string
  readonly staged: StagedPolicy | null
  readonly draft: () => unknown
  readonly canEdit: boolean
}) {
  const qc = useQueryClient()
  const url = `/api/policies/${encodeURIComponent(group)}`
  const [sim, setSim] = useState<Simulation | null>(null)
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['policy', group] }); void qc.invalidateQueries({ queryKey: ['policies'] }) }
  const simulate = useMutation({
    mutationFn: () => api.post<Simulation>(`${url}/simulate`, draft()).then(r => r.data),
    onSuccess: setSim,
    onError: e => emitToast(detail(e, 'Could not simulate this policy'), 'error'),
  })
  const stage = useMutation({
    mutationFn: (ring: 0 | 1) => api.put(`${url}/staged`, { settings: draft(), ring }),
    onSuccess: (_, ring) => { refresh(); setSim(null); emitToast(`Staged to ${RING[ring]}`, 'success') },
    onError: e => emitToast(detail(e, 'Could not stage this policy'), 'error'),
  })
  const act = useMutation({
    mutationFn: (action: 'advance' | 'promote' | 'discard') =>
      action === 'discard' ? api.delete(`${url}/staged`) : api.post(`${url}/staged/${action}`),
    onSuccess: (_, action) => { refresh(); emitToast(action === 'discard' ? 'Staged change discarded' : action === 'promote' ? 'Promoted to every agent' : 'Stage widened', 'success') },
    onError: e => emitToast(detail(e, 'Could not change the stage'), 'error'),
  })
  const busy = simulate.isPending || stage.isPending || act.isPending

  return (
    <section className="space-y-3 rounded border border-border p-3" aria-label="Rollout">
      {staged ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Layers size={14} aria-hidden="true" />
            <strong>A staged change runs on {RING[staged.ring]}</strong>
            <span className="text-xs text-muted-foreground">
              {staged.rings['0'] + (staged.ring >= 1 ? staged.rings['1'] : 0)} of {staged.rings['0'] + staged.rings['1'] + staged.rings['2']} agents
              {staged.staged_by ? ` · by ${staged.staged_by}` : ''}{staged.staged_at ? ` · ${new Date(staged.staged_at).toLocaleString()}` : ''}
            </span>
          </div>
          <p className="text-xs text-muted-foreground">
            Agents in the stage run the staged policy; the others keep the saved one. Alert exclusions in it apply to alerts
            once promoted. Set agents' rings on <Link className="underline" to="/agent-updates">Agent updates</Link>.
          </p>
          {canEdit && (
            <div className="flex flex-wrap gap-2">
              {staged.ring === 0 && <button className="px-3 py-1.5 rounded border border-border text-sm hover:bg-muted" disabled={busy} onClick={() => act.mutate('advance')}>Widen to ring 1</button>}
              <button className="px-3 py-1.5 rounded bg-primary text-primary-foreground text-sm disabled:opacity-50" disabled={busy}
                onClick={() => { if (window.confirm(`Give the staged policy to every agent in ${group}?`)) act.mutate('promote') }}>Promote to all</button>
              <button className="px-3 py-1.5 rounded border border-border text-sm hover:bg-muted" disabled={busy} onClick={() => act.mutate('discard')}>Discard</button>
            </div>
          )}
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">
          Save applies the policy to every agent in {group}. To try it first, simulate it, then stage it to the canary ring.
        </p>
      )}

      <div className="flex flex-wrap gap-2">
        <button className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-border text-sm hover:bg-muted" disabled={busy} onClick={() => simulate.mutate()}>
          <FlaskConical size={13} /> {simulate.isPending ? 'Simulating…' : 'Simulate changes'}
        </button>
        {canEdit && !staged && <>
          <button className="px-3 py-1.5 rounded border border-border text-sm hover:bg-muted" disabled={busy} onClick={() => stage.mutate(0)}>Stage to ring 0</button>
          <button className="px-3 py-1.5 rounded border border-border text-sm hover:bg-muted" disabled={busy} onClick={() => stage.mutate(1)}>Stage to rings 0-1</button>
        </>}
      </div>

      {sim && (
        <div className="space-y-2 text-sm" aria-live="polite">
          {sim.unchanged ? <p className="text-muted-foreground">This is the saved policy: nothing would change.</p> : <>
            <p>
              Agents that would get it: ring 0 <strong>{sim.rings['0']}</strong>, ring 1 <strong>{sim.rings['1']}</strong>, everyone else <strong>{sim.rings['2']}</strong>.
            </p>
            {sim.changes.length > 0 && (
              <ul className="list-disc pl-5 text-xs">
                {sim.changes.map(c => <li key={c.setting}><code>{c.setting}</code>: {show(c.from)} → {show(c.to)}</li>)}
              </ul>
            )}
            <p className="text-xs">
              Exclusions: {sim.exclusions_added} added, {sim.exclusions_removed} removed.
              {sim.alerts.by_exclusion.length > 0 && <> The new alert exclusions would have hidden <strong>{sim.alerts.hidden}</strong> of {sim.alerts.scanned} alerts in the last {sim.alerts.days} days{sim.alerts.truncated ? ' (most recent only)' : ''}.</>}
            </p>
            {sim.alerts.by_exclusion.length > 0 && (
              <ul className="list-disc pl-5 text-xs">
                {sim.alerts.by_exclusion.map(e => <li key={`${e.kind}:${e.value}`}><code>{e.value}</code> ({e.kind}): {e.hidden} alerts</li>)}
                {sim.alerts.samples.map(a => <li key={a.id} className="text-muted-foreground"><Link className="underline" to={`/alerts?alert=${a.id}`}>{a.title}</Link>{a.hostname ? ` · ${a.hostname}` : ''}</li>)}
              </ul>
            )}
          </>}
        </div>
      )}
    </section>
  )
}
