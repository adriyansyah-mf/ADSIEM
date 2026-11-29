import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'
import { useAuthStore } from '@/stores/auth'
import { Chip } from '@/components/canvas/Canvas'

export interface CaseAssignment {
  enabled: boolean
  group_id: string
  available: boolean
  next_user_id: string | null
  analysts: { user_id: string; username: string; available: boolean; on_shift: boolean; open_cases: number }[]
}

export function useCaseAssignment(enabled = true) {
  return useQuery<CaseAssignment>({
    queryKey: ['case-assignment'], enabled,
    queryFn: () => api.get('/api/case-assignment').then(r => r.data),
    refetchInterval: 30_000,
  })
}

/** Auto-assignment on the Cases page: whether it is on, each analyst's open
 * cases (the next case goes to the one marked "next"), and the viewer's own
 * availability for new cases. */
export default function CaseAssignmentPanel() {
  const qc = useQueryClient()
  const userId = useAuthStore(state => state.user?.id)
  const isAdmin = useAuthStore(state => state.hasRole('admin'))
  const query = useCaseAssignment()
  const toggle = useMutation({
    mutationFn: (available: boolean) => api.put('/api/case-assignment/me', { available }).then(r => r.data),
    onSuccess: (_, available) => {
      emitToast(available ? 'You are available for new cases' : 'New cases will skip you until you are available again', 'success')
      void qc.invalidateQueries({ queryKey: ['case-assignment'] })
    },
    onError: () => emitToast('Could not change your availability', 'error'),
  })
  if (!query.data) return null
  const data = query.data
  const nobody = data.enabled && !data.next_user_id
  // a group with a shift roster has analysts the roster does not put on now
  const shiftsLimit = data.analysts.some(a => !a.on_shift)
  const onShiftNobody = nobody && shiftsLimit && data.analysts.some(a => a.available)

  return <section className="panel" aria-label="Case auto-assignment">
    <div className="filter-bar" style={{ alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
      <div className="control-cluster" style={{ gap: 8 }}>
        <strong>Auto-assign</strong>
        <Chip tone={data.enabled ? 'good' : 'muted'}>{data.enabled ? 'On' : 'Off'}</Chip>
        <span className="table-secondary">
          {data.enabled ? `New cases go to the available${shiftsLimit ? ', on-shift' : ''} analyst with the fewest open cases.`
            : <>New cases stay unassigned.{isAdmin && <> Turn on <strong>Case Auto-Assign</strong> in <Link to="/settings">Settings</Link>.</>}</>}
        </span>
      </div>
      <label className="control-cluster" style={{ gap: 6, marginLeft: 'auto' }}>
        <input type="checkbox" checked={data.available} disabled={toggle.isPending}
          onChange={event => toggle.mutate(event.target.checked)} />
        <span>I'm available for new cases</span>
      </label>
    </div>
    {nobody && <p className="table-secondary" role="status" style={{ marginTop: 8 }}>
      {onShiftNobody ? <>No analyst is on shift: new cases stay unassigned. See the <Link to="/shifts/roster">shift roster</Link>.</>
        : 'No analyst is available: new cases stay unassigned.'}</p>}
    {data.analysts.length > 0 && <ul className="control-cluster" style={{ flexWrap: 'wrap', gap: 6, marginTop: 8, listStyle: 'none', padding: 0 }}
      aria-label="Open cases per analyst">
      {data.analysts.map(a => <li key={a.user_id}>
        <Chip tone={!a.available || !a.on_shift ? 'muted' : a.user_id === data.next_user_id && data.enabled ? 'info' : 'good'}>
          {a.user_id === userId ? 'You' : a.username} · {a.open_cases} open
          {!a.available ? ' · away' : !a.on_shift ? ' · off shift' : a.user_id === data.next_user_id && data.enabled ? ' · next' : ''}
        </Chip>
      </li>)}
    </ul>}
  </section>
}
