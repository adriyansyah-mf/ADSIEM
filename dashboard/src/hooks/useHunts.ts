import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import type { EntityWatch, HuntVerdict, ThreatHunt } from '@/types'

export function useHunts() {
  return useQuery<ThreatHunt[]>({
    queryKey: ['hunts'],
    queryFn: () => api.get('/api/hunts').then(r => r.data),
    refetchInterval: 8_000,
  })
}

export function useHunt(id: string) {
  return useQuery<ThreatHunt>({
    queryKey: ['hunts', id],
    queryFn: () => api.get(`/api/hunts/${id}`).then(r => r.data),
    refetchInterval: q => q.state.data?.status === 'done' || q.state.data?.status === 'failed' ? false : 3_000,
  })
}

export function useStartHunt() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (data: { ioc_type: string; ioc_value: string; hypothesis?: string }) =>
      api.post('/api/hunts', data).then(r => r.data as ThreatHunt),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['hunts'] }),
  })
}

export type HuntChange =
  | { kind: 'hypothesis'; hypothesis: string }
  | { kind: 'add-finding'; text: string; ref_type?: 'alert' | 'event'; ref_id?: string }
  | { kind: 'remove-finding'; finding_id: string }
  | { kind: 'conclude'; verdict: HuntVerdict; conclusion: string }
  | { kind: 'reopen' }

/** Every analyst edit to a hunt; the response is the updated hunt, written
 * straight into the list so the workspace does not wait for the next poll. */
export function useUpdateHunt(id: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (change: HuntChange) => {
      const base = `/api/hunts/${id}`
      switch (change.kind) {
        case 'hypothesis': return api.patch(base, { hypothesis: change.hypothesis })
        case 'add-finding': return api.post(`${base}/findings`, { text: change.text, ref_type: change.ref_type, ref_id: change.ref_id })
        case 'remove-finding': return api.delete(`${base}/findings/${encodeURIComponent(change.finding_id)}`)
        case 'conclude': return api.post(`${base}/conclude`, { verdict: change.verdict, conclusion: change.conclusion })
        case 'reopen': return api.post(`${base}/reopen`)
      }
    },
    onSuccess: response => {
      const hunt = response.data as ThreatHunt
      qc.setQueryData<ThreatHunt[]>(['hunts'], list => list?.map(item => item.id === hunt.id ? hunt : item))
      qc.setQueryData(['hunts', hunt.id], hunt)
    },
  })
}

export function useWatchlist() {
  return useQuery<EntityWatch[]>({
    queryKey: ['watchlist'],
    queryFn: () => api.get('/api/watchlist').then(r => r.data),
    refetchInterval: 60_000,
  })
}

export function useWatch() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (data: { entity_type: string; value: string; reason?: string; hunt_id?: string; expires_days?: number }) =>
      api.post('/api/watchlist', data).then(r => r.data as EntityWatch),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['watchlist'] }),
  })
}

export function useUnwatch() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.delete(`/api/watchlist/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['watchlist'] }),
  })
}
