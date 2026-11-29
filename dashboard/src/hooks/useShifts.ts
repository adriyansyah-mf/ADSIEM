import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'

export interface ShiftDef { id: string; name: string; start: string; end: string; overnight: boolean }
export interface ShiftPerson {
  user_id: string; username: string; available: boolean; on_shift: boolean
  current_shift: string | null; next_shift: { name: string; starts_at: string } | null
}
export interface ShiftsView {
  group_id: string
  timezone: string
  now: string
  roster_active: boolean
  shifts: ShiftDef[]
  people: ShiftPerson[]
  weekly: { user_id: string; weekday: number; shift_id: string }[]
  dates: { user_id: string; on_date: string; shift_id: string | null }[]
}

export const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] as const

export function useShifts() {
  return useQuery<ShiftsView>({
    queryKey: ['shifts'],
    queryFn: () => api.get('/api/shifts').then(r => r.data),
    refetchInterval: 60_000,
  })
}

function useSave<T>(path: string, done: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: T) => api.put(path, body).then(r => r.data as ShiftsView),
    onSuccess: data => {
      qc.setQueryData(['shifts'], data)
      void qc.invalidateQueries({ queryKey: ['case-assignment'] })
      emitToast(done, 'success')
    },
    onError: (error: unknown) => {
      const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
      emitToast(typeof detail === 'string' ? detail : 'Could not save', 'error')
    },
  })
}

export const useSaveShiftHours = () =>
  useSave<{ timezone: string; shifts: { id?: string; name: string; start: string; end: string }[] }>(
    '/api/shifts/definitions', 'Shift hours saved')

export const useSaveRoster = () =>
  useSave<{ weekly: { user_id: string; weekday: number; shift_id: string }[]
    dates: { user_id: string; on_date: string; shift_id: string | null }[] }>('/api/shifts/roster', 'Roster saved')
