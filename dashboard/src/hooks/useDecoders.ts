import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'
import { apiError } from '@/hooks/useWebProtection'
import type { Decoder, PaginatedResponse } from '@/types'

export interface DecoderFilter {
  q?: string
  enabled?: boolean
}

export function useDecoders(page = 1, pageSize = 25, filter: DecoderFilter = {}) {
  return useQuery<PaginatedResponse<Decoder>>({
    queryKey: ['decoders', page, pageSize, filter],
    queryFn: () => api.get('/api/decoders', {
      params: { page, page_size: pageSize, q: filter.q || undefined, enabled: filter.enabled },
    }).then(r => r.data),
    placeholderData: keepPreviousData,
  })
}

export function useToggleDecoder() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, is_enabled }: { id: string; is_enabled: boolean }) =>
      api.put(`/api/decoders/${id}`, { is_enabled }).then(r => r.data),
    onSuccess: (_d, v) => {
      qc.invalidateQueries({ queryKey: ['decoders'] })
      emitToast(v.is_enabled ? 'Decoder enabled' : 'Decoder disabled', 'success')
    },
    onError: (e) => emitToast(apiError(e, 'Failed to change decoder'), 'error'),
  })
}

export function useCreateDecoder() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (data: Partial<Decoder>) => api.post('/api/decoders', data).then(r => r.data),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['decoders'] })
      emitToast('Decoder created', 'success')
    },
    onError: (e) => emitToast(apiError(e, 'Failed to create decoder'), 'error'),
  })
}

export function useUpdateDecoder() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<Decoder> }) =>
      api.put(`/api/decoders/${id}`, data).then(r => r.data),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['decoders'] })
      emitToast('Decoder saved', 'success')
    },
    onError: (e) => emitToast(apiError(e, 'Failed to save decoder'), 'error'),
  })
}

export function useDeleteDecoder() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.delete(`/api/decoders/${id}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['decoders'] })
      emitToast('Decoder deleted', 'success')
    },
    onError: (e) => emitToast(apiError(e, 'Failed to delete decoder'), 'error'),
  })
}

export function useTestDecoder() {
  return useMutation({
    mutationFn: (data: { content: string; raw_message: string }) =>
      api.post('/api/decoders/test', data).then(r => r.data),
    onError: () => emitToast('Decoder test failed', 'error'),
  })
}
