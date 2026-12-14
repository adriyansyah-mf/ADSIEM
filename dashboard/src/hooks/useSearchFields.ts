import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'

export interface SearchField {
  readonly name: string
  readonly type: string
  readonly aggregatable: boolean
}

/** Every indexed field the server knows about (name, type, aggregatable). */
export function useSearchFields(kind: 'logs' | 'events') {
  return useQuery<SearchField[]>({
    queryKey: [kind, 'fields'],
    queryFn: ({ signal }) => api.get(`/api/${kind}/fields`, { signal }).then(response => response.data),
    staleTime: 5 * 60_000,
  })
}
