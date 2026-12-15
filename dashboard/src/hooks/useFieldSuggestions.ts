import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import type { TimeWindow } from '@/hooks/useTelemetryRecords'

export interface FieldValueCount {
  readonly value: string
  readonly count: number
}

/** Top values of one field within the current query. Only fetches when `field` is set. */
export function useFieldSuggestions(
  kind: 'logs' | 'events', field: string | null, query?: string, filterTree?: string,
  window: TimeWindow = {}, prefix?: string,
) {
  const { since, until } = window
  return useQuery<FieldValueCount[]>({
    queryKey: [kind, 'suggest', field, prefix, query, filterTree, since, until],
    queryFn: ({ signal }) => api.get(`/api/${kind}/suggest`, {
      signal, params: { field, prefix: prefix || undefined, search: query || undefined, filter_tree: filterTree, since, until },
    }).then(response => response.data),
    enabled: !!field,
    staleTime: 30_000,
    placeholderData: previous => previous,
  })
}
