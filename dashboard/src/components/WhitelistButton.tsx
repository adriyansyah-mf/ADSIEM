import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { emitToast } from '@/hooks/useToast'
import { Chip } from '@/components/canvas/Canvas'

export type WhitelistType = 'ip' | 'cidr' | 'domain' | 'sha256'
type Mode = 'protect' | 'silence'
interface Entry { id: string; ioc_type: WhitelistType; value: string; mode: Mode; is_active: boolean }

function apiError(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : 'Request failed'
}

const DONE: Record<Mode, (v: string) => string> = {
  protect: v => `${v} is whitelisted: it will never be blocked automatically`,
  silence: v => `${v} is whitelisted: no more alerts for it (takes up to a minute)`,
}

function ipv4(value: string): number | null {
  const parts = value.split('.')
  if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null
  return parts.reduce((n, p) => n * 256 + Number(p), 0)
}

/** The active entry that covers `value`, as the worker matches it (worker/ioc_whitelist.py),
 *  for IPv4 and domains; other addresses match exactly. */
function covering(entries: Entry[], type: WhitelistType, value: string): Entry | undefined {
  const v = value.toLowerCase()
  return entries.find(e => {
    if (!e.is_active) return false
    const ev = e.value.toLowerCase()
    if (type === 'domain') return e.ioc_type === 'domain' && (v === ev || v.endsWith(`.${ev}`))
    if (type === 'sha256') return e.ioc_type === 'sha256' && v === ev
    if (e.ioc_type === 'ip') return ev === v
    if (e.ioc_type !== 'cidr') return false
    const [net, bits] = ev.split('/')
    const a = ipv4(v), b = ipv4(net)
    if (a === null || b === null || type !== 'ip') return ev === v
    const size = 2 ** (32 - Number(bits))
    return Math.floor(a / size) === Math.floor(b / size)
  })
}

/** Trusts one IoC for the caller's group. Mode protect: alerts keep showing,
 *  automation never blocks it. Mode silence: no alert either. Shows a chip
 *  instead when an entry already covers it. */
export function WhitelistButton({ value, reason, mode = 'protect', type, groupId, onDone }: {
  value: string; reason: string; mode?: Mode; type?: WhitelistType
  /** the group to trust it for (default: the caller's own) */
  groupId?: string
  /** called once the entry is saved */
  onDone?: () => void
}) {
  const canManage = useAuthStore(state => state.hasRole('analyst'))
  const client = useQueryClient()
  const kind: WhitelistType = type ?? (value.includes('/') ? 'cidr' : 'ip')
  const list = useQuery<Entry[]>({
    queryKey: ['ioc-whitelist'],
    queryFn: () => api.get('/api/ioc-whitelist').then(r => r.data),
    enabled: canManage,
    staleTime: 30_000,
    retry: false,
  })
  const entry = covering(list.data ?? [], kind, value)
  // the same value already trusted in mode protect: raise it to silence instead of a duplicate
  const upgrade = entry && entry.mode !== mode && entry.value.toLowerCase() === value.toLowerCase() ? entry : undefined
  const add = useMutation({
    mutationFn: async (): Promise<void> => {
      if (upgrade) await api.patch(`/api/ioc-whitelist/${upgrade.id}`, { mode })
      else await api.post('/api/ioc-whitelist', { ioc_type: kind, value, mode, reason, ...(groupId ? { group_id: groupId } : {}) })
    },
    onSuccess: () => {
      emitToast(DONE[mode](value), 'success')
      void client.invalidateQueries({ queryKey: ['ioc-whitelist'] })
      void client.invalidateQueries({ queryKey: ['netflow-summary'] })
      onDone?.()
    },
    onError: e => emitToast(apiError(e), 'error'),
  })
  if (!canManage) return null
  if (entry && (entry.mode === 'silence' || entry.mode === mode)) {
    return <Chip tone="good">{entry.mode === 'silence' ? 'Whitelisted · no alerts' : 'Whitelisted'}</Chip>
  }
  return (
    <button type="button" className="cv-btn cv-btn--sm" disabled={add.isPending || list.isLoading} onClick={() => add.mutate()}
      title={mode === 'silence' ? 'Trust this indicator: no alerts, never blocked automatically' : 'Never block this address automatically (alerts stay visible)'}>
      <ShieldCheck size={12} aria-hidden="true" /> Whitelist
    </button>
  )
}
