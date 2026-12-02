import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { emitToast } from '@/hooks/useToast'

function apiError(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : 'Request failed'
}

/** Trusts one IoC (an IP here) for the caller's group: alerts keep showing, automation never blocks it. */
export function WhitelistButton({ value, reason }: { value: string; reason: string }) {
  const canManage = useAuthStore(state => state.hasRole('analyst'))
  const client = useQueryClient()
  const add = useMutation({
    mutationFn: () => api.post('/api/ioc-whitelist', {
      ioc_type: value.includes('/') ? 'cidr' : 'ip', value, mode: 'protect', reason,
    }),
    onSuccess: () => { emitToast(`${value} is whitelisted: it will never be blocked automatically`, 'success'); void client.invalidateQueries({ queryKey: ['ioc-whitelist'] }) },
    onError: e => emitToast(apiError(e), 'error'),
  })
  if (!canManage) return null
  return (
    <button type="button" className="cv-btn cv-btn--sm" disabled={add.isPending} onClick={() => add.mutate()}
      title="Never block this address automatically (alerts stay visible)">
      <ShieldCheck size={12} aria-hidden="true" /> Whitelist
    </button>
  )
}
