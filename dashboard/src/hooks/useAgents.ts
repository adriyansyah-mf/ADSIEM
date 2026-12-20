import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import type { Agent, AgentEvidence, FirewallRule, LogSource, PaginatedResponse } from '@/types'

export function useAgentEvidence(agentId: string) {
  return useQuery<AgentEvidence>({
    queryKey: ['agent-evidence', agentId],
    queryFn: () => api.get(`/api/agents/${agentId}/evidence`).then(r => r.data),
    refetchInterval: 30_000,
  })
}

export function useRetryEvidence(agentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (receiptId: string) => api.post(`/api/agents/${agentId}/evidence/${receiptId}/retry`).then(r => r.data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['agent-evidence', agentId] }),
  })
}

export function useRetryAllEvidence(agentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => api.post<{ retried: number }>(`/api/agents/${agentId}/evidence/retry-dead-letters`).then(r => r.data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['agent-evidence', agentId] }),
  })
}

export function useAgents(page = 1, pageSize = 25, search = '', status = '') {
  return useQuery<PaginatedResponse<Agent>>({
    queryKey: ['agents', page, pageSize, search, status],
    queryFn: () => api.get('/api/agents', {
      params: { page, page_size: pageSize, search: search || undefined, status: status || undefined },
    }).then(r => r.data),
    refetchInterval: 30_000,
  })
}

export function useAgent(agentId: string) {
  return useQuery<Agent>({
    queryKey: ['agent', agentId],
    queryFn: () => api.get(`/api/agents/${agentId}`).then(r => r.data),
  })
}

export function useLogSources(agentId: string) {
  return useQuery<LogSource[]>({
    queryKey: ['log-sources', agentId],
    queryFn: () => api.get(`/api/agents/${agentId}/log-sources`).then(r => r.data),
  })
}

export function useAddLogSource(agentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (data: { path: string; log_type: string; is_enabled: boolean }) =>
      api.post(`/api/agents/${agentId}/log-sources`, data).then(r => r.data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['log-sources', agentId] }),
  })
}

export function useUpdateLogSource(agentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ sourceId, data }: { sourceId: string; data: Partial<LogSource> }) =>
      api.put(`/api/agents/${agentId}/log-sources/${sourceId}`, data).then(r => r.data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['log-sources', agentId] }),
  })
}

export function useDeleteLogSource(agentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (sourceId: string) =>
      api.delete(`/api/agents/${agentId}/log-sources/${sourceId}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['log-sources', agentId] }),
  })
}

export function useFirewallRules(agentId: string) {
  return useQuery<FirewallRule[]>({
    queryKey: ['firewall', agentId],
    queryFn: () => api.get(`/api/agents/${agentId}/firewall`).then(r => r.data),
    enabled: !!agentId,
  })
}

export function useAddFirewallRule(agentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (data: Omit<FirewallRule, 'id' | 'agent_id' | 'created_at'>) =>
      api.post(`/api/agents/${agentId}/firewall`, data).then(r => r.data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['firewall', agentId] }),
  })
}

export function useDeleteFirewallRule(agentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (ruleId: string) => api.delete(`/api/agents/${agentId}/firewall/${ruleId}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['firewall', agentId] }),
  })
}
/** One rule in force on the host, from the agent's heartbeat (agents >= 1.41). */
export interface BlockedIp {
  id: string
  action: 'block' | 'allow'
  cidr: string
  proto: string
  port?: number
  direction: string
  origin: 'server' | 'task' | 'local'
  reason?: string
  backend?: string
  created_at: string | null
  expires_at?: string | null
}

export interface BlockedIps {
  report: {
    enforcing: boolean
    dry_run: boolean
    backend: string
    degraded?: string
    total: number
    rules: BlockedIp[]
    ioc_entries: number
    ioc_rejected: number
  } | null
  reported_at: string | null
  agent_status: string
  agent_version: string | null
  pending_unblocks: string[]
}

export function useBlockedIps(agentId: string) {
  return useQuery<BlockedIps>({
    queryKey: ['blocked-ips', agentId],
    queryFn: () => api.get(`/api/agents/${agentId}/blocked-ips`).then(r => r.data),
    enabled: !!agentId,
    refetchInterval: 15_000,
  })
}

export function useUnblockIps(agentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (items: Pick<BlockedIp, 'id' | 'cidr' | 'origin'>[]) =>
      api.post(`/api/agents/${agentId}/blocked-ips/unblock`, { items }).then(r => r.data as { server_rules_removed: number; tasks: string[] }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['blocked-ips', agentId] })
      void qc.invalidateQueries({ queryKey: ['firewall', agentId] })
    },
  })
}
