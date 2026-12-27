export interface User {
  id: string
  username: string
  email: string
  role: string
  group_id: string
  is_active: boolean
  created_at: string
  mfa_enabled: boolean
}

export interface AgentPackage {
  filename: string
  type: 'deb' | 'rpm' | 'windows' | 'msi'
  version: string
  arch: string
  size_bytes: number
}

export interface EnrollmentKey {
  id: string
  label: string
  group_id: string
  expires_at: string | null
  is_active: boolean
  max_uses: number | null
  use_count: number
  require_approval: boolean
  used_at: string | null
  created_at: string | null
}

export interface Agent {
  id: string
  asset_tier?: number | null
  asset_role?: string | null
  name: string
  hostname: string
  group_id: string
  version: string | null
  status: 'online' | 'offline'
  approved?: boolean
  is_isolated: boolean
  last_seen_at: string | null
  flow_poll_at?: string | null
  enrolled_at: string
  log_sources: LogSource[]
  /** Durable evidence delivery summary; absent from older API servers. */
  evidence?: AgentEvidenceSummary
  /** Telemetry sensors from the last heartbeat (etw, procexec, netwatch, linsensor); absent from older agents. */
  sensor_health?: Record<string, AgentSensorStat> | null
  sensor_health_at?: string | null
  /** Dashboard config overlay version the agent runs ("": local config only); absent from older API servers. */
  config_version?: string | null
  /** Why the agent did not (fully) apply the overlay; null when it did. */
  config_error?: string | null
  /** Overlay version the agent's group policy expects ("": none); null or absent: unknown, no badge. */
  config_expected?: string | null
}

/** Mirrors AgentConfigOverlay (server-api/app/services/agent_config.py). Every field is optional:
 * unset keeps the agent's local value, while false, 0 or [] override it. Never send null. */
export interface AgentConfig {
  server?: { url?: string; heartbeat_interval?: number }
  agent?: { buffer_size?: number }
  fim?: { enabled?: boolean }
  firewall?: {
    enabled?: boolean
    backend?: 'auto' | 'nft' | 'netsh' | 'noop'
    dry_run?: boolean
    protected_ips?: string[]
    isolation_release_after_offline_minutes?: number
  }
  netwatch?: { enabled?: boolean; snapshot_fallback?: boolean }
  etw?: { mode?: 'auto' | 'on' | 'off'; disabled_events?: ('file' | 'image')[] }
  detect?: { enabled?: boolean; rules?: string[]; max_blocked?: number; max_blocks_per_minute?: number }
  linux_sensor?: { disabled?: boolean; disabled_events?: string[] }
  ransomware?: {
    disabled?: boolean
    canary_visible?: boolean
    allow_images?: string[]
  }
  yara?: { watch_paths?: string[]; max_file_size_mb?: number }
  memory_sweep?: { disabled?: boolean; interval_minutes?: number }
  evidence?: {
    enabled?: boolean
    max_bytes?: number
    segment_bytes?: number
    reserved_bytes?: number
    max_event_bytes?: number
  }
  prevention?: { disabled?: boolean }
  notify?: { disabled?: boolean }
  project_scan?: { disabled?: boolean }
  update?: { disabled?: boolean }
}

export interface AgentSensorStat {
  running: boolean
  events: number
  last_event_at: string
  lost: number
  error: string
}

export type EvidenceDeliveryStatus = 'healthy' | 'backlogged' | 'blocked' | 'degraded' | 'not_reported'

export interface AgentEvidenceSummary {
  status: EvidenceDeliveryStatus
  reason: string | null
  reported_at: string | null
  stale: boolean
}

export interface EvidenceSourceHealth {
  state: 'healthy' | 'degraded' | 'paused' | 'unavailable'
  reason: string
  updated_at: string | null
}

/** The agent's last evidence_health heartbeat report (cumulative counters). */
export interface EvidenceHealthSnapshot {
  state: 'healthy' | 'degraded'
  reason: string
  queued_events: number
  queued_bytes: number
  oldest_queued_at: string | null
  last_receipt_at: string | null
  retries: number
  quarantined: number
  held: number
  unknown_gaps: number
  /** Retained event IDs in the agent's RAM index; 0 from agents before it was reported. */
  indexed_events?: number
  known_loss: Record<string, number>
  sources: Record<string, EvidenceSourceHealth>
  sender?: { state: 'idle' | 'sending' | 'retrying' | 'blocked'; reason: string; since: string | null; failures: number } | null
}

export interface EvidenceDeadLetter {
  receipt_id: string
  event_id: string
  failure_count: number
  last_error: string
  received_at: string
  collected_at: string
}

export interface AgentEvidence extends AgentEvidenceSummary {
  agent_id: string
  health: EvidenceHealthSnapshot | null
  inbox: {
    pending: number
    dead_letter: number
    oldest_pending_at: string | null
    dead_letters: EvidenceDeadLetter[]
  }
}

export interface LogSource {
  id: string
  path: string
  log_type: string
  is_enabled: boolean
}

export interface FirewallRule {
  id: string
  agent_id: string
  action: string
  cidr: string
  proto: string
  port: number
  direction: string
  ttl_seconds: number
  reason: string
  is_enabled: boolean
  created_at?: string | null
}

export interface RawLog {
  id: string
  agent_id: string | null
  log_type: string | null
  raw_message: string
  received_at: string
}

export interface Event {
  id: string
  agent_id: string | null
  group_id: string
  decoded_fields: Record<string, unknown>
  event_category: string | null
  event_action: string | null
  source_ip: string | null
  user_name: string | null
  created_at: string
}

export interface Alert {
  id: string
  title: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  status: 'new' | 'in_progress' | 'acknowledged' | 'below_threshold' | 'resolved' | 'false_positive' | 'closed'
  rule_id: string | null
  event_id: string | null
  agent_id: string | null
  group_id: string
  source_ip: string | null
  source_ip_country: string | null
  hostname: string | null
  assignee_id: string | null
  ai_verdict: string | null
  asset_tier?: number | null
  asset_role?: string | null
  duplicate_count?: number
  mitre_techniques?: string[]
  kill_chain_stage?: string | null
  context?: AlertContext
  created_at: string
  updated_at: string
  notes: AlertNote[]
}

export interface AlertContext {
  rule_ref?: string
  tags?: string[]
  correlation_hit_count?: number
  correlation_group?: string
  correlation_window?: number
  correlation_group_by?: string | null
  correlation_type?: string
  correlation_rules?: string[]
  matched_fields?: Record<string, unknown>
  /** whitelist entries (mode protect) that this alert's IoCs matched */
  trusted_ioc?: { value: string; matched: string; mode: string; reason: string }[]
}

export interface AlertDetail extends Alert {
  rule: { id: string; title: string; description: string | null; level: string; tags: string[]; content: string } | null
  rule_fired_24h: number
  mitre: Array<{ id: string; name: string | null; tactic: string | null; url: string | null }>
  compliance?: Record<string, Record<string, 'explicit' | 'derived'>>
  event: {
    id: string; timestamp: string; log_type: string | null; location: string | null; decoder: string | null
    full_log: string | null; data: Record<string, unknown>
  } | null
  agent: { id: string; hostname: string; name: string; version: string | null; status: string; last_seen_at: string | null } | null
  ueba: {
    entity_type: string; entity_value: string; risk_score: number; anomaly_score: number
    reasons: Array<{ feature: string; value: number; z: number; text: string }>
    mitre_techniques: Array<{ id: string; name: string }>
    features: Record<string, number>
    ai_action: string | null; ai_narrative: string | null
  } | null
  related: Array<Pick<Alert, 'id' | 'title' | 'severity' | 'status' | 'source_ip' | 'hostname' | 'created_at'> & { duplicate_count: number }>
}

export interface AiFeedback {
  id: string
  entity_type: 'alert' | 'case'
  entity_id: string
  ai_verdict: string | null
  rating: 'correct' | 'incorrect'
  correct_verdict: string | null
  note: string | null
  created_at: string
}

export interface AlertNote {
  id: string
  author_id: string | null
  content: string
  created_at: string
}

export interface Rule {
  id: string
  title: string
  description: string | null
  content: string
  level: string
  level_override?: string | null  // set on Rule quality; alerts take it instead of level
  tags: string[]
  mitre_tags: string[]
  version: number
  is_enabled: boolean
  group_id: string | null
  source?: 'custom' | 'sigmahq' | string
  external_id?: string | null
  sigma_status?: string | null
  logsource?: { product?: string; service?: string; category?: string }
  collected?: boolean
  modified_locally?: boolean
  cip_newer_available?: boolean
  created_at: string
  updated_at: string
}

export interface RuleTestResult {
  matched: boolean
  rule_title?: string | null
  error?: string | null
  logsource_applies?: boolean | null
}

export interface SigmaHQImportResult {
  release: string
  total: number
  created: number
  updated: number
  unchanged: number
  kept_local_edits: number
  rejected: number
  enabled: number
  not_collected: number
  rejected_examples: string[]
}

export interface Decoder {
  id: string
  name: string
  log_type: string
  content: string
  priority: number
  is_enabled: boolean
  created_at: string
  updated_at: string
  cip_newer_available?: boolean
}

export interface Webhook {
  id: string
  name: string
  url: string
  is_enabled: boolean
  group_id: string | null
  created_at: string
}

export interface CaseNote {
  id: string
  case_id: string
  author_id: string | null
  content: string
  is_ai_generated: boolean
  created_at: string
}

export interface Case {
  alert_count: number
  id: string
  title: string
  description: string | null
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  status: 'open' | 'in_review' | 'escalated' | 'resolved' | 'closed'
  alert_id: string | null
  assignee_id: string | null
  ai_reasoning: string | null
  ai_confidence: number | null
  ioc_data: Record<string, unknown>
  search_intel: { results?: Array<{title: string; url: string; content: string}> }
  created_by_ai: boolean
  escalated_at: string | null
  group_id: string
  created_at: string
  updated_at: string
  notes: CaseNote[]
  /** all notes of the case; `notes` holds the newest page */
  notes_total?: number
}

export type CaseSummary = Pick<Case,
  'id' | 'title' | 'description' | 'severity' | 'status' | 'alert_id' |
  'assignee_id' | 'ai_reasoning' | 'created_by_ai' | 'group_id' | 'created_at' | 'updated_at' | 'alert_count'
>

export interface HygieneIssue {
  severity: 'critical' | 'high' | 'medium' | 'low'
  category: string
  message: string
}

export interface InstalledPackage {
  name: string
  version: string
  source: string
}

export interface PackageVuln {
  id: string
  summary: string
  severity: string
}

export interface VulnerablePackage {
  package: InstalledPackage
  vulns: PackageVuln[]
  vuln_count: number
}

export interface HygieneVulnReport {
  agent_id: string
  package_count: number
  vulnerable_count: number
  vulnerable: VulnerablePackage[]
  checked_at: string | null  // last scheduled vulnerability scan
}

export interface DiskPartition {
  mount: string
  total_mb: number
  used_mb: number
  use_pct: number
}

export interface OpenPort {
  port: number
  proto: string
  state: string
  addr?: string     // bound address: 0.0.0.0, ::, 127.0.0.1, ... (agent 1.27.6+)
  process?: string  // the program listening
}

export interface NetInterface {
  name: string
  mac?: string
  addrs: string[]   // CIDR
  up: boolean
}

export interface HostSession {
  user: string
  line?: string
  from?: string
  since?: string
}

export interface HostNetwork {
  fqdn?: string
  domain?: string
  interfaces?: NetInterface[]
  default_gateway?: string
  dns_servers?: string[]
  timezone?: string
  utc_offset?: string
  boot_time?: string
  sessions?: HostSession[]
  seen_from?: string  // address the report came from (server side)
}

export interface LocalUser {
  name: string
  shell: string
  uid: number
}

export interface HygieneSnapshot {
  id: string
  agent_id: string
  hostname: string | null
  group_id: string
  os_name: string | null
  os_version: string | null
  kernel: string | null
  arch: string | null
  uptime_seconds: number | null
  cpu_count: number | null
  mem_total_mb: number | null
  mem_used_mb: number | null
  disk_partitions: DiskPartition[]
  open_ports: OpenPort[]
  users: LocalUser[]
  hygiene_score: number
  issues: HygieneIssue[]
  packages: InstalledPackage[]
  network?: HostNetwork | null
  collected_at: string
}

export interface Setting {
  key: string
  value: string
  is_secret: boolean
  description: string | null
  updated_at: string | null
}

export interface PaginatedResponse<T> {
  total: number
  page: number
  page_size: number
  items: T[]
  next_after?: string | null
}

export type Role = 'superadmin' | 'admin' | 'analyst' | 'viewer'

export const ROLE_HIERARCHY: Record<Role, number> = {
  superadmin: 4, admin: 3, analyst: 2, viewer: 1,
}

export interface UebaEntityScore {
  entity_type: 'user' | 'ip'
  entity_value: string
  group_id: string
  risk_score: number
  anomaly_count: number
  last_anomaly_at: string | null
  last_seen_at: string | null
  updated_at: string
}

export interface UebaAnomaly {
  id: string
  entity_type: string
  entity_value: string
  anomaly_score: number
  risk_score: number
  features: Record<string, number>
  alert_id: string | null
  mitre_techniques?: Array<{ id: string; name: string }>
  ai_narrative?: string | null
  ai_action?: string | null
  case_id?: string | null
  reasons?: Array<{ feature: string; value: number; z: number; text: string }>
  detected_at: string
}

export interface UebaEntityDetail {
  score: UebaEntityScore
  anomalies: UebaAnomaly[]
}

export interface UebaStatus {
  status: 'cold' | 'ready'
  trained_at: string | null
  user_snapshot_count: number
  ip_snapshot_count: number
  host_snapshot_count?: number
  process_snapshot_count?: number
}

export interface ThreatHunt {
  id: string
  ioc_type: 'ip' | 'hostname' | 'user' | 'hash'
  ioc_value: string
  status: 'pending' | 'running' | 'done' | 'failed'
  group_id: string
  alert_count: number
  event_count: number
  fim_count: number
  risk_level: 'critical' | 'high' | 'medium' | 'low' | 'unknown' | null
  timeline: Array<{
    time: string; type: 'alert' | 'event'
    severity?: string; title?: string
    category?: string; action?: string
    source_ip?: string; hostname?: string; user?: string
    id: string
  }> | null
  analysis: string | null
  related_alert_ids: string[] | null
  created_at: string
  completed_at: string | null
  hypothesis?: string | null
  findings?: HuntFinding[] | null
  verdict?: HuntVerdict | null
  conclusion?: string | null
  concluded_at?: string | null
}

export type HuntVerdict = 'confirmed' | 'benign' | 'inconclusive'

export interface HuntFinding {
  id: string
  text: string
  author: string
  created_at: string
  ref?: { type: 'alert' | 'event'; id: string }
}

export interface EntityWatch {
  id: string
  entity_type: 'ip' | 'hostname' | 'user' | 'hash'
  value: string
  reason: string | null
  group_id: string
  hunt_id: string | null
  created_by_name: string | null
  created_at: string
  expires_at: string | null
  alert_count: number | null
  last_seen: string | null
}

export interface FimWatchPath {
  id: string
  path: string
  is_enabled: boolean
  created_at: string
}

export interface FimEvent {
  id: string
  agent_id: string
  group_id: string
  path: string
  event_type: 'CREATE' | 'MODIFY' | 'DELETE' | 'RENAME'
  sha256: string | null
  size_bytes: number | null
  detected_at: string
}

export interface AgentTask {
  id: string
  agent_id: string | null
  fleet_hunt_id: string | null
  task_type: string
  params: Record<string, unknown>
  status: 'pending' | 'dispatched' | 'running' | 'done' | 'failed'
  result: unknown | null
  error: string | null
  created_at: string
  completed_at: string | null
}

export interface FlowArtifactParam {
  name: string
  type: 'string' | 'int' | 'bool'
  default: string | number | boolean
  description: string
}

export interface FlowArtifact {
  name: string
  description: string
  builtin: boolean
  parameters: FlowArtifactParam[]
  sources: Array<{ name: string; plugin: string; filtered: boolean }>
  timeout?: number
  max_rows?: number
  content: string
  error?: string
}

export type FlowStatus = 'scheduled' | 'running' | 'finished' | 'error' | 'cancelled'

export interface Flow {
  id: string
  agent_id: string
  artifact: string
  params: Record<string, unknown>
  status: FlowStatus
  total_rows: number
  error: string | null
  timeout: number
  max_rows: number
  created_at: string
  started_at: string | null
  completed_at: string | null
}

export interface FlowDetail extends Flow {
  request: Record<string, unknown>
  artifact_content: string
  sources: Array<{ name: string; rows: number }>
}

export interface FlowResults {
  source: string
  columns: string[]
  rows: Array<Record<string, unknown>>
  total: number
}

export interface FlowLog {
  ts: string
  level: 'debug' | 'info' | 'warn' | 'error'
  message: string
}

export interface FleetHunt {
  id: string
  name: string
  description: string | null
  task_type: string
  params: Record<string, unknown>
  status: string
  total_agents: number
  completed_agents: number
  created_at: string
}

export interface Artifact {
  id: string
  name: string
  description: string | null
  task_type: string
  default_params: Record<string, unknown>
  is_enabled: boolean
  created_at: string
}

export interface YaraRule {
  id: string
  name: string
  description: string | null
  content: string
  is_enabled: boolean
  created_at: string
  cip_newer_available?: boolean
}
