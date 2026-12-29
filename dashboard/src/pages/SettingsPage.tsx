import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { useSettings, useUpdateSetting } from '@/hooks/useSettings'
import type { Setting } from '@/types'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { QueryState } from '@/components/Workspace'
import { CanvasHeader, CanvasPage, Empty } from '@/components/canvas/Canvas'
import EvidenceUsagePanel from '@/components/EvidenceUsagePanel'

const SETTING_LABELS: Record<string, string> = {
  org_name: 'Organization Name',
  ninerouter_api_key: '9router API Key',
  ninerouter_model: '9router Combo',
  investigation_model: 'AI Investigation Model',
  investigation_debate_agents: 'AI Investigation Review Panel: Reviewers',
  investigation_debate_rounds: 'AI Investigation Review Panel: Rounds',
  investigation_debate_model: 'AI Investigation Review Panel: Model',
  bruteforce_digest_enabled: 'Brute-Force Daily Digest',
  case_auto_assign: 'Case Auto-Assign',
  case_ioc_exclusions: 'Case Grouping: Excluded IOCs',
  case_ioc_window_days: 'Case Grouping Window (days)',
  case_host_campaign_days: 'Case Grouping: Host-Only Case Age (days)',
  ai_command_execution: 'AI Investigation Commands',
  ai_command_autoapprove: 'AI Commands Without Approval',
  agent_log_silence_minutes: 'Agent Log Silence Alert (minutes)',
  searxng_url: 'SearXNG URL',
  ai_analyst_enabled: 'AI Analyst',
  ai_min_severity: 'Minimum Alert Severity for AI',
  ai_autonomous_soc_enabled: 'Autonomous AI SOC',
  ai_autonomous_min_severity: 'Minimum Alert Severity for Autonomous AI SOC',
  virustotal_api_key: 'VirusTotal API Key',
  malwarebazaar_enabled: 'MalwareBazaar Hash Enrichment',
  malwarebazaar_api_key: 'MalwareBazaar Auth-Key',
  abusech_auth_key: 'abuse.ch Auth-Key (URLhaus feed)',
  malware_feed_enabled: 'Known Malware: MalwareBazaar Feed',
  ip_feed_tor_enabled: 'IP Blocklist: Tor Exit Nodes Feed',
  malware_feed_retention_days: 'Known Malware: Feed Retention (days)',
  malware_hash_learn_yara: 'Known Malware: Learn From Critical YARA Matches',
  malware_hash_action: 'Known Malware: Agent Action',
  malware_hash_block_groups: 'Known Malware: Block Only In Groups',
  abuseipdb_api_key: 'AbuseIPDB API Key',
  otx_api_key: 'AlienVault OTX API Key',
  greynoise_api_key: 'GreyNoise API Key',
  shodan_api_key: 'Shodan API Key',
  retention_logs_days: 'Log Retention (days)',
  retention_alerts_days: 'Alert Retention (days)',
  retention_telemetry_days: 'Host Telemetry Retention (days)',
  retention_jobs_days: 'Finished Jobs Retention (days)',
  archive_enabled: 'Archive Logs and Alerts',
  retention_archive_days: 'Archive Retention (days)',
  retention_restored_days: 'Restored Logs Kept (days)',
  backup_keep: 'Postgres Dumps Kept',
  es_snapshot_retain_days: 'Elasticsearch Snapshots Kept (days)',
  redis_stream_maxlen: 'Log Queue Size (lines)',
  dlq_maxlen: 'Dead-Letter Queue Size (lines)',
  ingest_batch_size: 'Ingest: Batch Size (lines)',
  ingest_concurrency_min: 'Ingest: Min. Sources in Parallel',
  ingest_concurrency_max: 'Ingest: Max. Sources in Parallel',
  es_logs_replicas: 'Elasticsearch: Logs Index Replicas',
  es_logs_refresh_seconds: 'Elasticsearch: Logs Refresh Interval (seconds)',
  smtp_enabled: 'Email Notifications',
  smtp_host: 'SMTP Host',
  smtp_port: 'SMTP Port',
  smtp_from: 'From Address',
  smtp_to: 'Recipient Address',
  smtp_user: 'SMTP Username',
  smtp_password: 'SMTP Password',
  smtp_min_severity: 'Minimum Alert Severity for Email',
  ueba_enabled: 'UEBA Engine',
  ueba_alerts_enabled: 'UEBA Alerts',
  ueba_anomaly_threshold: 'UEBA Anomaly Threshold',
  retention_netflow_days: 'Network Flows Retention (days)',
  netflow_detection_enabled: 'Network Flows: Detections',
  netflow_exfil_mb: 'Network Flows: Large Outbound Transfer (MB/hour)',
  netflow_scan_ports: 'Network Flows: Port Scan Threshold (ports)',
  netflow_sweep_hosts: 'Network Flows: Host Sweep Threshold (hosts)',
  netflow_ioc_alerts: 'Network Flows: Threat-Intel Match Alerts',
  netflow_silent_minutes: 'Network Flows: Silent Exporter Alert (minutes)',
  netflow_internal_networks: 'Network Flows: Own Public Networks (CIDR list)',
  netflow_beacon_events: 'Network Flows: Beaconing (min. contacts in 6 hours)',
  netflow_beacon_ignore: 'Network Flows: Beaconing Ignore List (CIDRs, AS numbers)',
}

const SETTING_HINTS: Record<string, string> = {
  org_name: 'Shown as the title on generated PDF reports (Reports page)',
  ninerouter_api_key: 'Generated once via the 9router dashboard API (POST /api/keys) — see docs/PROJECT_OVERVIEW.md',
  ninerouter_model: 'Combo name created in the 9router dashboard, e.g. "combo"',
  investigation_model: 'Model for "Investigate with AI" on cases, through 9router — pick a frontier model with native tool calling and a long context. Empty = the combo above',
  investigation_debate_agents: 'Before an AI investigation\'s report is final, this many reviewers (Skeptic, Threat hunter, Evidence auditor, Incident responder, Threat intel analyst, Detection engineer, in that order) debate the draft against the evidence; the lead investigator then checks what they dispute and writes the report. 0 = off. Each reviewer is one AI call per round',
  investigation_debate_rounds: 'Debate rounds. From the second round each reviewer answers the others\' positions; the panel stops early once everyone agrees',
  investigation_debate_model: 'Model for the reviewers (no tools, one call each per round). A cheaper model keeps the panel affordable. Empty = the AI Investigation Model',
  bruteforce_digest_enabled: 'Collect failed-only brute force from public IPs into one AI case per day (true / false)',
  case_auto_assign: 'Give every new case (AI, SOAR or opened by hand without an assignee) to the analyst of its group with the fewest open cases (open, in review, escalated). Only analysts marked available on the Cases page are picked; with nobody available the case stays unassigned',
  case_ioc_exclusions: 'IPs, CIDRs and domains that never tie alerts into one campaign case: your own public IPs, proxies, shared SaaS. Public DNS resolvers and big update/CDN domains are excluded already',
  case_ioc_window_days: 'A case keeps collecting alerts with the same IOCs (from any host) while not resolved and active within this many days',
  case_host_campaign_days: 'Alerts with no attacker IOC (a process, service or driver on one host) join that host\'s open AI case only if it was opened within this many days. After that a new case starts, linked to the old one, so one case does not keep collecting a host\'s alerts forever',
  ai_command_execution: 'off, or approval: investigations may ask to run a program on a host; someone with agents:manage approves each one on the case before it runs (as root / SYSTEM). Needs agent v1.6.0+',
  ai_command_autoapprove: 'Comma-separated programs that run without asking, e.g. whoami,hostname,ipconfig. Shells and interpreters (bash, powershell, cmd, python, …) and credential paths always need approval',
  agent_log_silence_minutes: 'Alert when an agent still heartbeats but has sent no logs for this long (log sources removed, shipping blocked). 0 = off',
  searxng_url: 'Internal URL of your SearXNG instance',
  ai_analyst_enabled: 'Enable or disable automated AI triage (true / false)',
  ai_min_severity: 'Only run AI triage for alerts at this severity or above. Lower alerts are created as "Below threshold": not in the New queue, never auto-acknowledged by the AI; an analyst can still pick one up',
  ai_autonomous_soc_enabled: 'Off by default. On: the AI investigates qualifying alerts on its own and, when its review panel confirms an attack, writes an incident report and proposes containment actions. Proposed actions never run until someone with the right permission approves them. Like an investigation an analyst starts, it may collect read-only live-response artifacts from hosts in the case’s group without approval (up to 6 per host). At most 3 run at once. Turning it off cancels autonomous investigations in progress (true / false)',
  ai_autonomous_min_severity: 'Only alerts at this severity or above are investigated autonomously',
  virustotal_api_key: 'Free tier: 500 req/day — virustotal.com/gui/my-apikey',
  malwarebazaar_enabled: 'true / false (default off). Let AI investigations send observed file hashes to MalwareBazaar when relevant. No file upload or sample download. Check your external-intelligence policy and abuse.ch fair-use/commercial terms.',
  malwarebazaar_api_key: 'Auth-Key from auth.abuse.ch (free). Stored server-side and masked. Used to download new malware hashes for the known-malware set (only downloads) and, with MalwareBazaar Hash Enrichment on, for AI investigation lookups.',
  abusech_auth_key: 'Auth-Key from auth.abuse.ch (free) for the URLhaus feed in Web Protection and URLhaus lookups. Leave empty to use the MalwareBazaar Auth-Key above.',
  malware_feed_enabled: 'true / false. Every 30 minutes, add MalwareBazaar\'s new samples to the hashes agents check (Malware Hashes page). Needs the Auth-Key above.',
  ip_feed_tor_enabled: 'true / false. Every 6 hours, put the Tor Project\'s exit node list on the IP Blocklist for every group: agents drop Tor traffic where the group policy\'s IP IoC blocklist is Block, and report it where it is Detect. false removes the entries.',
  malware_feed_retention_days: 'Feed hashes not seen again for this many days stop being checked (0 = keep forever). Analyst and YARA hashes never expire.',
  malware_hash_learn_yara: 'true / false. A file that matches a critical YARA rule on one host becomes a known-malware hash for every agent.',
  malware_hash_action: 'off, detect (critical alert) or block (kill the program at start and quarantine the dropped file). Also on the Malware Hashes page.',
  malware_hash_block_groups: 'With block: agent groups that block, comma separated (empty = all). Other groups detect.',
  abuseipdb_api_key: 'Free tier: 1000 req/day — abuseipdb.com/account/api',
  otx_api_key: 'Free — otx.alienvault.com/api',
  greynoise_api_key: 'Optional — community endpoint used if empty (greynoise.io)',
  shodan_api_key: 'Open ports, banners, and known CVEs for IPs seen in alerts — shodan.io/product/api',
  retention_logs_days: 'Delete logs (raw message and decoded fields) older than N days. 0 = keep forever.',
  retention_alerts_days: 'Delete closed or resolved alerts older than N days. Alerts of a case that is not resolved or closed yet are kept. 0 = keep forever.',
  retention_telemetry_days: 'Delete FIM events, lateral movement edges, resolved vulnerabilities, UEBA anomalies outside active cases and older hygiene snapshots (the newest per host stays) older than N days. 0 = keep forever.',
  retention_jobs_days: 'Delete finished agent tasks, flows, SOAR runs, retro-hunts and webhook deliveries older than N days. Audit logs are never deleted. 0 = keep forever.',
  archive_enabled: 'Before logs and closed alerts are deleted they are written to compressed, checksum-chained daily files in BACKUP_DIR/archive (true / false). List, verify and download the files on the Log Archive page. Copy that directory off the host. Restore a day with: docker compose exec worker python -m worker.archive restore YYYY-MM-DD',
  retention_archive_days: 'Delete archive files older than N days. 0 = keep forever. Verify the files on the Log Archive page, or with: docker compose exec worker python -m worker.archive verify',
  retention_restored_days: 'Logs restored from the archive stay searchable for N days, then are deleted again.',
  backup_keep: 'The backup service keeps this many Postgres dumps and deletes older ones after each dump. Applies at the next dump.',
  es_snapshot_retain_days: 'Elasticsearch snapshots older than this are deleted. Applies within a day. The archive, not snapshots, is the long-term copy.',
  redis_stream_maxlen: 'Most log lines the Redis queue holds before the oldest are dropped. Applies within a minute. A bigger queue rides out longer outages but needs more Redis memory.',
  dlq_maxlen: 'Most log lines the dead-letter queue keeps for retry. Applies within a minute.',
  ingest_batch_size: 'Most log lines one worker reads from the queue per batch (10–5000). Empty = the worker default (100). Raise to 500–1000 for high EPS. Applies within a minute.',
  ingest_concurrency_min: 'Fewest log sources one worker processes at once (1–256). Empty = the worker default (4). Applies within a minute.',
  ingest_concurrency_max: 'Most log sources one worker processes at once while the queue lags and the container has room (1–256). Empty = the worker default (16). More throughput needs more worker replicas or CPU as well. Applies within a minute.',
  es_logs_replicas: 'Replica copies of the logs index (0–5). Empty = leave as is. Capped at data nodes − 1: a single-node install should use 0, otherwise the cluster stays yellow. Applies within 5 minutes.',
  es_logs_refresh_seconds: 'How often new log lines become searchable (0–300 s, 0 = Elasticsearch default 1 s). Empty = leave as is. 30 cuts indexing load a lot at high EPS; searches see new lines that much later. Applies within 5 minutes.',
  smtp_enabled: 'Send email notifications for new alerts (true / false)',
  smtp_host: 'Hostname or IP of your SMTP server',
  smtp_port: 'SMTP port — typically 587 (STARTTLS) or 465 (SSL)',
  smtp_from: 'Sender email address shown to recipients',
  smtp_to: 'Recipient email for alert notifications',
  smtp_user: 'SMTP login username (leave empty if no auth required)',
  smtp_password: 'SMTP login password',
  smtp_min_severity: 'Only send email for alerts at this severity or above (low / medium / high / critical)',
  ueba_enabled: 'Enable User & Entity Behavior Analytics engine (true / false)',
  ueba_alerts_enabled: 'true / false (default off). Raise an alert, and through AI triage a case, for UEBA anomalies. Off: anomalies and entity risk are still recorded on the UEBA page.',
  ueba_anomaly_threshold: 'Risk score threshold above which UEBA flags an anomaly (0–100, default 60)',
}

const MASKED = '••••••••'

// settings whose value is a 9router model or combo: offer what 9router lists
const MODEL_KEYS = new Set(['ninerouter_model', 'investigation_model', 'investigation_debate_model'])
// settings with a fixed set of values: a select instead of free text
const CHOICE_KEYS: Readonly<Record<string, readonly string[]>> = {
  ai_min_severity: ['info', 'low', 'medium', 'high', 'critical'],
  ai_autonomous_soc_enabled: ['false', 'true'],
  ai_autonomous_min_severity: ['info', 'low', 'medium', 'high', 'critical'],
  investigation_debate_agents: ['0', '1', '2', '3', '4', '5', '6'],
  investigation_debate_rounds: ['1', '2', '3'],
  case_auto_assign: ['false', 'true'],
  netflow_detection_enabled: ['true', 'false'],
  netflow_ioc_alerts: ['true', 'false'],
}
// settings where an empty value means something (none auto-approved)
const EMPTY_OK_KEYS = new Set(['ai_command_autoapprove', 'case_ioc_exclusions', 'malware_hash_block_groups', 'netflow_internal_networks'])

function SettingRow({ setting }: { setting: Setting }) {
  const [value, setValue] = useState(setting.is_secret ? '' : setting.value)
  const [saved, setSaved] = useState(false)
  const [error, setError] = useState('')
  const update = useUpdateSetting()
  const isModel = MODEL_KEYS.has(setting.key)
  const canBeEmpty = isModel || EMPTY_OK_KEYS.has(setting.key)
  const models = useQuery<{ models: string[] }>({
    queryKey: ['ai-models'],
    queryFn: () => api.get('/api/settings/ai-models').then(r => r.data),
    enabled: isModel,
    staleTime: 5 * 60_000,
    retry: false,
  })

  useEffect(() => {
    if (!setting.is_secret) setValue(setting.value)
  }, [setting.value, setting.is_secret])

  const handleSave = async () => {
    setError('')
    try {
      await update.mutateAsync({ key: setting.key, value })
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Save failed'
      setError(msg)
    }
  }

  const label = SETTING_LABELS[setting.key] ?? setting.key
  const hint = SETTING_HINTS[setting.key] ?? setting.description ?? ''
  const placeholder = setting.is_secret ? 'Enter new value to update…' : ''

  return (
    <div style={{
      padding: '16px 20px',
      borderBottom: '1px solid var(--border)',
      display: 'grid',
      gridTemplateColumns: '240px 1fr',
      gap: '12px',
      alignItems: 'start',
    }}>
      <div>
        <div style={{ fontFamily: 'Rajdhani, sans-serif', fontWeight: 600, fontSize: '14px', color: 'var(--text-primary)', letterSpacing: '0.5px' }}>
          {label}
          {setting.is_secret && (
            <span style={{ marginLeft: '6px', fontSize: '10px', color: 'var(--accent-yellow)', background: 'rgba(255,195,0,0.1)', padding: '1px 4px', borderRadius: '3px', fontFamily: 'Share Tech Mono, monospace' }}>
              SECRET
            </span>
          )}
        </div>
        {hint && (
          <div style={{ fontFamily: 'Share Tech Mono, monospace', fontSize: '11px', color: 'var(--text-muted)', marginTop: '3px' }}>
            {hint}
          </div>
        )}
      </div>

      <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
        {isModel && (
          <datalist id={`models-${setting.key}`}>
            {(models.data?.models ?? []).map(m => <option key={m} value={m} />)}
          </datalist>
        )}
        {CHOICE_KEYS[setting.key] ? (
          <select value={value} aria-label={label}
            onChange={e => { setValue(e.target.value); setSaved(false) }}
            style={{ flex: 1, background: 'var(--bg-base)', border: '1px solid var(--border)', borderRadius: '4px',
              padding: '8px 12px', color: 'var(--text-primary)', fontFamily: 'Share Tech Mono, monospace', fontSize: '13px' }}>
            {CHOICE_KEYS[setting.key].map(c => <option key={c} value={c}>{c}</option>)}
          </select>
        ) : <input
          type={setting.is_secret ? 'password' : 'text'}
          value={value}
          list={isModel ? `models-${setting.key}` : undefined}
          placeholder={setting.is_secret ? placeholder : isModel ? 'Pick or type a 9router model / combo' : ''}
          onChange={e => { setValue(e.target.value); setSaved(false) }}
          style={{
            flex: 1,
            background: 'var(--bg-base)',
            border: '1px solid var(--border)',
            borderRadius: '4px',
            padding: '7px 12px',
            color: 'var(--text-primary)',
            fontFamily: 'Share Tech Mono, monospace',
            fontSize: '13px',
            outline: 'none',
          }}
        />}
        {setting.is_secret && setting.value && !value && (
          <span style={{ fontFamily: 'Share Tech Mono, monospace', fontSize: '13px', color: 'var(--text-muted)', letterSpacing: '2px' }}>
            {MASKED}
          </span>
        )}
        <button
          onClick={handleSave}
          disabled={update.isPending || (!value && !canBeEmpty)}
          style={{
            padding: '7px 16px',
            borderRadius: '4px',
            border: '1px solid var(--accent-cyan)',
            background: saved ? 'rgba(0,255,136,0.15)' : 'rgba(141, 176, 255,0.1)',
            color: saved ? 'var(--accent-green)' : 'var(--accent-cyan)',
            fontFamily: 'Rajdhani, sans-serif',
            fontWeight: 700,
            fontSize: '12px',
            letterSpacing: '1px',
            cursor: update.isPending || (!value && !canBeEmpty) ? 'not-allowed' : 'pointer',
            opacity: !value && !canBeEmpty ? 0.5 : 1,
            transition: 'all 0.15s',
            whiteSpace: 'nowrap',
          }}
        >
          {update.isPending ? 'SAVING…' : saved ? 'SAVED ✓' : 'SAVE'}
        </button>
      </div>

      {error && (
        <div style={{ gridColumn: '2', fontFamily: 'Share Tech Mono, monospace', fontSize: '12px', color: 'var(--accent-red)', marginTop: '-6px' }}>
          {error}
        </div>
      )}
      {isModel && (
        <div style={{ gridColumn: '2', fontFamily: 'Share Tech Mono, monospace', fontSize: '11px', color: 'var(--text-muted)', marginTop: '-6px' }}>
          {models.isLoading ? 'Loading models from 9router…'
            : models.isError ? 'Could not list 9router models — type the model id'
            : `${models.data?.models.length ?? 0} models available in 9router`}
        </div>
      )}
    </div>
  )
}

function MfaSection() {
  const { user, setUser } = useAuthStore()
  const isEnabled = user?.mfa_enabled ?? false
  const [qrCode, setQrCode] = useState<string | null>(null)
  const [secret, setSecret] = useState('')
  const [code, setCode] = useState('')
  const [phase, setPhase] = useState<'idle' | 'setup' | 'disable' | 'error'>('idle')
  const [msg, setMsg] = useState('')

  const refreshUser = async () => {
    try {
      const me = await api.get('/api/auth/me')
      setUser(me.data)
    } catch {}
  }

  const startSetup = async () => {
    setMsg('')
    try {
      const r = await api.post('/api/auth/mfa/setup')
      setQrCode(r.data.qr_code)
      setSecret(r.data.secret)
      setCode('')
      setPhase('setup')
    } catch {
      setMsg('Failed to generate MFA setup. Try again.')
      setPhase('error')
    }
  }

  const enableMfa = async () => {
    try {
      await api.post('/api/auth/mfa/enable', { code })
      await refreshUser()
      setPhase('idle')
      setQrCode(null)
      setCode('')
      setMsg('MFA enabled. Authenticator required on next login.')
    } catch {
      setMsg('Invalid code. Check your authenticator app and try again.')
      setPhase('error')
    }
  }

  const disableMfa = async () => {
    try {
      await api.post('/api/auth/mfa/disable', { code })
      await refreshUser()
      setPhase('idle')
      setCode('')
      setMsg('MFA disabled.')
    } catch {
      setMsg('Invalid code. MFA not disabled.')
      setPhase('error')
    }
  }

  return (
    <div style={{ padding: '20px', borderBottom: '1px solid var(--border)' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 6 }}>
        <div style={{ fontFamily: 'Rajdhani, sans-serif', fontWeight: 700, fontSize: 15, color: 'var(--text-primary)' }}>
          Two-Factor Authentication (TOTP)
        </div>
        <span style={{
          fontSize: 10, padding: '2px 7px', borderRadius: 3, fontFamily: 'Share Tech Mono, monospace',
          background: isEnabled ? 'rgba(0,255,136,0.15)' : 'rgba(100,116,139,0.15)',
          color: isEnabled ? 'var(--accent-green)' : 'var(--text-muted)',
        }}>
          {isEnabled ? 'ACTIVE' : 'INACTIVE'}
        </span>
      </div>
      <div style={{ fontFamily: 'Share Tech Mono, monospace', fontSize: 11, color: 'var(--text-muted)', marginBottom: 14, lineHeight: 1.5 }}>
        Protect your account with an authenticator app (Google Authenticator, Authy, 1Password, etc.)
      </div>

      {phase === 'idle' && !isEnabled && (
        <button onClick={startSetup} style={{ padding: '7px 18px', background: 'rgba(141, 176, 255,0.1)', border: '1px solid var(--accent-cyan)', color: 'var(--accent-cyan)', borderRadius: 4, cursor: 'pointer', fontFamily: 'Rajdhani, sans-serif', fontWeight: 700, fontSize: 13, letterSpacing: 1 }}>
          ENABLE MFA
        </button>
      )}

      {phase === 'idle' && isEnabled && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {msg && <div style={{ color: 'var(--accent-green)', fontFamily: 'Share Tech Mono, monospace', fontSize: 11 }}>✓ {msg}</div>}
          <button onClick={() => { setCode(''); setMsg(''); setPhase('disable') }} style={{ alignSelf: 'flex-start', padding: '7px 18px', background: 'rgba(239,68,68,0.08)', border: '1px solid rgba(239,68,68,0.4)', color: '#f87171', borderRadius: 4, cursor: 'pointer', fontFamily: 'Rajdhani, sans-serif', fontWeight: 700, fontSize: 13, letterSpacing: 1 }}>
            DISABLE MFA
          </button>
        </div>
      )}

      {phase === 'setup' && qrCode && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ fontFamily: 'Share Tech Mono, monospace', fontSize: 11, color: 'var(--text-secondary)', lineHeight: 1.6 }}>
            1. Scan this QR code with your authenticator app.<br />
            2. Or enter the secret manually: <span style={{ color: 'var(--accent-cyan)' }}>{secret}</span>
          </div>
          <img src={qrCode} alt="MFA QR Code" style={{ width: 160, height: 160, border: '1px solid var(--border)', borderRadius: 4, background: '#fff' }} />
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <input
              value={code}
              onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="Enter 6-digit code"
              maxLength={6}
              autoFocus
              style={{ background: 'var(--bg-base)', border: '1px solid var(--border)', borderRadius: 4, padding: '7px 12px', color: 'var(--text-primary)', fontFamily: 'Share Tech Mono, monospace', fontSize: 15, width: 160, letterSpacing: 3 }}
            />
            <button onClick={enableMfa} disabled={code.length !== 6}
              style={{ padding: '7px 18px', background: 'rgba(0,255,136,0.1)', border: '1px solid var(--accent-green)', color: 'var(--accent-green)', borderRadius: 4, cursor: code.length === 6 ? 'pointer' : 'not-allowed', opacity: code.length === 6 ? 1 : 0.5, fontFamily: 'Rajdhani, sans-serif', fontWeight: 700, fontSize: 13 }}>
              VERIFY & ENABLE
            </button>
          </div>
        </div>
      )}

      {phase === 'disable' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ fontFamily: 'Share Tech Mono, monospace', fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.5 }}>
            Enter your current TOTP code to confirm disabling MFA.
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <input
              value={code}
              onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="000000"
              maxLength={6}
              autoFocus
              inputMode="numeric"
              style={{ background: 'var(--bg-base)', border: '1px solid var(--border)', borderRadius: 4, padding: '7px 12px', color: 'var(--text-primary)', fontFamily: 'Share Tech Mono, monospace', fontSize: 15, width: 120, letterSpacing: 3 }}
            />
            <button onClick={disableMfa} disabled={code.length !== 6}
              style={{ padding: '7px 18px', background: 'rgba(239,68,68,0.08)', border: '1px solid rgba(239,68,68,0.4)', color: '#f87171', borderRadius: 4, cursor: code.length === 6 ? 'pointer' : 'not-allowed', opacity: code.length === 6 ? 1 : 0.5, fontFamily: 'Rajdhani, sans-serif', fontWeight: 700, fontSize: 13 }}>
              CONFIRM DISABLE
            </button>
            <button onClick={() => { setPhase('idle'); setCode('') }}
              style={{ padding: '7px 12px', background: 'none', border: '1px solid #262B36', color: 'var(--text-muted)', borderRadius: 4, cursor: 'pointer', fontSize: 12 }}>
              Cancel
            </button>
          </div>
        </div>
      )}

      {phase === 'error' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div style={{ color: 'var(--accent-red)', fontFamily: 'Share Tech Mono, monospace', fontSize: 12 }}>{msg}</div>
          <button onClick={() => { setPhase(isEnabled ? 'disable' : 'setup'); setMsg('') }} style={{ alignSelf: 'flex-start', padding: '5px 12px', background: 'none', border: '1px solid #262B36', color: 'var(--text-muted)', borderRadius: 4, cursor: 'pointer', fontSize: 12 }}>
            Try again
          </button>
        </div>
      )}
    </div>
  )
}

type SectionKey = 'general' | 'security' | 'ai' | 'intel' | 'detection' | 'data' | 'other'

const SECTION_INFO: Record<SectionKey, { label: string; title: string; sub: string }> = {
  general: { label: 'General', title: 'General', sub: 'Organization details shown in reports and the interface' },
  security: { label: 'Authentication', title: 'Authentication', sub: 'Two-factor sign-in for your account' },
  ai: { label: 'AI analyst', title: 'AI analyst', sub: 'Models, review panel and what the AI may do on its own' },
  intel: { label: 'Threat intel & enrichment', title: 'Threat intel & enrichment', sub: 'Feed keys and lookups used to enrich alerts and block indicators' },
  detection: { label: 'Detection & cases', title: 'Detection & cases', sub: 'How alerts group into cases and when the platform raises its own alerts' },
  data: { label: 'Data & retention', title: 'Data & retention', sub: 'Evidence storage per group, retention and disk protection' },
  other: { label: 'Other', title: 'Other settings', sub: 'Settings without a section yet' },
}

function sectionOf(key: string): SectionKey {
  if (/^(org_|organization|company|timezone|language)/.test(key)) return 'general'
  if (/^(ai_|ninerouter_|investigation_|searxng)/.test(key)) return 'ai'
  // case_ settings first: case_ioc_exclusions / case_ioc_window_days would match the intel regex (ioc_)
  if (/^case_/.test(key)) return 'detection'
  if (/(virustotal|malwarebazaar|abusech|abuseipdb|otx|urlhaus|phishtank|feed|threat|ioc_|ti_|web_block|malware_hash)/.test(key)) return 'intel'
  if (/^(retention_|archive_|es_disk|es_snapshot|es_logs_|ingest_|evidence_|storage|backup_|redis_|dlq_)/.test(key)) return 'data'
  if (/^(case_|bruteforce|agent_|retro_hunt|alert_|rule_|ueba|sigma)/.test(key)) return 'detection'
  return 'other'
}

export default function SettingsPage() {
  const { data: settings, isLoading, error } = useSettings()
  const [params, setParams] = useSearchParams()
  const hasRole = useAuthStore(s => s.hasRole)
  const grouped = useMemo(() => {
    const map: Record<SectionKey, Setting[]> = { general: [], security: [], ai: [], intel: [], detection: [], data: [], other: [] }
    for (const s of settings ?? []) map[sectionOf(s.key)].push(s)
    return map
  }, [settings])
  const current = (Object.keys(SECTION_INFO) as SectionKey[]).find(k => k === params.get('section')) ?? 'general'
  const info = SECTION_INFO[current]
  const go = (key: SectionKey) => setParams({ section: key }, { replace: true })

  const nav: { head: string; items: ({ key: SectionKey } | { to: string; label: string; minRole?: string })[] }[] = [
    { head: 'Organization', items: [{ key: 'general' }, { to: '/users', label: 'Users & roles', minRole: 'superadmin' }, { key: 'security' }] },
    { head: 'Platform', items: [{ key: 'ai' }, { key: 'intel' }, { key: 'detection' }, { key: 'data' }, { to: '/policies', label: 'Agent policies' }, { to: '/webhooks', label: 'Integrations', minRole: 'admin' }, { to: '/settings/central-intel', label: 'Central Intel', minRole: 'superadmin' }] },
    { head: 'Governance', items: [{ to: '/audit-logs', label: 'Audit log', minRole: 'admin' }, { to: '/platform-health', label: 'Platform health', minRole: 'admin' }, ...(grouped.other.length ? [{ key: 'other' as const }] : [])] },
  ]

  return (
    <CanvasPage>
      <CanvasHeader title={info.title} crumb={<>Admin &amp; settings / {info.label}</>}
        sub={`${info.sub} · changes take effect within 60 seconds and are written to the audit log`} tabs={[]} />
      <div className="cv-split">
        <nav aria-label="Settings" className="cv-list" style={{ flex: '1 1 220px', maxWidth: 240, padding: 12, gap: 14 }}>
          {nav.map(group => (
            <div key={group.head} className="cv-stack" style={{ gap: 2 }}>
              <span className="cv-eyebrow" style={{ padding: '0 8px 4px' }}>{group.head}</span>
              {group.items.map(item => 'key' in item ? (
                <button key={item.key} type="button" className={`cv-navitem ${current === item.key ? 'is-active' : ''}`} onClick={() => go(item.key)}
                  style={{ justifyContent: 'space-between' }}>
                  <span>{SECTION_INFO[item.key].label}</span>
                  {item.key !== 'security' && grouped[item.key].length > 0 && <span className="cv-muted cv-small">{grouped[item.key].length}</span>}
                </button>
              ) : hasRole(item.minRole ?? 'viewer') && (
                <Link key={item.to} to={item.to} className="cv-navitem" style={{ textDecoration: 'none' }}>{item.label}</Link>
              ))}
            </div>
          ))}
        </nav>
        <section className="cv-pane" aria-label={info.title} style={{ maxWidth: 980 }}>
          {current === 'data' && <EvidenceUsagePanel />}
          {current === 'security' ? <div className="cv-card" style={{ padding: 0, overflow: 'hidden' }}><MfaSection /></div> : (
            <div className="cv-card" style={{ padding: 0, overflow: 'hidden' }}>
              {isLoading && <QueryState kind="loading" title="Loading settings…" />}
              {error && <QueryState kind="error" title="Could not load settings" description="You may not have permission (superadmin required)." />}
              {grouped[current].map(s => <SettingRow key={s.key} setting={s} />)}
              {!isLoading && !error && grouped[current].length === 0 && <Empty>No settings in this section.</Empty>}
            </div>
          )}
        </section>
      </div>
    </CanvasPage>
  )
}
