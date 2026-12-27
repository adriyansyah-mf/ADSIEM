import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Loader2, Plus, RotateCcw, Save, Trash2 } from 'lucide-react'
import { CanvasHeader, CanvasPage } from '@/components/canvas/Canvas'
import { api } from '@/api/client'
import { emitToast } from '@/hooks/useToast'
import MlFalsePositives from '@/components/MlFalsePositives'
import type { AgentConfig } from '@/types'
import { AgentConfigEditor, pruneAgentConfig } from './policies/AgentConfigEditor'
import PolicyRollout, { type StagedPolicy } from './policies/PolicyRollout'
import { useAuthStore } from '@/stores/auth'

type Scope = 'prevention' | 'malware' | 'yara' | 'ransomware' | 'script' | 'ml' | 'ioa' | 'persistence' | 'alerts'
type Kind = 'path_prefix' | 'image' | 'sha256' | 'command_line'

interface Exclusion { kind: Kind; value: string; scopes: Scope[]; comment: string }

interface Settings {
  prevention_enabled: boolean
  malware_action: 'off' | 'detect' | 'block' | null
  yara_on_access: boolean
  ransomware_mode: 'off' | 'report' | 'stop'
  ransomware_isolate: boolean
  ransomware_rollback: 'off' | 'auto'
  rollback_paths: string[]
  notify_user: boolean
  script_scan: 'off' | 'detect' | 'block'
  amsi_provider?: 'off' | 'on'
  ml_action: 'off' | 'detect' | 'block'
  yara_action: 'detect' | 'quarantine'
  yara_quarantine_level: 'high' | 'critical'
  exec_scan: 'on' | 'off'
  ioa: 'off' | 'detect' | 'block'
  persistence?: 'off' | 'detect' | 'block'
  ip_ioc: 'off' | 'detect' | 'block'
  app_control: 'off' | 'audit' | 'enforce'
  exploit_protection?: 'off' | 'audit' | 'enforce'
  exploit_protection_apps?: string[]
  credential_protection?: 'off' | 'audit' | 'enforce'
  usb_storage: 'off' | 'audit' | 'read_only' | 'block'
  portable_devices?: 'off' | 'audit' | 'block'
  bluetooth?: 'off' | 'audit'
  browser_policy: 'off' | 'on'
  dns_sinkhole: 'off' | 'on'
  vulnerable_drivers: 'off' | 'detect' | 'block'
  usb_allow: string[]
  lateral_movement?: 'off' | 'audit' | 'block'
  lateral_allow?: string[]
  lateral_ports?: number[]
  quick_scan_time: string
  full_scan_schedule: string
  exclusions: Exclusion[]
  agent_config?: AgentConfig | null
}

interface GroupRow {
  group: string
  agents: number
  own_policy: boolean
  applies: string
  updated_by: string | null
  updated_at: string | null
}

interface PolicyOut { group: string; applies: string; own_policy: boolean; settings: Settings; version: string; staged?: StagedPolicy | null }

const SCOPES: { value: Scope; label: string }[] = [
  { value: 'prevention', label: 'Prevention rules' },
  { value: 'malware', label: 'Known malware' },
  { value: 'yara', label: 'YARA on-access' },
  { value: 'ransomware', label: 'Ransomware' },
  { value: 'script', label: 'Script scanning' },
  { value: 'ml', label: 'Static ML' },
  { value: 'ioa', label: 'Behaviour (IOA)' },
  { value: 'persistence', label: 'Persistence' },
  { value: 'alerts', label: 'Alerts' },
]

const KINDS: { value: Kind; label: string; placeholder: string }[] = [
  { value: 'path_prefix', label: 'Path or folder', placeholder: 'C:\\Tools\\Sysinternals\\  or  /opt/backup/' },
  { value: 'image', label: 'Program', placeholder: 'veeam.exe  or  /usr/bin/restic' },
  { value: 'sha256', label: 'SHA-256', placeholder: '64 hex characters' },
  { value: 'command_line', label: 'Command line contains', placeholder: '--nightly-backup' },
]

function apiError(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) return detail.map(d => {
    const x = d as { msg?: string; loc?: unknown[] }
    return `${(x.loc ?? []).slice(1).join('.')}: ${x.msg ?? ''}`
  }).join('; ')
  return 'Could not save'
}

function Toggle({ label, hint, on, onChange }: { label: string; hint: string; on: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="cv-card flex-row items-start gap-3 cursor-pointer hover:bg-[#1A2233]">
      <input type="checkbox" checked={on} onChange={e => onChange(e.target.checked)} className="mt-1" />
      <span>
        <span className="block text-sm font-medium">{label}</span>
        <span className="block text-xs cv-muted">{hint}</span>
      </span>
    </label>
  )
}

function Editor({ group, onClose }: { group: string; onClose: () => void }) {
  const qc = useQueryClient()
  const { data, isLoading } = useQuery<PolicyOut>({
    queryKey: ['policy', group],
    queryFn: () => api.get(`/api/policies/${encodeURIComponent(group)}`).then(r => r.data),
  })
  const [s, setS] = useState<Settings | null>(null)
  const [error, setError] = useState('')
  const canEdit = useAuthStore(state => state.hasRole('admin'))
  useEffect(() => { if (data) setS(data.settings) }, [data])
  const save = useMutation({
    mutationFn: (body: Settings) => api.put(`/api/policies/${encodeURIComponent(group)}`, body).then(r => r.data),
    onSuccess: () => {
      setError('')
      emitToast(`Policy saved: agents in ${group} pick it up within a minute`, 'success')
      qc.invalidateQueries({ queryKey: ['policies'] })
      qc.invalidateQueries({ queryKey: ['policy', group] })
    },
    onError: e => setError(apiError(e)),
  })
  const reset = useMutation({
    mutationFn: () => api.delete(`/api/policies/${encodeURIComponent(group)}`),
    onSuccess: () => {
      emitToast(`${group} now follows the default policy`, 'success')
      qc.invalidateQueries({ queryKey: ['policies'] })
      qc.invalidateQueries({ queryKey: ['policy', group] })
    },
  })

  if (isLoading || !s || !data) return <Loader2 size={16} className="animate-spin" />
  const set = (patch: Partial<Settings>) => setS({ ...s, ...patch })
  const setEx = (i: number, patch: Partial<Exclusion>) =>
    set({ exclusions: s.exclusions.map((e, j) => (j === i ? { ...e, ...patch } : e)) })

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-semibold">Group: {group}</h2>
        <span className="text-xs cv-muted">
          {data.own_policy ? 'its own policy' : `follows the ${data.applies} policy until you save`}
        </span>
        <div className="ml-auto flex gap-2">
          <button onClick={onClose} className="cv-btn">Back</button>
          {data.own_policy && group !== 'default' && (
            <button onClick={() => reset.mutate()} disabled={reset.isPending}
              className="cv-btn">
              <RotateCcw size={13} /> Use default policy
            </button>
          )}
          <button onClick={() => save.mutate({ ...s, agent_config: pruneAgentConfig(s.agent_config, true) })} disabled={save.isPending}
            className="cv-btn cv-btn--primary">
            <Save size={13} /> {save.isPending ? 'Saving…' : 'Save'}
          </button>
        </div>
      </div>
      {error && <p className="text-xs text-destructive">{error}</p>}
      <PolicyRollout group={group} staged={data.staged ?? null} canEdit={canEdit}
        draft={() => ({ ...s, agent_config: pruneAgentConfig(s.agent_config, true) })} />

      <section className="grid gap-3 md:grid-cols-2">
        <Toggle label="Execution prevention" on={s.prevention_enabled} onChange={v => set({ prevention_enabled: v })}
          hint="Prevention rules and blocking known malware at start (Linux: before it runs; Windows: right after, or before with App Control)." />
        <Toggle label="YARA on-access scanning" on={s.yara_on_access} onChange={v => set({ yara_on_access: v })}
          hint="Scan new and changed files in the watched folders with the enabled YARA rules." />
        <Toggle label="Pop-ups for the signed-in user" on={s.notify_user} onChange={v => set({ notify_user: v })}
          hint="Windows: tell the user when malware is found or stopped." />
        <Toggle label="Isolate the host on ransomware" on={s.ransomware_isolate}
          onChange={v => set({ ransomware_isolate: v })}
          hint="Cut the host off the network (except the SIEM) when ransomware is confirmed." />
        <label className="cv-card">
          <span className="block text-sm font-medium">Known-malware hashes</span>
          <select value={s.malware_action ?? ''} onChange={e => set({ malware_action: (e.target.value || null) as Settings['malware_action'] })}
            className="cv-select w-full">
            <option value="">Use the global setting (Malware hashes page)</option>
            <option value="off">Off</option>
            <option value="detect">Detect: alert only</option>
            <option value="block">Block: stop and quarantine</option>
          </select>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Script scanning</span>
          <select value={s.script_scan} onChange={e => set({ script_scan: e.target.value as Settings['script_scan'] })}
            className="cv-select w-full">
            <option value="detect">Detect: alert on malicious scripts</option>
            <option value="block">Block: also stop the process (high and critical rules)</option>
            <option value="off">Off</option>
          </select>
          <span className="block text-xs cv-muted">
            YARA rules on PowerShell, VBScript, JScript and Office macros (Windows, through AMSI) and on shell,
            Python, Perl, PHP and Node code (Linux).
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">AMSI provider (Windows)</span>
          <select value={s.amsi_provider ?? 'off'} onChange={e => set({ amsi_provider: e.target.value as Settings['amsi_provider'] })}
            className="cv-select w-full">
            <option value="off">Off: scripts are scanned as they run</option>
            <option value="on">On: scripts are judged before they run</option>
          </select>
          <span className="block text-xs cv-muted">
            Registers the agent as an AMSI provider, so Windows hands it every PowerShell, VBScript, JScript block,
            Office macro and in-memory .NET assembly before it runs, already deobfuscated. With script scanning on
            block, a high or critical match never runs at all instead of being stopped afterwards. If the agent is
            stopped or slow (over 2 seconds), scripts run as before.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Ransomware protection</span>
          <select value={s.ransomware_mode} onChange={e => set({ ransomware_mode: e.target.value as Settings['ransomware_mode'] })}
            className="cv-select w-full">
            <option value="stop">Stop: kill the encrypting process</option>
            <option value="report">Report only</option>
            <option value="off">Off</option>
          </select>
        </label>
        <div className="cv-card">
          <label htmlFor="ransomware-rollback" className="block text-sm font-medium">Ransomware rollback</label>
          <select id="ransomware-rollback" value={s.ransomware_rollback ?? 'off'}
            onChange={e => set({ ransomware_rollback: e.target.value as Settings['ransomware_rollback'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="auto">Auto: hourly snapshots, restore after a stopped attack</option>
          </select>
          <label htmlFor="rollback-paths" className="block text-xs cv-muted pt-1">
            Folders to keep, one per line (empty: each user's Documents, Desktop, Pictures and Downloads; on Linux
            also /srv and /var/www)
          </label>
          <textarea id="rollback-paths" rows={2} value={(s.rollback_paths ?? []).join('\n')}
            onChange={e => set({ rollback_paths: e.target.value.split('\n') })}
            onBlur={e => set({ rollback_paths: e.target.value.split('\n').map(x => x.trim()).filter(Boolean) })}
            className="cv-textarea w-full font-mono" />
          <span className="block text-xs cv-muted">
            Needs ransomware protection on Stop. When it kills a process, the files it changed in the folders it
            wrote in come back from the last snapshot before the attack; the encrypted copies are moved aside, not
            deleted. Uses up to 5 GB of disk on the endpoint.
          </span>
        </div>
        <label className="cv-card">
          <span className="block text-sm font-medium">Static ML (unknown files)</span>
          <select value={s.ml_action ?? 'detect'} onChange={e => set({ ml_action: e.target.value as Settings['ml_action'] })}
            className="cv-select w-full">
            <option value="detect">Detect: alert only</option>
            <option value="block">Block: quarantine files the model is sure about</option>
            <option value="off">Off</option>
          </select>
          <span className="block text-xs cv-muted">
            Scores Windows programs (PE) with a model trained on EMBER and Linux programs (ELF) with heuristics: new files in the watched folders, programs the file sensors see written anywhere, and programs as they start. Block quarantines only files over the model's strictest threshold (0.01% false positives when the model has one); the rest of the malicious ones are reported. Exclude false positives with the Static ML scope, or for every group from the list below the groups.
          </span>
        </label>
        <div className="cv-card">
          <label htmlFor="yara-action" className="block text-sm font-medium">YARA match on a file</label>
          <select id="yara-action" value={s.yara_action ?? 'detect'} onChange={e => set({ yara_action: e.target.value as Settings['yara_action'] })}
            className="cv-select w-full">
            <option value="detect">Detect: alert only</option>
            <option value="quarantine">Quarantine: lock the file on the host</option>
          </select>
          {(s.yara_action ?? 'detect') === 'quarantine' && (
            <select aria-label="Lowest rule severity quarantined" value={s.yara_quarantine_level ?? 'critical'}
              onChange={e => set({ yara_quarantine_level: e.target.value as Settings['yara_quarantine_level'] })}
              className="cv-select w-full">
              <option value="critical">Critical rules only</option>
              <option value="high">High and critical rules</option>
            </select>
          )}
          <span className="block text-xs cv-muted">
            Quarantine also stops the programs running the file, and the program that wrote it when that program
            itself runs from a temp or downloads folder (a dropper). Exclude false positives with the YARA scope.
          </span>
        </div>
        <label className="cv-card">
          <span className="block text-sm font-medium">Scan programs before they run</span>
          <select value={s.exec_scan ?? 'on'} onChange={e => set({ exec_scan: e.target.value as Settings['exec_scan'] })}
            className="cv-select w-full">
            <option value="on">On</option>
            <option value="off">Off</option>
          </select>
          <span className="block text-xs cv-muted">
            Linux holds a program outside the system folders at start until YARA, known-malware hashes and static ML
            have checked it (at most 3 seconds, then it runs and the check finishes in the background). Windows checks
            each new program as it starts and stops it if the file is quarantined.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Behaviour chains (IOA)</span>
          <select value={s.ioa ?? 'detect'} onChange={e => set({ ioa: e.target.value as Settings['ioa'] })}
            className="cv-select w-full">
            <option value="detect">Detect: alert only</option>
            <option value="block">Block: stop high and critical chains</option>
            <option value="off">Off</option>
          </select>
          <span className="block text-xs cv-muted">
            Follows a process tree for attack chains (Office starting PowerShell that reaches the internet, a web server's shell running recon, a downloaded file being run). Block stops the processes of a high or critical chain (never Office, web servers or system processes) and quarantines a program from a user folder that did the last step. Exclude false positives with the Behaviour (IOA) scope.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Persistence</span>
          <select value={s.persistence ?? 'detect'}
            onChange={e => set({ persistence: e.target.value as Settings['persistence'] })}
            className="cv-select w-full">
            <option value="detect">Detect: alert on suspicious entries</option>
            <option value="block">Block: take suspicious entries out again</option>
            <option value="off">Off</option>
          </select>
          <span className="block text-xs cv-muted">
            New Run keys, services, scheduled tasks and startup files (Windows), cron entries, systemd units, profiles and
            ld.so.preload (Linux) that run a script host, a download, a reverse shell or an unsigned program from a user
            folder. Block deletes or puts back the entry and keeps a copy; undo it with the persistence_restore task.
            Exclude false positives with the Persistence scope.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">IP IoC blocklist</span>
          <select value={s.ip_ioc ?? 'block'} onChange={e => set({ ip_ioc: e.target.value as Settings['ip_ioc'] })}
            className="cv-select w-full">
            <option value="block">Block: drop traffic to and from listed addresses</option>
            <option value="detect">Detect: alert on connections only</option>
            <option value="off">Off</option>
          </select>
          <span className="block text-xs cv-muted">
            The addresses on the IP Blocklist page. Linux drops them with nftables, Windows with the Windows Filtering Platform; the SIEM server and the gateway are never blocked.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Windows App Control (WDAC)</span>
          <select value={s.app_control ?? 'off'} onChange={e => set({ app_control: e.target.value as Settings['app_control'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="audit">Audit: log what would be blocked</option>
            <option value="enforce">Enforce: Windows refuses blocked programs before they run</option>
          </select>
          <span className="block text-xs cv-muted">
            Turns path and folder block rules (and files a hash rule stopped) into a Windows App Control policy. Everything else still runs. Try audit first and check the App Control alerts.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Browser policies (web block bypass)</span>
          <select value={s.browser_policy ?? 'off'} onChange={e => set({ browser_policy: e.target.value as Settings['browser_policy'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="on">On: DNS over HTTPS off, VPN and proxy extensions blocked</option>
          </select>
          <span className="block text-xs cv-muted">
            Sets the browsers' own managed policies so the web block holds inside the browser: DNS over HTTPS off in
            Chrome, Edge, Chromium, Brave and Firefox, and extensions that ask for the proxy permission (VPN and proxy
            extensions) blocked in the Chromium browsers. Values your own GPO or policy files already set are kept.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">DNS sinkhole (block subdomains too)</span>
          <select value={s.dns_sinkhole ?? 'off'} onChange={e => set({ dns_sinkhole: e.target.value as Settings['dns_sinkhole'] })}
            className="cv-select w-full">
            <option value="off">Off: the web block covers each listed name and its www.</option>
            <option value="on">On: every subdomain of manually blocked domains is blocked</option>
          </select>
          <span className="block text-xs cv-muted">
            For domains blocked by hand or from an alert (up to 500), any subdomain such as cdn.example.com is
            blocked too. Only those names go to a small resolver on the agent: Windows uses an NRPT rule, Linux
            systemd-resolved; other DNS is untouched. Feed domains stay exact.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Vulnerable drivers (Windows)</span>
          <select value={s.vulnerable_drivers ?? 'detect'} onChange={e => set({ vulnerable_drivers: e.target.value as Settings['vulnerable_drivers'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="detect">Detect: alert when a known vulnerable or malicious driver is loaded</option>
            <option value="block">Block: also disable it, quarantine it and turn on Windows' driver blocklist</option>
          </select>
          <span className="block text-xs cv-muted">
            Every loaded driver is checked against the known-malware hashes, which include the LOLDrivers list of
            drivers attackers load to kill security tools. Block disables the driver's service and quarantines the
            file (a driver needed to boot is only reported), and turns on the Microsoft Vulnerable Driver Blocklist,
            which refuses listed drivers before they load after the next restart. A driver already loaded stays in
            memory until then.
          </span>
        </label>
        <div className="cv-card">
          <label htmlFor="lateral-movement" className="block text-sm font-medium">Lateral movement</label>
          <select id="lateral-movement" value={s.lateral_movement ?? 'off'}
            onChange={e => set({ lateral_movement: e.target.value as Settings['lateral_movement'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="audit">Audit: alert on admin connections from outside the allow list</option>
            <option value="block">Block: only the allow list reaches the admin ports</option>
          </select>
          <label htmlFor="lateral-allow" className="block text-xs cv-muted pt-1">
            Allowed sources, one per line: jump hosts, admin subnets, backup and management servers, domain controllers
          </label>
          <textarea id="lateral-allow" rows={3} value={(s.lateral_allow ?? []).join('\n')}
            placeholder={'10.0.5.0/24\n10.0.1.10'}
            onChange={e => set({ lateral_allow: e.target.value.split('\n') })}
            onBlur={e => set({ lateral_allow: e.target.value.split('\n').map(x => x.trim()).filter(Boolean) })}
            className="cv-textarea w-full font-mono" />
          <label htmlFor="lateral-ports" className="block text-xs cv-muted pt-1">TCP ports (empty: 22, 135, 139, 445, 3389, 5985, 5986)</label>
          <input id="lateral-ports" value={(s.lateral_ports ?? []).join(', ')} placeholder="22, 445, 3389"
            onChange={e => set({ lateral_ports: e.target.value.split(/[\s,]+/).filter(Boolean).map(Number).filter(n => Number.isInteger(n)) })}
            className="cv-input w-full font-mono" />
          <span className="block text-xs cv-muted">
            Keeps a compromised host from reaching this one over SSH, SMB, RPC, RDP and WinRM. Block drops new connections
            from anywhere else (nftables on Linux, the Windows Filtering Platform on Windows); sessions already open stay up,
            and the SIEM server and gateway are always allowed. Block needs at least one allowed source.
          </span>
        </div>
        <div className="cv-card">
          <label htmlFor="exploit-protection" className="block text-sm font-medium">Exploit protection</label>
          <select id="exploit-protection" value={s.exploit_protection ?? 'off'}
            onChange={e => set({ exploit_protection: e.target.value as Settings['exploit_protection'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="audit">Audit: log what the mitigations would block</option>
            <option value="enforce">Enforce: turn the mitigations on</option>
          </select>
          <label htmlFor="exploit-apps" className="block text-xs cv-muted pt-1">
            More Windows programs, one file name per line (Office, PDF readers, Java and archivers are always in)
          </label>
          <textarea id="exploit-apps" rows={2} value={(s.exploit_protection_apps ?? []).join('\n')}
            placeholder={'notepad++.exe\nthunderbird.exe'}
            onChange={e => set({ exploit_protection_apps: e.target.value.split('\n') })}
            onBlur={e => set({ exploit_protection_apps: e.target.value.split('\n').map(x => x.trim()).filter(Boolean) })}
            className="cv-textarea w-full font-mono" />
          <span className="block text-xs cv-muted">
            The operating system's own mitigations, no driver. Windows: Exploit Protection for the programs documents
            and archives are opened in; enforce turns on DEP, SEHOP, ASLR, CFG and blocks images from shares and
            low-integrity folders, while EAF, IAF and ROP checks stay in audit. Linux: kernel hardening (ptrace scope,
            kernel pointer and log restrictions, unprivileged BPF, protected links); enforce raises weak settings and
            keeps them across restarts. Off puts back what the agent changed.
          </span>
        </div>
        <label className="cv-card">
          <span className="block text-sm font-medium">Credential protection (Windows)</span>
          <select value={s.credential_protection ?? 'off'}
            onChange={e => set({ credential_protection: e.target.value as Settings['credential_protection'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="audit">Audit: report weak settings, log what LSA protection would refuse</option>
            <option value="enforce">Enforce: LSA protection, Credential Guard, WDigest off</option>
          </select>
          <span className="block text-xs cv-muted">
            Windows' own protection of the passwords and tickets in LSASS, no driver. Enforce runs LSASS as a protected
            process (Windows 11 22H2 and later), turns on Credential Guard where virtualization-based security already
            runs, and stops WDigest keeping cleartext passwords. Both take effect after a restart. Try audit first: it
            logs LSA plug-ins (smart card, password filter) that protection would refuse. A setting someone turns back
            is set again and raises an alert; off puts back what the agent changed.
          </span>
        </label>
        <div className="cv-card">
          <label htmlFor="usb-storage" className="block text-sm font-medium">USB storage</label>
          <select id="usb-storage" value={s.usb_storage ?? 'audit'} onChange={e => set({ usb_storage: e.target.value as Settings['usb_storage'] })}
            className="cv-select w-full">
            <option value="audit">Audit: alert on sticks and external disks not on the allow list</option>
            <option value="read_only">Read-only: every USB disk can be read, not written</option>
            <option value="block">Block: cut off every device not on the allow list</option>
            <option value="off">Off</option>
          </select>
          <label htmlFor="usb-allow" className="block text-xs cv-muted pt-1">
            Allowed devices, one per line: VID:PID for a model or VID:PID:SERIAL for one unit (lsusb, or Device Manager → Hardware Ids)
          </label>
          <textarea id="usb-allow" rows={3} value={(s.usb_allow ?? []).join('\n')}
            placeholder={'0781:5567\n0951:1666:001A92053B6AF1A0B9A4012B'}
            onChange={e => set({ usb_allow: e.target.value.split('\n') })}
            onBlur={e => set({ usb_allow: e.target.value.split('\n').map(x => x.trim()).filter(Boolean) })}
            className="cv-textarea w-full font-mono" />
          <span className="block text-xs cv-muted">
            Linux refuses the device at the USB layer (no driver binds); Windows ejects it, again on every re-plug. Keyboards, mice and other USB devices are never touched. Every plug-in is reported with vendor, product and serial.
            Read-only applies to every USB disk plugged in after it is set, allowed ones included (Windows' Removable
            Storage policy; a udev rule on Linux).
          </span>
        </div>
        <label className="cv-card">
          <span className="block text-sm font-medium">Phones and cameras (Windows)</span>
          <select value={s.portable_devices ?? 'off'} onChange={e => set({ portable_devices: e.target.value as Settings['portable_devices'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="audit">Audit: alert on each phone, camera or player connected</option>
            <option value="block">Block: no reading or writing them</option>
          </select>
          <span className="block text-xs cv-muted">
            Devices that connect over MTP or PTP (Android and iPhone file transfer, cameras, media players) rather than
            as a USB disk. Block uses Windows' own Removable Storage Access policy: the device shows up but its files
            cannot be opened or copied. Charging is not affected.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Bluetooth devices (Windows)</span>
          <select value={s.bluetooth ?? 'off'} onChange={e => set({ bluetooth: e.target.value as Settings['bluetooth'] })}
            className="cv-select w-full">
            <option value="off">Off</option>
            <option value="audit">Audit: alert on each newly paired device</option>
          </select>
          <span className="block text-xs cv-muted">
            Reports every Bluetooth device paired with the host (name and address). Bluetooth is never blocked: keyboards
            and mice depend on it.
          </span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Scheduled quick scan</span>
          <input value={s.quick_scan_time ?? ''} onChange={e => set({ quick_scan_time: e.target.value })} placeholder="12:30 (empty: off)"
            className="cv-input w-full font-mono" />
          <span className="block text-xs cv-muted">Every day at this time (the endpoint's local time): downloads, temp, startup and autostart folders, web roots.</span>
        </label>
        <label className="cv-card">
          <span className="block text-sm font-medium">Scheduled full scan</span>
          <input value={s.full_scan_schedule ?? ''} onChange={e => set({ full_scan_schedule: e.target.value })} placeholder="sun 02:00 (or daily 02:00; empty: off)"
            className="cv-input w-full font-mono" />
          <span className="block text-xs cv-muted">Every local disk, at low priority. A slot missed while the endpoint was off runs later the same day.</span>
        </label>
      </section>

      <section className="space-y-2">
        <div className="flex items-center gap-2">
          <h3 className="font-semibold text-sm">Exclusions</h3>
          <span className="text-xs cv-muted">Known-good programs, folders, hashes or command lines, and what they are excluded from.</span>
          <button onClick={() => set({ exclusions: [...s.exclusions, { kind: 'path_prefix', value: '', scopes: ['alerts'], comment: '' }] })}
            className="cv-btn cv-btn--sm ml-auto">
            <Plus size={12} /> Add
          </button>
        </div>
        {s.exclusions.length === 0 ? <p className="text-xs cv-muted">None.</p> : (
          <div className="space-y-2">
            {s.exclusions.map((e, i) => (
              <div key={i} className="cv-card">
                <div className="flex flex-wrap gap-2">
                  <select value={e.kind} onChange={ev => setEx(i, { kind: ev.target.value as Kind })}
                    className="cv-select">
                    {KINDS.map(k => <option key={k.value} value={k.value}>{k.label}</option>)}
                  </select>
                  <input value={e.value} onChange={ev => setEx(i, { value: ev.target.value })}
                    placeholder={KINDS.find(k => k.value === e.kind)?.placeholder}
                    className="cv-input flex-1 min-w-[16rem] font-mono" />
                  <button onClick={() => set({ exclusions: s.exclusions.filter((_, j) => j !== i) })} title="Remove"
                    className="cv-icon-btn cv-icon-btn--danger"><Trash2 size={14} /></button>
                </div>
                <div className="flex flex-wrap items-center gap-3 text-xs">
                  {SCOPES.map(sc => (
                    <label key={sc.value} className="flex items-center gap-1">
                      <input type="checkbox" checked={e.scopes.includes(sc.value)}
                        onChange={ev => setEx(i, { scopes: ev.target.checked ? [...e.scopes, sc.value] : e.scopes.filter(x => x !== sc.value) })} />
                      {sc.label}
                    </label>
                  ))}
                  <input value={e.comment} onChange={ev => setEx(i, { comment: ev.target.value })} placeholder="Why (e.g. backup software, ticket)"
                    className="cv-input flex-1 min-w-[12rem]" />
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <AgentConfigEditor value={s.agent_config ?? null} onChange={v => set({ agent_config: v })} />
    </div>
  )
}

export default function PoliciesPage() {
  const { data = [], isLoading } = useQuery<GroupRow[]>({
    queryKey: ['policies'],
    queryFn: () => api.get('/api/policies').then(r => r.data),
  })
  const [open, setOpen] = useState<string | null>(null)
  const [newGroup, setNewGroup] = useState('')

  return (
    <CanvasPage>
      <CanvasHeader title="Policies" sub="One policy per agent group: which protections run and what they leave out." />
      <div className="cv-body space-y-5">
      <p className="text-xs cv-muted max-w-3xl">
        One policy per agent group, for Linux and Windows agents alike: which protections run and what they leave out.
        A group without its own policy follows the <span className="font-semibold">default</span> group's. Agents apply a
        change within a minute, without a restart. A protection turned off in an agent's local config stays off.
      </p>
      {open ? <Editor group={open} onClose={() => setOpen(null)} /> : isLoading ? <Loader2 size={16} className="animate-spin" /> : (
        <>
          <div className="cv-tablewrap">
            <table className="cv-table">
              <thead>
                <tr>
                  <th>Group</th>
                  <th>Agents</th>
                  <th>Policy</th>
                  <th>Changed</th>
                </tr>
              </thead>
              <tbody>
                {data.map(g => (
                  <tr key={g.group} onClick={() => setOpen(g.group)} className="cursor-pointer">
                    <td>{g.group}</td>
                    <td>{g.agents}</td>
                    <td>{g.own_policy ? 'own' : `follows ${g.applies}`}</td>
                    <td className="cv-muted">
                      {g.updated_at ? `${new Date(g.updated_at).toLocaleString()} by ${g.updated_by ?? '?'}` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex items-center gap-2 text-sm">
            <input value={newGroup} onChange={e => setNewGroup(e.target.value)} placeholder="Another group name"
              className="cv-input" />
            <button disabled={!newGroup.trim()} onClick={() => setOpen(newGroup.trim())}
              className="cv-btn">Edit its policy</button>
          </div>
          <MlFalsePositives />
        </>
      )}
      </div>
    </CanvasPage>
  )
}
