import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { Loader2, Plus, Trash2 } from 'lucide-react'
import { CanvasHeader, CanvasPage } from '@/components/canvas/Canvas'
import { CommunityAlso, CommunityBadge } from '@/components/CommunityBadge'
import { CommunityDismissDialog } from '@/components/CommunityDismissDialog'
import { useAuthStore } from '@/stores/auth'
import {
  BLOCK_PAGE, type BlockFilter, type WebBlock, type WebPolicy, apiError, useAddAllowRule, useAgentWebHealth, useAllowlist, useBlockWeb,
  useApproveWeb, useDeleteAllowRule, usePreviewPage, useSaveWebPolicy, useSyncFeed, useUnblockWeb, useUpdateAllowRule, useWebBlocks, useWebFeeds, useWebPolicy,
} from '@/hooks/useWebProtection'

type Tab = 'blocklist' | 'allowlist' | 'page' | 'feeds' | 'agents'
const SOURCE_LABEL: Record<string, string> = { manual: 'Manual', alert: 'Alert', urlhaus: 'URLhaus', phishtank: 'PhishTank', community: 'Community' }
const input = 'bg-muted border border-border rounded px-2 py-1.5 text-sm'
const button = 'text-xs px-2 py-1 rounded border border-border hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed'

function PolicySwitch({ group }: { group: string }) {
  const { data: policy, isError } = useWebPolicy(group)
  const save = useSaveWebPolicy(group)
  if (isError) return <p className="text-sm text-destructive">Could not load the policy.</p>
  if (!policy) return <Loader2 size={14} className="animate-spin" />
  const toggle = () => save.mutate({ ...policy, enabled: !policy.enabled, page_html: policy.custom_page ? policy.page_html : null })
  return (
    <div className="cv-card flex-row flex flex-wrap items-center gap-3">
      <div className="min-w-0">
        <div className="text-sm font-semibold">Web Protection for group {group}: {policy.enabled ? 'on' : 'off'}</div>
        <div className="text-xs cv-muted">
          When on, agents redirect blocked domains to the block page. Agents also install a local certificate authority so the page shows on HTTPS sites.
        </div>
      </div>
      <button onClick={toggle} disabled={save.isPending}
        className={`ml-auto px-3 py-1.5 rounded text-sm font-medium ${policy.enabled ? 'border border-border hover:bg-muted' : 'bg-primary text-primary-foreground'}`}>
        {policy.enabled ? 'Turn off' : 'Turn on'}
      </button>
      {save.isError && <p className="w-full text-xs text-destructive">{apiError(save.error, 'Could not save.')}</p>}
    </div>
  )
}

function AutomationPanel({ group }: { group: string }) {
  const { data: policy } = useWebPolicy(group)
  const save = useSaveWebPolicy(group)
  const [draft, setDraft] = useState<{ feed_enabled: boolean; alert_enabled: boolean; alert_block_days: string; max_entries: string } | null>(null)
  useEffect(() => {
    if (policy) setDraft({ feed_enabled: policy.feed_enabled, alert_enabled: policy.alert_enabled,
      alert_block_days: String(policy.alert_block_days), max_entries: String(policy.max_entries) })
  }, [policy])
  if (!policy || !draft) return null
  const days = Number(draft.alert_block_days)
  const max = Number(draft.max_entries)
  const valid = Number.isInteger(days) && days >= 1 && days <= 365 && Number.isInteger(max) && max >= 100 && max <= 200000
  const submit = () => save.mutate({
    enabled: policy.enabled, contact: policy.contact, feed_enabled: draft.feed_enabled, alert_enabled: draft.alert_enabled,
    alert_block_days: days, max_entries: max, page_html: policy.custom_page ? policy.page_html : null,
  })
  return (
    <form onSubmit={e => { e.preventDefault(); if (valid) submit() }} className="cv-card">
      <div className="text-sm font-semibold">Automatic blocking for group {group}</div>
      <div className="flex flex-wrap items-end gap-4">
        <label className="text-xs inline-flex items-center gap-1">
          <input type="checkbox" checked={draft.feed_enabled} onChange={e => setDraft({ ...draft, feed_enabled: e.target.checked })} />
          Block domains from threat feeds (URLhaus, PhishTank)
        </label>
        <label className="text-xs inline-flex items-center gap-1">
          <input type="checkbox" checked={draft.alert_enabled} onChange={e => setDraft({ ...draft, alert_enabled: e.target.checked })} />
          Block destinations of confirmed alerts
        </label>
        <label className="space-y-1">
          <span className="block text-xs cv-muted">Alert block lasts (days, 1-365)</span>
          <input type="number" min={1} max={365} value={draft.alert_block_days} className={`${input} w-28`}
            onChange={e => setDraft({ ...draft, alert_block_days: e.target.value })} />
        </label>
        <label className="space-y-1">
          <span className="block text-xs cv-muted">Max entries sent to agents (100-200000)</span>
          <input type="number" min={100} max={200000} value={draft.max_entries} className={`${input} w-32`}
            onChange={e => setDraft({ ...draft, max_entries: e.target.value })} />
        </label>
        <button type="submit" disabled={!valid || save.isPending}
          className="cv-btn cv-btn--primary">Save</button>
      </div>
      {save.isError && <p className="text-xs text-destructive">{apiError(save.error, 'Could not save.')}</p>}
    </form>
  )
}

function Blocklist({ group, superadmin }: { group: string; superadmin: boolean }) {
  const [filter, setFilter] = useState<BlockFilter>({ q: '', source: '', status: 'active', offset: 0 })
  const [value, setValue] = useState('')
  const [reason, setReason] = useState('')
  const { data, isLoading, isError } = useWebBlocks(filter)
  const block = useBlockWeb()
  const unblock = useUnblockWeb()
  const [dismissing, setDismissing] = useState<WebBlock | null>(null)
  const approve = useApproveWeb()
  const update = (patch: Partial<BlockFilter>) => setFilter(f => ({ ...f, offset: 0, ...patch }))
  const submit = () => block.mutate({ value: value.trim(), reason: reason.trim(), ...(superadmin ? { group_id: group } : {}) }, { onSuccess: () => { setValue(''); setReason('') } })

  return (
    <div className="space-y-3">
      {group ? <><PolicySwitch group={group} /><AutomationPanel group={group} /></> : <p className="text-sm cv-muted">Enter a group to manage its policy and block page.</p>}
      <form onSubmit={e => { e.preventDefault(); submit() }} className="flex flex-wrap items-end gap-2">
        <label className="space-y-1">
          <span className="block text-xs cv-muted">Domain or URL</span>
          <input value={value} onChange={e => setValue(e.target.value)} placeholder="malicious.example"
            className={`${input} w-64 max-w-full font-mono`} />
        </label>
        <label className="space-y-1">
          <span className="block text-xs cv-muted">Reason</span>
          <input value={reason} onChange={e => setReason(e.target.value)} className={`${input} w-64 max-w-full`} />
        </label>
        <button type="submit" disabled={!value.trim() || block.isPending || (superadmin && !group)}
          className="cv-btn cv-btn--primary">
          <Plus size={14} /> Block
        </button>
      </form>
      {block.isError && <p className="text-xs text-destructive">{apiError(block.error, 'Could not block.')}</p>}

      <div className="flex flex-wrap items-center gap-2">
        <input value={filter.q} onChange={e => update({ q: e.target.value })} placeholder="Search domain"
          aria-label="Search domain" className={`${input} w-56 max-w-full`} />
        <select value={filter.source} onChange={e => update({ source: e.target.value })} aria-label="Source" className={input}>
          <option value="">Any source</option>
          {Object.entries(SOURCE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select value={filter.status} onChange={e => update({ status: e.target.value })} aria-label="Status" className={input}>
          <option value="active">Blocked</option>
          <option value="pending">Pending approval (AI)</option>
          <option value="removed">Unblocked</option>
          <option value="suppressed">Allowlisted</option>
        </select>
        <span className="text-xs cv-muted ml-auto">{data ? `${data.total.toLocaleString()} domains` : ''}</span>
      </div>

      {isError ? <p className="text-sm text-destructive">Could not load the blocklist.</p>
        : isLoading ? <Loader2 size={16} className="animate-spin" />
        : !data?.items.length ? <p className="text-sm cv-muted">No domains here.</p> : (
          <div className="cv-tablewrap">
            <table className="cv-table">
              <thead>
                <tr>
                  <th>Domain</th>
                  {superadmin && <th>Group</th>}
                  <th>Source</th>
                  <th>Reason</th>
                  <th>Expires</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.items.map(b => (
                  <tr key={b.id}>
                    <td className="font-mono break-all">{b.domain}
                      {b.group_id === '*' && <span className="ml-1 cv-muted">(all groups)</span>}</td>
                    {superadmin && <td>{b.group_id === '*' ? 'all groups' : b.group_id}</td>}
                    <td>{b.source === 'community' ? <CommunityBadge info={b.community} /> : <>{SOURCE_LABEL[b.source] ?? b.source} <CommunityAlso info={b.community} /></>}</td>
                    <td className="cv-muted">{b.reason || '—'}</td>
                    <td className="cv-muted">{b.expires_at ? new Date(b.expires_at).toLocaleString() : 'never'}</td>
                    <td className="is-num">
                      {b.status === 'active' && (
                        <button className={button} disabled={unblock.isPending} onClick={() => b.source === 'community' && superadmin ? setDismissing(b) : unblock.mutate({ id: b.id })}>
                          {b.group_id === '*' && !(b.source === 'community' && superadmin) ? 'Allow for my group' : 'Unblock'}
                        </button>
                      )}
                      {b.status === 'pending' && (
                        <span className="inline-flex gap-1">
                          <button className={button} disabled={approve.isPending} onClick={() => approve.mutate(b.id)}>Approve</button>
                          <button className={button} disabled={unblock.isPending} onClick={() => unblock.mutate({ id: b.id })}>Reject</button>
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      {filter.status === 'pending' && (
        <p className="text-xs cv-muted">
          Domains only an AI triage verdict vouches for. Agents don't block them until you approve; threat-intel
          matches are blocked at once.
        </p>
      )}
      {dismissing && (
        <CommunityDismissDialog busy={unblock.isPending} error={unblock.isError ? apiError(unblock.error, 'Could not unblock.') : null}
          onClose={() => { setDismissing(null); unblock.reset() }}
          onConfirm={reason => unblock.mutate({ id: dismissing.id, reason }, { onSuccess: () => setDismissing(null) })} />
      )}
      {unblock.isError && !dismissing && <p className="text-xs text-destructive">{apiError(unblock.error, 'Could not unblock.')}</p>}
      {approve.isError && <p className="text-xs text-destructive">{apiError(approve.error, 'Could not approve.')}</p>}
      {data && data.total > BLOCK_PAGE && (
        <div className="flex items-center gap-2 text-xs">
          <button className={button} disabled={filter.offset === 0}
            onClick={() => setFilter(f => ({ ...f, offset: Math.max(0, f.offset - BLOCK_PAGE) }))}>Previous</button>
          <span className="cv-muted">{filter.offset + 1}–{Math.min(filter.offset + BLOCK_PAGE, data.total)} of {data.total}</span>
          <button className={button} disabled={filter.offset + BLOCK_PAGE >= data.total}
            onClick={() => setFilter(f => ({ ...f, offset: f.offset + BLOCK_PAGE }))}>Next</button>
        </div>
      )}
    </div>
  )
}

function Allowlist({ group, superadmin }: { group: string; superadmin: boolean }) {
  const { data, isLoading, isError } = useAllowlist()
  const add = useAddAllowRule()
  const updateRule = useUpdateAllowRule()
  const remove = useDeleteAllowRule()
  const [domain, setDomain] = useState('')
  const [subdomains, setSubdomains] = useState(true)
  return (
    <div className="space-y-3">
      <p className="text-sm cv-muted">Domains on this list are never blocked, even when a feed or an alert lists them.</p>
      <form onSubmit={e => { e.preventDefault(); updateRule.reset(); remove.reset()
        add.mutate({ domain: domain.trim(), include_subdomains: subdomains, ...(superadmin ? { group_id: group } : {}) }, { onSuccess: () => setDomain('') }) }}
        className="flex flex-wrap items-center gap-2">
        <input value={domain} onChange={e => setDomain(e.target.value)} placeholder="intranet.example" aria-label="Domain to allow"
          className={`${input} w-64 max-w-full font-mono`} />
        <label className="text-xs inline-flex items-center gap-1">
          <input type="checkbox" checked={subdomains} onChange={e => setSubdomains(e.target.checked)} /> Include subdomains
        </label>
        <button type="submit" disabled={!domain.trim() || add.isPending || (superadmin && !group)} className={button}>Allow</button>
      </form>
      {(add.isError || updateRule.isError || remove.isError) && (
        <p className="text-xs text-destructive">{apiError(add.error ?? updateRule.error ?? remove.error, 'Could not save.')}</p>
      )}
      {isError ? <p className="text-sm text-destructive">Could not load the allowlist.</p>
        : isLoading ? <Loader2 size={16} className="animate-spin" /> : (
          <div className="cv-tablewrap">
            <table className="cv-table">
              <thead>
                <tr><th>Domain</th>{superadmin && <th>Group</th>}<th>Scope</th><th /></tr>
              </thead>
              <tbody>
                {data?.items.map(r => {
                  const editable = r.group_id !== '*' || superadmin
                  return (
                    <tr key={r.id} className={`border-t border-border ${r.enabled ? '' : 'opacity-60'}`}>
                      <td className="font-mono">{r.domain}{r.include_subdomains ? ' + subdomains' : ''}</td>
                      {superadmin && <td>{r.group_id === '*' ? 'all groups' : r.group_id}</td>}
                      <td className="cv-muted">{r.builtin ? 'Built-in' : r.group_id === '*' ? 'All groups' : 'This group'}</td>
                      <td className="is-num space-x-1 whitespace-nowrap">
                        {editable && (
                          <button className={button} disabled={updateRule.isPending}
                            onClick={() => { add.reset(); remove.reset(); updateRule.mutate({ id: r.id, enabled: !r.enabled }) }}>{r.enabled ? 'Disable' : 'Enable'}</button>
                        )}
                        {editable && !r.builtin && (
                          <button className={button} aria-label={`Delete ${r.domain}`} disabled={remove.isPending}
                            onClick={() => { add.reset(); updateRule.reset(); remove.mutate(r.id) }}><Trash2 size={12} /></button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
    </div>
  )
}

function BlockPageEditor({ group }: { group: string }) {
  const { data: policy, isError } = useWebPolicy(group)
  const save = useSaveWebPolicy(group)
  const preview = usePreviewPage(group)
  const [html, setHtml] = useState('')
  const [contact, setContact] = useState('')
  const htmlRef = useRef('')
  htmlRef.current = policy?.page_html ?? ''
  useEffect(() => {
    if (policy) { setHtml(policy.page_html); setContact(policy.contact) }
  }, [policy])
  const loaded = !!policy
  useEffect(() => {
    if (loaded) preview.mutate(htmlRef.current)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loaded, group])
  if (isError) return <p className="text-sm text-destructive">Could not load the policy.</p>
  if (!policy) return <Loader2 size={16} className="animate-spin" />
  const body = (page: string | null): Omit<WebPolicy, 'group_id' | 'custom_page' | 'page_html'> & { page_html: string | null } =>
    ({ enabled: policy.enabled, feed_enabled: policy.feed_enabled, alert_enabled: policy.alert_enabled,
       alert_block_days: policy.alert_block_days, max_entries: policy.max_entries, contact, page_html: page })
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="space-y-2 min-w-0">
        <p className="text-xs cv-muted">
          HTML and CSS only. Scripts, forms and external images are removed when you save. Variables: {'{{domain}} {{reason}} {{source}} {{time}} {{hostname}} {{contact}}'}.
        </p>
        <textarea value={html} onChange={e => setHtml(e.target.value)} rows={18} aria-label="Block page HTML"
          className="cv-textarea w-full font-mono" />
        <label className="block space-y-1">
          <span className="text-xs cv-muted">Contact shown as {'{{contact}}'}</span>
          <input value={contact} onChange={e => setContact(e.target.value)} className={`${input} w-full`} />
        </label>
        <div className="flex flex-wrap gap-2">
          <button className={button} disabled={preview.isPending} onClick={() => preview.mutate(html)}>Preview</button>
          <button className="cv-btn cv-btn--primary"
            disabled={save.isPending} onClick={() => save.mutate(body(html))}>Save</button>
          <button className={button} disabled={save.isPending || !policy.custom_page} onClick={() => save.mutate(body(null))}>Reset to built-in</button>
        </div>
        {save.isError && <p className="text-xs text-destructive">{apiError(save.error, 'Could not save.')}</p>}
        {preview.isError && <p className="text-xs text-destructive">{apiError(preview.error, 'Could not render the preview.')}</p>}
      </div>
      <div className="min-w-0">
        <div className="text-xs cv-muted mb-1">Preview with sample values</div>
        <iframe title="Block page preview" sandbox="" srcDoc={preview.data ?? ''}
          className="w-full h-96 rounded border border-border bg-white" />
      </div>
    </div>
  )
}

const FEED_LABEL: Record<string, string> = { urlhaus: 'URLhaus', phishtank: 'PhishTank', community: 'Community' }
const FEED_STATUS: Record<string, string> = {
  ok: 'OK', error: 'Error', missing_key: 'Key missing', removal_guard: 'Paused (removal guard)', never_run: 'Never run',
}

function FeedsTab() {
  const { data, isLoading, isError } = useWebFeeds()
  const sync = useSyncFeed()
  const canSync = useAuthStore(s => s.hasRole)('admin')
  const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '—')
  const num = (v: number | null) => (v == null ? '—' : v.toLocaleString())
  if (isError) return <p className="text-sm text-destructive">Could not load feed status.</p>
  if (isLoading) return <Loader2 size={16} className="animate-spin" />
  return (
    <div className="space-y-3">
      <p className="text-sm cv-muted">
        Feed domains are blocked for every group whose policy turns feeds on. Feeds sync on a schedule; Sync now queues one immediately.
      </p>
      <div className="cv-tablewrap">
        <table className="cv-table">
          <thead>
            <tr>
              <th>Feed</th><th>Status</th>
              <th>Last sync</th><th>Last attempt</th>
              <th>Blocked</th><th>Allowlisted</th>
              <th>Removed</th><th>Error</th><th />
            </tr>
          </thead>
          <tbody>
            {data?.feeds.map(f => (
              <tr key={f.name} className="align-top">
                <td>{FEED_LABEL[f.name] ?? f.name}</td>
                <td className={`px-3 py-2 text-xs ${f.status === 'ok' ? '' : f.status === 'never_run' ? 'text-muted-foreground' : 'text-red-500'}`}>
                  {FEED_STATUS[f.status] ?? f.status}</td>
                <td className="cv-muted">{when(f.last_success)}</td>
                <td className="cv-muted">{when(f.last_attempt)}</td>
                <td>{num(f.entries)}</td>
                <td>{num(f.suppressed)}</td>
                <td>{num(f.removed)}</td>
                <td className="cv-muted break-all">
                  {f.error || '—'}
                  {!f.enabled_key_present && (
                    <div>No API key set. <Link to="/settings" className="underline">Add it in Settings</Link>.</div>
                  )}
                </td>
                <td className="is-num">
                  {canSync && (
                    <button className={button} disabled={sync.isPending || !f.enabled_key_present} onClick={() => sync.mutate(f.name)}>Sync now</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {sync.isSuccess && <p className="text-xs cv-muted">Sync queued; status updates within a minute.</p>}
      {sync.isError && <p className="text-xs text-destructive">{apiError(sync.error, 'Could not queue the sync.')}</p>}
    </div>
  )
}

function AgentsTab({ superadmin }: { superadmin: boolean }) {
  const { data, isLoading, isError } = useAgentWebHealth()
  if (isError) return <p className="text-sm text-destructive">Could not load agent health.</p>
  if (isLoading) return <Loader2 size={16} className="animate-spin" />
  if (!data?.items.length) return <p className="text-sm cv-muted">No approved agents.</p>
  return (
    <div className="cv-tablewrap">
      <table className="cv-table">
        <thead>
          <tr>
            <th>Host</th>
            {superadmin && <th>Group</th>}
            <th>Status</th>
            <th>Entries</th>
            <th>CA</th>
            <th>Block page server</th>
            <th>Hosts file</th>
            <th>Last error</th>
            <th>Reported</th>
          </tr>
        </thead>
        <tbody>
          {data.items.map(a => {
            const h = a.health
            return (
              <tr key={a.agent_id}>
                <td>{a.hostname}{!a.online && <span className="ml-1 cv-muted">(offline)</span>}</td>
                {superadmin && <td>{a.group_id}</td>}
                {h ? (
                  <>
                    <td>{h.enabled ? 'Enabled' : 'Off'}</td>
                    <td>{h.entries.toLocaleString()}</td>
                    <td className="font-mono">
                      {h.ca_installed ? `Installed ${h.ca_fingerprint.slice(0, 12)}` : 'Not installed'}</td>
                    <td className={`px-3 py-2 text-xs ${h.page_server.startsWith('page_unavailable') ? 'text-red-500' : ''}`}>
                      {h.page_server || '—'}</td>
                    <td className={`px-3 py-2 text-xs ${h.hosts_tampered ? 'text-red-500' : ''}`}>
                      {h.hosts_tampered ? 'Tampered' : 'OK'}</td>
                    <td className="cv-muted break-all">{h.last_error || '—'}</td>
                  </>
                ) : (
                  <td colSpan={6} className="cv-muted">No health reported yet</td>
                )}
                <td className="cv-muted">
                  {a.health_at ? new Date(a.health_at).toLocaleString() : '—'}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export default function WebProtectionPage() {
  const user = useAuthStore(s => s.user)
  const superadmin = user?.role === 'superadmin'
  const initial = superadmin ? 'default' : user?.group_id ?? 'default'
  const [group, setGroup] = useState(initial)
  const [draft, setDraft] = useState(initial)
  const applyGroup = () => { const g = draft.trim(); setDraft(g); setGroup(g) }
  const [tab, setTab] = useState<Tab>('blocklist')
  const noGroup = <p className="text-sm cv-muted">Enter a group to manage its policy and block page.</p>
  return (
    <CanvasPage>
      <CanvasHeader title="Web protection" sub="Block domains on your endpoints and choose the page users see."
        actions={superadmin && (
          <form className="cv-row" onSubmit={e => { e.preventDefault(); applyGroup() }}>
            <label className="cv-row" style={{ gap: 6, fontSize: 12, color: '#8A94A6' }}>
              Group <input value={draft} onChange={e => setDraft(e.target.value)} onBlur={applyGroup} className="cv-input" style={{ width: 160 }} />
            </label>
          </form>
        )} />
      <div className="cv-body space-y-4">
      <div className="cv-seg self-start flex-wrap">
        {([['blocklist', 'Blocklist'], ['allowlist', 'Allowlist'], ['page', 'Block page'], ['feeds', 'Feeds'], ['agents', 'Agents']] as const).map(([key, label]) => (
          <button key={key} aria-pressed={tab === key} onClick={() => setTab(key)}
            className="capitalize">
            {label}
          </button>
        ))}
      </div>
      {tab === 'blocklist' && <Blocklist group={group} superadmin={superadmin} />}
      {tab === 'allowlist' && <Allowlist group={group} superadmin={superadmin} />}
      {tab === 'feeds' && <FeedsTab />}
      {tab === 'agents' && <AgentsTab superadmin={superadmin} />}
      {tab === 'page' && (group ? <BlockPageEditor key={group} group={group} /> : noGroup)}
      </div>
    </CanvasPage>
  )
}
