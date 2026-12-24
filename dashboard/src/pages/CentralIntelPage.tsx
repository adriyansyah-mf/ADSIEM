import { useState, type ReactNode } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { CanvasHeader, CanvasPage, Chip, type Tone } from '@/components/canvas/Canvas'
import { QueryState } from '@/components/Workspace'
import { WorkspaceDialog } from '@/components/WorkspaceDialog'
import { ago, categoryLabel } from '@/lib/community'

interface Connection {
  status: 'disconnected' | 'connected' | 'frozen' | 'revoked'
  cip_url: string | null
  installation_id: string | null
  org_id: string | null
  consent_version: number | null
  enrolled_at: string | null
  last_sync_at: string | null
  last_ok_at: string | null
  last_error: string | null
  sharing_stale?: boolean
  community_cursor?: number
  last_upload_ok_at?: string | null
}
interface Consent { version: number; text: string; org_name: string }

const STATUS: Record<Connection['status'], { label: string; tone: Tone }> = {
  connected: { label: 'Terhubung', tone: 'good' },
  frozen: { label: 'Dibekukan', tone: 'bad' },
  revoked: { label: 'Dicabut', tone: 'bad' },
  disconnected: { label: 'Belum terhubung', tone: 'muted' },
}

function errorText(e: unknown): string {
  const d = (e as { response?: { data?: { detail?: unknown; error?: { message?: string } } } })?.response?.data
  if (typeof d?.detail === 'string') return d.detail
  if (d?.error?.message) return d.error.message
  return 'Permintaan gagal. Periksa URL dan token, lalu coba lagi.'
}

const PAGE = 50
type Tab = 'status' | 'sent' | 'received'
interface SentItem { batch_id: string; ioc_type: string; value: string; kind: string; category: string | null; sent_at: string }
interface SentSample {
  sha256: string; state: 'uploaded' | 'known' | 'skipped'; reason: string | null; size: number
  file_type: string; engine: string; label: string | null; sent_at: string
}
interface ReceivedItem {
  ioc_type: string; value: string; state: 'active' | 'withdrawn'; score: number | null; org_count: number | null
  category: string | null; family: string | null; expires_at: string | null; dismissed_reason: string | null
}
const DISMISSED: Record<string, string> = { false_positive: 'False positive', not_relevant: 'Tidak relevan' }

function IocTable<T>({ path, columns, row, empty }: {
  readonly path: string
  readonly columns: readonly string[]
  readonly row: (item: T) => { key: string; cells: ReactNode[] }
  readonly empty: string
}) {
  const [offset, setOffset] = useState(0)
  const { data, isLoading, isError } = useQuery({
    queryKey: ['central-intel', path, offset],
    queryFn: async () => (await api.get<{ total: number; items: T[] }>(path, { params: { limit: PAGE, offset } })).data,
    placeholderData: keepPreviousData,
  })
  if (isLoading) return <QueryState kind="loading" title="Memuat…" />
  if (isError || !data) return <QueryState kind="error" title="Daftar tidak dapat dimuat" />
  return (
    <div className="cv-stack" style={{ gap: 8 }}>
      <div className="cv-tablewrap">
        <table className="cv-table">
          <thead><tr>{columns.map(c => <th key={c}>{c}</th>)}</tr></thead>
          <tbody>
            {data.items.length === 0 && <tr><td colSpan={columns.length} className="cv-muted" style={{ textAlign: 'center' }}>{empty}</td></tr>}
            {data.items.map(item => {
              const r = row(item)
              return <tr key={r.key}>{r.cells.map((c, i) => <td key={columns[i]}>{c}</td>)}</tr>
            })}
          </tbody>
        </table>
      </div>
      {data.total > PAGE && (
        <div className="cv-row cv-small">
          <button className="cv-btn cv-btn--sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Sebelumnya</button>
          <span>{offset + 1}-{Math.min(offset + PAGE, data.total)} dari {data.total}</span>
          <button className="cv-btn cv-btn--sm" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Berikutnya</button>
        </div>
      )}
    </div>
  )
}

function sampleStatus(i: SentSample): string {
  if (i.state === 'uploaded') return 'Terunggah'
  if (i.state === 'known') return 'Sudah ada di pusat'
  return i.reason ? `Dilewati (${i.reason})` : 'Dilewati'
}

function sizeText(n: number): string {
  if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MiB`
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${n} B`
}

function SentTab() {
  return (
    <div className="cv-stack" style={{ gap: 16 }}>
      <IocTable<SentItem> path="/api/central-intel/sent" empty="Belum ada IOC yang dikirim."
        columns={['Tipe', 'Nilai', 'Jenis', 'Kategori', 'Batch', 'Waktu']}
        row={i => ({ key: `${i.batch_id}${i.ioc_type}${i.value}`, cells: [
          i.ioc_type, <span className="cv-mono">{i.value}</span>, i.kind, i.category ?? '—',
          <span className="cv-mono" title={i.batch_id}>{i.batch_id.slice(0, 8)}…</span>, ago(i.sent_at)] })} />
      <h3 className="cv-eyebrow">Sampel</h3>
      <IocTable<SentSample> path="/api/central-intel/sent-samples" empty="Belum ada sampel yang dikirim."
        columns={['SHA-256', 'Tipe', 'Ukuran', 'Engine', 'Family', 'Status', 'Waktu']}
        row={i => ({ key: i.sha256, cells: [
          <span className="cv-mono" title={i.sha256}>{i.sha256.slice(0, 8)}…</span>, i.file_type || '—',
          sizeText(i.size), i.engine || '—', i.label || '—', sampleStatus(i), ago(i.sent_at)] })} />
    </div>
  )
}

function ReceivedTab() {
  return (
    <IocTable<ReceivedItem> path="/api/central-intel/received" empty="Belum ada IOC komunitas yang diterima."
      columns={['Tipe', 'Nilai', 'Status', 'Skor', 'Org', 'Kategori/Family', 'Kedaluwarsa', 'Diabaikan']}
      row={i => ({ key: `${i.ioc_type}${i.value}`, cells: [
        i.ioc_type, <span className="cv-mono">{i.value}</span>, i.state === 'active' ? 'Aktif' : 'Ditarik',
        i.score ?? '—', i.org_count ?? '—', categoryLabel(i.category) || i.family || '—',
        i.expires_at ? new Date(i.expires_at).toLocaleDateString() : '—',
        i.dismissed_reason ? (DISMISSED[i.dismissed_reason] ?? i.dismissed_reason) : '—'] })} />
  )
}

/** Short form of an identifier; the full value is in the tooltip. */
function Id({ value }: { value: string | null }) {
  return value ? <span title={value} style={{ fontFamily: 'Share Tech Mono, monospace' }}>{value.slice(0, 4)}…</span> : <>—</>
}

function EnrollForm({ initialUrl, onDone, onCancel }: {
  readonly initialUrl: string
  readonly onDone: () => void
  readonly onCancel?: () => void
}) {
  const [url, setUrl] = useState(initialUrl)
  const [token, setToken] = useState('')
  const [agreed, setAgreed] = useState(false)
  const [consent, setConsent] = useState<Consent | null>(null)
  const qc = useQueryClient()
  const preview = useMutation({
    mutationFn: async () => (await api.post<Consent>('/api/central-intel/consent', { cip_url: url.trim(), token: token.trim() })).data,
    onSuccess: setConsent,
  })
  const connect = useMutation({
    mutationFn: async (version: number) => (await api.post<Connection>('/api/central-intel/connect',
      { cip_url: url.trim(), token: token.trim(), consent_version: version, accept: true })).data,
    onSuccess: data => { qc.setQueryData(['central-intel'], data); onDone() },
  })
  const error = preview.isError ? preview.error : connect.isError ? connect.error : null

  return (
    <div className="cv-card cv-stack" style={{ padding: 16, gap: 12, maxWidth: 640 }}>
      {!consent ? (
        <form className="cv-stack" style={{ gap: 12 }} onSubmit={e => { e.preventDefault(); preview.mutate() }}>
          <label className="cv-stack" style={{ gap: 4 }}>
            <span className="cv-eyebrow">URL Central Intel</span>
            <input className="ui-input" type="url" required placeholder="https://cip.example.com" value={url}
              onChange={e => setUrl(e.target.value)} />
          </label>
          <label className="cv-stack" style={{ gap: 4 }}>
            <span className="cv-eyebrow">Token enrollment</span>
            <input className="ui-input" type="password" required autoComplete="off" value={token}
              onChange={e => setToken(e.target.value)} />
          </label>
          <div className="control-cluster">
            <button type="submit" className="ui-button ui-button--primary" disabled={preview.isPending || !url.trim() || !token.trim()}>
              {preview.isPending ? 'Memeriksa…' : 'Lanjut'}
            </button>
            {onCancel && <button type="button" className="ui-button" onClick={onCancel}>Batal</button>}
          </div>
        </form>
      ) : (
        <div className="cv-stack" style={{ gap: 12 }}>
          <div><span className="cv-eyebrow">Organisasi</span><div><strong>{consent.org_name}</strong></div></div>
          <div>
            <span className="cv-eyebrow">Persetujuan (versi {consent.version})</span>
            <p style={{ whiteSpace: 'pre-wrap', margin: '4px 0 0' }}>{consent.text}</p>
          </div>
          <label className="control-cluster">
            <input type="checkbox" checked={agreed} onChange={e => setAgreed(e.target.checked)} />
            <span>Saya setuju</span>
          </label>
          <div className="control-cluster">
            <button type="button" className="ui-button ui-button--primary" disabled={!agreed || connect.isPending}
              onClick={() => connect.mutate(consent.version)}>{connect.isPending ? 'Menghubungkan…' : 'Hubungkan'}</button>
            <button type="button" className="ui-button" disabled={connect.isPending}
              onClick={() => { setConsent(null); setAgreed(false); connect.reset() }}>Kembali</button>
          </div>
        </div>
      )}
      {error && <p role="alert" style={{ color: '#ff5c5c', margin: 0 }}>{errorText(error)}</p>}
    </div>
  )
}

interface ContentSummary {
  channel?: string; package_version?: string | null; staged?: boolean
  applied?: number; skipped?: number; conflicts?: number; flagged?: number; failed?: number
  failed_items?: { kind: string | null; name: string | null; reason: string }[]
  error?: string | null
}
interface ContentState {
  mode: 'auto' | 'staged'
  channel: 'stable' | 'testing'
  last_run_at: string | null
  last_package_version: string | null
  last_error: string | null
  last_summary: ContentSummary | null
  staged_version: string | null
  staged_at: string | null
  installed_versions: Record<string, string>
}
const CHANNELS: Record<ContentState['channel'], string> = { stable: 'Stable', testing: 'Testing' }
const MODES: Record<ContentState['mode'], string> = { auto: 'Otomatis', staged: 'Ditahan untuk persetujuan' }

function ContentSection({ connection }: { readonly connection: Connection }) {
  const qc = useQueryClient()
  const [confirming, setConfirming] = useState<string | null>(null) // staged version captured when the dialog opened
  const [notice, setNotice] = useState<string | null>(null)
  const { data, isLoading, isError } = useQuery({
    queryKey: ['central-intel', 'content'],
    queryFn: async () => (await api.get<ContentState>('/api/central-intel/content')).data,
    refetchInterval: 30_000,
  })
  const save = useMutation({
    mutationFn: async (patch: Partial<Pick<ContentState, 'mode' | 'channel'>>) =>
      (await api.put<ContentState>('/api/central-intel/content', patch)).data,
    onSuccess: row => { qc.setQueryData(['central-intel', 'content'], row); setNotice('Pengaturan konten disimpan.') },
    onError: e => setNotice(errorText(e)),
  })
  const apply = useMutation({
    mutationFn: () => api.post('/api/central-intel/content/apply'),
    onSuccess: () => {
      setConfirming(null)
      setNotice('Penerapan paket dijadwalkan. Hasilnya muncul dalam beberapa detik.')
      qc.invalidateQueries({ queryKey: ['central-intel', 'content'] })
    },
    onError: e => { setConfirming(null); setNotice(errorText(e)) },
  })
  if (isLoading) return <QueryState kind="loading" title="Memuat status konten…" />
  if (isError || !data) return <QueryState kind="error" title="Status konten tidak dapat dimuat" />
  const failed = data.last_summary?.failed_items ?? []
  const changed = confirming !== null && confirming !== data.staged_version
  const installed = Object.entries(data.installed_versions ?? {})

  return (
    <section className="cv-card cv-stack" style={{ padding: 16, gap: 12, maxWidth: 760 }} aria-label="Konten Central Intel">
      <h3 className="cv-eyebrow">Konten (rules, decoder, YARA)</h3>
      <dl style={{ display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '6px 16px', margin: 0 }}>
        <dt className="cv-eyebrow">Paket terpasang</dt>
        <dd style={{ margin: 0 }}>
          {installed.length === 0 ? 'Belum ada paket terpasang' : installed.map(([channel, version]) => (
            <div key={channel}><strong>{CHANNELS[channel as ContentState['channel']] ?? channel}</strong>: <span className="cv-mono">{version}</span></div>
          ))}
        </dd>
        <dt className="cv-eyebrow">Sinkronisasi konten terakhir</dt>
        <dd style={{ margin: 0 }}>{ago(data.last_run_at)}</dd>
        <dt className="cv-eyebrow">Sync daftar komunitas</dt>
        <dd style={{ margin: 0 }}>{connection.sharing_stale ? 'Tertunda (sharing_stale)' : 'Normal'}</dd>
        <dt className="cv-eyebrow">Error konten</dt>
        <dd style={{ margin: 0 }}>{data.last_error ?? '—'}</dd>
      </dl>
      {failed.length > 0 && (
        <div className="cv-tablewrap" aria-label="Objek gagal">
          <table className="cv-table">
            <thead><tr><th>Jenis</th><th>Nama</th><th>Alasan</th></tr></thead>
            <tbody>
              {failed.map((f, i) => (
                <tr key={`${f.kind}${f.name}${i}`}><td>{f.kind ?? '—'}</td><td>{f.name ?? '—'}</td><td>{f.reason}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="control-cluster">
        <label className="cv-stack" style={{ gap: 4 }}>
          <span className="cv-eyebrow">Channel</span>
          <select className="ui-input" value={data.channel} disabled={save.isPending}
            onChange={e => { setNotice(null); save.mutate({ channel: e.target.value as ContentState['channel'] }) }}>
            {Object.entries(CHANNELS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select>
        </label>
        <label className="cv-stack" style={{ gap: 4 }}>
          <span className="cv-eyebrow">Mode</span>
          <select className="ui-input" value={data.mode} disabled={save.isPending}
            onChange={e => { setNotice(null); save.mutate({ mode: e.target.value as ContentState['mode'] }) }}>
            {Object.entries(MODES).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select>
        </label>
      </div>
      {data.staged_version && (
        <div role="status" style={{ border: '1px solid rgba(234,179,8,0.5)', background: 'rgba(234,179,8,0.1)', padding: 12, borderRadius: 6 }}>
          Paket <span className="cv-mono">{data.staged_version}</span> menunggu persetujuan ({ago(data.staged_at)}).
          <div style={{ marginTop: 8 }}>
            <button className="ui-button ui-button--primary" onClick={() => { setNotice(null); setConfirming(data.staged_version) }}>Terapkan paket</button>
          </div>
        </div>
      )}
      {notice && <p role="status" style={{ margin: 0 }}>{notice}</p>}
      {confirming !== null && (
        <WorkspaceDialog title="Terapkan paket konten?" busy={apply.isPending} onClose={() => setConfirming(null)}>
          <p>Paket {confirming} akan menambah atau memperbarui rules, decoder, dan aturan YARA di ADSIEM. Objek yang Anda ubah sendiri tidak ditimpa.</p>
          {changed && <p role="alert">Paket yang ditahan berubah ({data.staged_version ?? 'tidak ada'}). Tutup dialog ini dan periksa lagi sebelum menerapkan.</p>}
          <div className="control-cluster justify-end">
            <button className="ui-button" disabled={apply.isPending} onClick={() => setConfirming(null)}>Batal</button>
            <button className="ui-button ui-button--primary" disabled={apply.isPending || changed} onClick={() => apply.mutate()}>Terapkan</button>
          </div>
        </WorkspaceDialog>
      )}
    </section>
  )
}

export default function CentralIntelPage() {
  const qc = useQueryClient()
  const { data, isLoading, isError } = useQuery({
    queryKey: ['central-intel'],
    queryFn: async () => (await api.get<Connection>('/api/central-intel')).data,
    refetchInterval: 30_000,
  })
  const [tab, setTab] = useState<Tab>('status')
  const [enrolling, setEnrolling] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const sync = useMutation({
    mutationFn: () => api.post('/api/central-intel/sync'),
    onSuccess: () => { setNotice('Sync dijadwalkan. Status akan diperbarui dalam beberapa detik.'); qc.invalidateQueries({ queryKey: ['central-intel'] }) },
    onError: e => setNotice(errorText(e)),
  })
  const disconnect = useMutation({
    mutationFn: async () => (await api.delete<Connection>('/api/central-intel')).data,
    onSuccess: row => { qc.setQueryData(['central-intel'], row); setConfirming(false); setEnrolling(false); setNotice(null) },
  })

  const status = data ? STATUS[data.status] : null
  const broken = data?.status === 'frozen' || data?.status === 'revoked'
  const connected = !!data && data.status !== 'disconnected'

  return (
    <CanvasPage>
      <CanvasHeader title="Central Intel" crumb={<>Admin &amp; settings / Central Intel</>} tabs={[]}
        sub="Hubungkan ADSIEM ke Central Intel Platform. ADSIEM tetap berjalan penuh tanpa koneksi ini."
        actions={status && <Chip tone={status.tone}>{status.label}</Chip>} />
      {isLoading && <QueryState kind="loading" title="Memuat status Central Intel…" />}
      {isError && <QueryState kind="error" title="Status Central Intel tidak dapat dimuat" description="Hanya superadmin yang dapat membuka halaman ini." />}
      {/* the tabs stay after a disconnect or revoke: §10 lets an admin audit everything that ever left or arrived */}
      {data && (
        <div className="cv-seg self-start" style={{ marginBottom: 12 }}>
          {([['status', 'Status'], ['sent', 'Dikirim'], ['received', 'Diterima']] as const).map(([key, label]) => (
            <button key={key} aria-pressed={tab === key} onClick={() => setTab(key)}>{label}</button>
          ))}
        </div>
      )}
      {data && connected && data.sharing_stale && (
        <div role="alert" style={{ border: '1px solid rgba(234,179,8,0.5)', background: 'rgba(234,179,8,0.1)', padding: 12, borderRadius: 6, marginBottom: 12 }}>
          Daftar komunitas dihentikan: belum ada unggahan IOC yang berhasil dalam 7 hari. Rules dan update tetap berjalan.
        </div>
      )}
      {data && !connected && tab === 'status' && <EnrollForm initialUrl="" onDone={() => setNotice(null)} />}
      {data && tab === 'sent' && <SentTab />}
      {data && tab === 'received' && <ReceivedTab />}
      {data && connected && tab === 'status' && (
        <section className="cv-card cv-stack" style={{ padding: 16, gap: 12, maxWidth: 760 }} aria-label="Koneksi Central Intel">
          {broken && (
            <div role="alert" style={{ border: '1px solid rgba(239,68,68,0.5)', background: 'rgba(239,68,68,0.1)', color: '#f87171', padding: 12, borderRadius: 6 }}>
              <strong>{data.status === 'frozen' ? 'Instalasi dibekukan.' : 'Instalasi dicabut.'}</strong>{' '}
              {data.last_error ?? 'Tidak ada detail error.'}
              <div style={{ marginTop: 8 }}>
                <button className="ui-button" onClick={() => setEnrolling(true)}>Enroll ulang</button>
              </div>
            </div>
          )}
          <dl style={{ display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '6px 16px', margin: 0 }}>
            <dt className="cv-eyebrow">URL</dt><dd style={{ margin: 0 }}>{data.cip_url}</dd>
            <dt className="cv-eyebrow">Organisasi</dt><dd style={{ margin: 0 }}><Id value={data.org_id} /></dd>
            <dt className="cv-eyebrow">Instalasi</dt><dd style={{ margin: 0 }}><Id value={data.installation_id} /></dd>
            <dt className="cv-eyebrow">Persetujuan</dt><dd style={{ margin: 0 }}>{data.consent_version ? `v${data.consent_version}` : '—'}</dd>
            <dt className="cv-eyebrow">Sync terakhir</dt>
            <dd style={{ margin: 0 }}>{ago(data.last_sync_at)} (berhasil {ago(data.last_ok_at)})</dd>
            <dt className="cv-eyebrow">Error terakhir</dt>
            <dd style={{ margin: 0 }}>{data.last_error ?? '—'}</dd>
          </dl>
          <div className="control-cluster">
            <button className="ui-button" disabled={sync.isPending} onClick={() => { setNotice(null); sync.mutate() }}>Sync now</button>
            <button className="ui-button" onClick={() => setEnrolling(true)}>Enroll ulang</button>
            <button className="ui-button" style={{ color: '#f87171' }} onClick={() => setConfirming(true)}>Putuskan</button>
          </div>
          {notice && <p role="status" style={{ margin: 0 }}>{notice}</p>}
        </section>
      )}
      {data && connected && tab === 'status' && <ContentSection connection={data} />}
      {data && connected && enrolling && (
        <WorkspaceDialog title="Enroll ulang" description="Masukkan token enrollment baru dari Central Intel." onClose={() => setEnrolling(false)}>
          <EnrollForm initialUrl={data.cip_url ?? ''} onDone={() => { setEnrolling(false); setNotice(null) }} onCancel={() => setEnrolling(false)} />
        </WorkspaceDialog>
      )}
      {confirming && (
        <WorkspaceDialog title="Putuskan dari Central Intel?" busy={disconnect.isPending} onClose={() => setConfirming(false)}>
          <p>Identitas instalasi ini akan dihapus dari ADSIEM. Untuk terhubung lagi, Anda perlu token enrollment baru.</p>
          {disconnect.isError && <p role="alert" className="text-destructive">{errorText(disconnect.error)}</p>}
          <div className="control-cluster justify-end">
            <button className="ui-button" disabled={disconnect.isPending} onClick={() => setConfirming(false)}>Batal</button>
            <button className="ui-button ui-button--primary" disabled={disconnect.isPending} onClick={() => disconnect.mutate()}>Putuskan</button>
          </div>
        </WorkspaceDialog>
      )}
    </CanvasPage>
  )
}
