import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { CanvasHeader, CanvasPage, Chip, type Tone } from '@/components/canvas/Canvas'
import { QueryState } from '@/components/Workspace'
import { WorkspaceDialog } from '@/components/WorkspaceDialog'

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

function ago(iso: string | null): string {
  if (!iso) return 'belum pernah'
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000))
  if (s < 60) return 'baru saja'
  if (s < 3600) return `${Math.floor(s / 60)} menit lalu`
  if (s < 86400) return `${Math.floor(s / 3600)} jam lalu`
  return `${Math.floor(s / 86400)} hari lalu`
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

export default function CentralIntelPage() {
  const qc = useQueryClient()
  const { data, isLoading, isError } = useQuery({
    queryKey: ['central-intel'],
    queryFn: async () => (await api.get<Connection>('/api/central-intel')).data,
    refetchInterval: 30_000,
  })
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
      {data && !connected && <EnrollForm initialUrl="" onDone={() => setNotice(null)} />}
      {data && connected && (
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
