import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Loader2, RefreshCw, RotateCw } from 'lucide-react'
import { CanvasHeader, CanvasPage, Chip, Empty, type Tone } from '@/components/canvas/Canvas'
import { api } from '@/api/client'

// Postgres, Redis, Elasticsearch, worker replicas and the log queue in one place
// (server-api/app/api/routes/platform_health.py). The restart button asks every worker
// replica to exit and Docker starts it again (worker/worker/control.py).

type Status = 'ok' | 'warn' | 'error'

interface Component {
  id: string
  name: string
  status: Status
  detail: string
  metrics: Record<string, unknown>
}

interface Health {
  status: Status
  checked_at: number
  components: Component[]
}

const TONE: Record<Status, Tone> = { ok: 'good', warn: 'warn', error: 'bad' }
const LABEL: Record<Status, string> = { ok: 'Healthy', warn: 'Needs attention', error: 'Down' }

function uptime(seconds: number): string {
  if (seconds < 90) return `${seconds}s`
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h`
  return `${Math.round(seconds / 86400)} d`
}

function Metrics({ item }: { readonly item: Component }) {
  const replicas = item.metrics.replicas as { hostname: string; uptime_seconds: number }[] | undefined
  if (replicas?.length) {
    return (
      <ul className="mt-2 space-y-1 text-xs cv-muted">
        {replicas.map(r => <li key={r.hostname} className="font-mono">{r.hostname} · up {uptime(r.uptime_seconds)}</li>)}
      </ul>
    )
  }
  const shown = Object.entries(item.metrics).filter(([, v]) => v !== null && v !== undefined && !Array.isArray(v))
  if (!shown.length) return null
  return (
    <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
      {shown.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="cv-muted">{k.replace(/_/g, ' ')}</dt>
          <dd className="font-mono">{k === 'memory' ? `${Math.round(Number(v) * 100)}%` : String(v)}</dd>
        </div>
      ))}
    </dl>
  )
}

export default function PlatformHealthPage() {
  const [restartNote, setRestartNote] = useState<string>('')
  const health = useQuery<Health>({
    queryKey: ['platform-health'],
    queryFn: () => api.get('/api/platform/health').then(r => r.data),
    refetchInterval: 15_000,
  })
  const restart = useMutation({
    mutationFn: () => api.post('/api/platform/restart-worker').then(r => r.data as { workers: number }),
    onSuccess: data => {
      setRestartNote(`Restart requested for ${data.workers} worker${data.workers === 1 ? '' : 's'}. Logs wait in the queue meanwhile; they report in again within a minute.`)
      window.setTimeout(() => void health.refetch(), 20_000)
    },
    onError: (err: unknown) => {
      const detail = (err as { response?: { data?: { detail?: string } } }).response?.data?.detail
      setRestartNote(detail ?? 'The restart request failed.')
    },
  })

  const data = health.data
  return (
    <CanvasPage>
      <CanvasHeader title="Platform health" crumb="Platform health"
        sub="Is the platform itself working: database, queue, search and the workers that process logs."
        actions={<>
          <button type="button" className="cv-btn" onClick={() => void health.refetch()} disabled={health.isFetching}>
            {health.isFetching ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />} Refresh
          </button>
          <button type="button" className="cv-btn" disabled={restart.isPending}
            title="Every worker replica exits and Docker starts it again. Logs wait in the Redis queue."
            onClick={() => { if (window.confirm('Restart all workers? Log processing pauses for about a minute; queued logs are kept.')) restart.mutate() }}>
            {restart.isPending ? <Loader2 size={14} className="animate-spin" /> : <RotateCw size={14} />} Restart workers
          </button>
        </>} />
      <div className="cv-body space-y-4">
        {restartNote && <p role="status" className="text-sm">{restartNote}</p>}
        {health.isError && <Empty>Could not load platform health. The API itself may be down.</Empty>}
        {!data && !health.isError && <Empty>Checking…</Empty>}
        {data && (
          <>
            <p className="flex items-center gap-2 text-sm">
              <Chip tone={TONE[data.status]}>{LABEL[data.status]}</Chip>
              <span className="cv-muted">checked {new Date(data.checked_at * 1000).toLocaleTimeString()} · refreshes every 15 s</span>
            </p>
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {data.components.map(item => (
                <section key={item.id} className={`cv-card p-3${item.status === 'ok' ? '' : item.status === 'warn' ? ' cv-card--warn' : ' cv-card--bad'}`} aria-label={item.name}>
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="text-sm font-semibold">{item.name}</h2>
                    <Chip tone={TONE[item.status]}>{LABEL[item.status]}</Chip>
                  </div>
                  <p className="mt-1 text-sm">{item.detail}</p>
                  <Metrics item={item} />
                </section>
              ))}
            </div>
          </>
        )}
      </div>
    </CanvasPage>
  )
}
