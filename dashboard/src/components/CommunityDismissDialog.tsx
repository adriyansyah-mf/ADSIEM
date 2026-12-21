import { useState } from 'react'
import { WorkspaceDialog } from '@/components/WorkspaceDialog'
import type { DismissReason } from '@/lib/community'

/** Asks why a community entry is removed. Only a false positive is sent to Central Intel. */
export function CommunityDismissDialog({ busy = false, error, onConfirm, onClose }: {
  readonly busy?: boolean
  readonly error?: string | null
  readonly onConfirm: (reason: DismissReason) => void
  readonly onClose: () => void
}) {
  const [reason, setReason] = useState<DismissReason | null>(null)
  return (
    <WorkspaceDialog title="Hapus entri komunitas" busy={busy} onClose={onClose}>
      <div className="cv-stack" style={{ gap: 12 }}>
        <label className="control-cluster">
          <input type="radio" name="dismiss-reason" checked={reason === 'false_positive'}
            onChange={() => setReason('false_positive')} />
          <span>False positive</span>
        </label>
        <label className="control-cluster">
          <input type="radio" name="dismiss-reason" checked={reason === 'not_relevant'}
            onChange={() => setReason('not_relevant')} />
          <span>Tidak relevan untuk kami</span>
        </label>
        <p className="cv-muted cv-small" style={{ margin: 0 }}>Hanya false positive yang dikirim ke Central Intel.</p>
        {error && <p role="alert" className="text-destructive" style={{ margin: 0 }}>{error}</p>}
        <div className="control-cluster justify-end">
          <button className="ui-button" disabled={busy} onClick={onClose}>Batal</button>
          <button className="ui-button ui-button--primary" disabled={!reason || busy}
            onClick={() => reason && onConfirm(reason)}>Hapus</button>
        </div>
      </div>
    </WorkspaceDialog>
  )
}
