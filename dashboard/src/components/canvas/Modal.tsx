import { useEffect, useId, useRef, type ReactNode } from 'react'
import { X } from 'lucide-react'

/**
 * Dialog drawn on the canvas (styles/canvas.css .cv-modal*): title bar, scrolling body, optional footer.
 * A native modal <dialog>, like WorkspaceDialog, so focus stays inside and Escape closes it.
 */
export function CanvasModal({ title, onClose, children, footer, width = 640, locked = false, flush = false }: {
  readonly title: ReactNode
  readonly onClose: () => void
  readonly children: ReactNode
  /** Buttons, right-aligned under the body. */
  readonly footer?: ReactNode
  readonly width?: number
  /** While true (work in flight) the backdrop, Escape and the close button do nothing. */
  readonly locked?: boolean
  /** Body without padding, for an editor that fills it. */
  readonly flush?: boolean
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  useEffect(() => {
    const dialog = ref.current
    const previous = document.activeElement
    dialog?.showModal()
    return () => {
      dialog?.close()
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus()
    }
  }, [])

  return (
    <dialog ref={ref} className="cv-modal" style={{ width: `min(${width}px, calc(100% - 32px))` }}
      aria-labelledby={titleId} aria-busy={locked}
      onCancel={e => { e.preventDefault(); if (!locked) onClose() }}
      onClick={e => { if (e.target === e.currentTarget && !locked) onClose() }}>
      <div className="cv-modal__head">
        <h2 id={titleId}>{title}</h2>
        <button type="button" className="cv-modal__close" onClick={onClose} disabled={locked} aria-label="Close dialog">
          <X size={16} />
        </button>
      </div>
      <div className={flush ? 'cv-modal__body cv-modal__body--flush' : 'cv-modal__body'}>{children}</div>
      {footer && <div className="cv-modal__foot">{footer}</div>}
    </dialog>
  )
}
