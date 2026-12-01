import { CanvasModal } from '@/components/canvas/Modal'
import { useEffect, useRef, type ReactNode } from 'react'
import { EditorState } from '@codemirror/state'
import { EditorView, basicSetup } from 'codemirror'
import { yaml } from '@codemirror/lang-yaml'
import { canvasCodeTheme } from '@/lib/codeTheme'

interface Props {
  title: string
  value: string
  onChange: (v: string) => void
  onSave: () => void
  onClose: () => void
  extraAction?: { label: string; onClick: () => void }
  footer?: ReactNode
}

export default function YamlEditor({ title, value, onChange, onSave, onClose, extraAction, footer }: Props) {
  const editorRef = useRef<HTMLDivElement>(null)
  const viewRef = useRef<EditorView | null>(null)

  useEffect(() => {
    if (!editorRef.current) return
    const state = EditorState.create({
      doc: value,
      extensions: [
        basicSetup,
        yaml(),
        canvasCodeTheme,
        EditorView.updateListener.of((u) => {
          if (u.docChanged) onChange(u.state.doc.toString())
        }),
      ],
    })
    const view = new EditorView({ state, parent: editorRef.current })
    viewRef.current = view
    return () => view.destroy()
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <CanvasModal title={title} onClose={onClose} width={672} flush footer={<>
        {extraAction && <button type="button" onClick={extraAction.onClick} className="cv-btn" style={{ marginRight: 'auto' }}>{extraAction.label}</button>}
        <button type="button" onClick={onClose} className="cv-btn">Cancel</button>
        <button type="button" onClick={onSave} className="cv-btn cv-btn--primary">Save</button>
      </>}>
      <div ref={editorRef} className="h-96 overflow-auto text-sm" />
      {footer}
    </CanvasModal>
  )
}
