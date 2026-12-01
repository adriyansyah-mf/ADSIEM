import { useState } from 'react'
import { ThumbsUp, ThumbsDown } from 'lucide-react'
import type { AiFeedback } from '@/types'

const VERDICT_OPTIONS = ['escalate', 'create_case', 'monitor', 'false_positive']

// Sits under the AI's verdict (alert detail, case AI tab), separated by a rule; canvas styles (styles/canvas.css).
const SEPARATOR = { marginTop: 8, paddingTop: 10, borderTop: '1px solid #1E222B' } as const

export default function AiFeedbackWidget({
  aiVerdict, feedback, isLoading, onSubmit, isSubmitting,
}: {
  aiVerdict: string | null | undefined
  feedback: AiFeedback[] | undefined
  isLoading: boolean
  onSubmit: (body: { rating: 'correct' | 'incorrect'; correct_verdict?: string; note?: string }) => void
  isSubmitting: boolean
}) {
  const [showIncorrectForm, setShowIncorrectForm] = useState(false)
  const [correctVerdict, setCorrectVerdict] = useState('')
  const [note, setNote] = useState('')

  if (isLoading) return null

  const latest = feedback && feedback.length > 0 ? feedback[0] : null

  if (latest) {
    return (
      <div className="cv-row cv-small cv-muted" style={SEPARATOR}>
        {latest.rating === 'correct' ? (
          <><span className="cv-chip cv-chip--good"><ThumbsUp size={11} /> Correct</span> Marked correct by an analyst</>
        ) : (
          <>
            <span className="cv-chip cv-chip--bad"><ThumbsDown size={11} /> Incorrect</span>
            <span>
              Marked incorrect
              {latest.correct_verdict ? ` — should have been "${latest.correct_verdict}"` : ''}
              {latest.note ? `: ${latest.note}` : ''}
            </span>
          </>
        )}
      </div>
    )
  }

  return (
    <div className="cv-stack" style={{ ...SEPARATOR, gap: 8 }}>
      <span className="cv-small cv-dim">Was this AI verdict{aiVerdict ? ` ("${aiVerdict}")` : ''} correct?</span>
      <div className="cv-row">
        <button type="button" onClick={() => onSubmit({ rating: 'correct' })} disabled={isSubmitting} className="cv-btn cv-btn--sm">
          <ThumbsUp size={12} /> Correct
        </button>
        <button type="button" onClick={() => setShowIncorrectForm(s => !s)} disabled={isSubmitting}
          aria-expanded={showIncorrectForm} className="cv-btn cv-btn--sm cv-btn--danger">
          <ThumbsDown size={12} /> Incorrect
        </button>
      </div>
      {showIncorrectForm && (
        <form className="cv-row" onSubmit={e => {
          e.preventDefault()
          onSubmit({ rating: 'incorrect', correct_verdict: correctVerdict || undefined, note: note || undefined })
          setShowIncorrectForm(false)
        }}>
          <select value={correctVerdict} onChange={e => setCorrectVerdict(e.target.value)} aria-label="Correct verdict" className="cv-select">
            <option value="">Correct verdict (optional)</option>
            {VERDICT_OPTIONS.map(v => <option key={v} value={v}>{v.replace(/_/g, ' ')}</option>)}
          </select>
          <input value={note} onChange={e => setNote(e.target.value)} placeholder="Why? (optional)" aria-label="Why the verdict is wrong"
            className="cv-input" style={{ flex: '1 1 140px' }} />
          <button type="submit" disabled={isSubmitting} className="cv-btn cv-btn--primary">Submit</button>
        </form>
      )}
    </div>
  )
}
