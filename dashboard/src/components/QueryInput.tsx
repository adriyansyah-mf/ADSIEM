import { useEffect, useMemo, useRef, useState, type InputHTMLAttributes } from 'react'
import { tokenizeQuery } from '@/lib/queryHighlight'

type Props = Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange'> & {
  value: string
  onChange: (value: string) => void
  /** Completions for the token under the cursor; each result replaces that whole token. */
  suggest?: (token: string) => Promise<string[]>
}

/** The token being typed: text after the last space or '(' before the cursor. */
export function currentToken(value: string, cursor: number): { start: number; token: string } {
  const before = value.slice(0, cursor)
  const start = Math.max(before.lastIndexOf(' '), before.lastIndexOf('(')) + 1
  return { start, token: before.slice(start) }
}

/**
 * A plain text input with the query's syntax colours drawn behind it: the
 * input's own text is transparent (the caret and selection stay), and a
 * layer with the same font shows field, operator and value colours. Typing,
 * paste, undo and screen readers all use the real input.
 */
export default function QueryInput({ value, onChange, suggest, className, ...rest }: Props) {
  const layer = useRef<HTMLDivElement>(null)
  const input = useRef<HTMLInputElement>(null)
  const tokens = useMemo(() => tokenizeQuery(value), [value])
  const [items, setItems] = useState<string[]>([])
  const [active, setActive] = useState(0)
  const [open, setOpen] = useState(false)
  const request = useRef(0)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const pendingCursor = useRef<number | null>(null)
  const listId = `${rest.id ?? 'qinput'}-suggestions`
  const sync = (el: HTMLInputElement) => { if (layer.current) layer.current.scrollLeft = el.scrollLeft }

  useEffect(() => () => clearTimeout(timer.current), [])
  // Put the caret back after an accepted suggestion once the new value is rendered.
  useEffect(() => {
    if (pendingCursor.current !== null && input.current) {
      input.current.setSelectionRange(pendingCursor.current, pendingCursor.current)
      pendingCursor.current = null
    }
  }, [value])

  const close = () => { request.current++; clearTimeout(timer.current); setOpen(false); setItems([]) }

  const lookup = (text: string, cursor: number) => {
    if (!suggest) return
    clearTimeout(timer.current)
    const { token } = currentToken(text, cursor)
    const id = ++request.current
    if (!token) { setOpen(false); setItems([]); return }
    timer.current = setTimeout(() => {
      suggest(token).then(found => {
        if (id !== request.current) return
        // A lone suggestion identical to what is typed adds nothing.
        const next = found.filter(item => item !== token)
        setItems(next); setActive(0); setOpen(next.length > 0)
      }).catch(() => { if (id === request.current) close() })
    }, 150)
  }

  const accept = (item: string) => {
    const el = input.current
    const cursor = el?.selectionStart ?? value.length
    const { start } = currentToken(value, cursor)
    const next = value.slice(0, start) + item + value.slice(cursor)
    pendingCursor.current = start + item.length
    onChange(next)
    close()
  }

  const showing = open && items.length > 0

  return (
    <div className={`cv-qinput ${className ?? ''}`}>
      <div ref={layer} className="cv-qinput__layer" aria-hidden="true">
        {tokens.map((t, i) => t.kind === 'space' || t.kind === 'text'
          ? t.text
          : <span key={i} className={`cv-q-${t.kind}`}>{t.text}</span>)}
        {' '}
      </div>
      <input {...rest} ref={input} value={value} className="cv-qinput__field"
        {...(suggest ? {
          role: 'combobox', 'aria-autocomplete': 'list' as const, 'aria-expanded': showing,
          'aria-controls': showing ? listId : undefined,
          'aria-activedescendant': showing ? `${listId}-${active}` : undefined,
        } : {})}
        onChange={event => {
          onChange(event.target.value); sync(event.target)
          lookup(event.target.value, event.target.selectionStart ?? event.target.value.length)
        }}
        onKeyDown={event => {
          if (!showing) return
          if (event.key === 'ArrowDown') { event.preventDefault(); setActive(i => (i + 1) % items.length) }
          else if (event.key === 'ArrowUp') { event.preventDefault(); setActive(i => (i - 1 + items.length) % items.length) }
          else if (event.key === 'Enter' || event.key === 'Tab') { event.preventDefault(); accept(items[active]) }
          else if (event.key === 'Escape') { event.preventDefault(); close() }
        }}
        onBlur={event => { close(); rest.onBlur?.(event) }}
        onScroll={event => sync(event.currentTarget)}
        onKeyUp={event => sync(event.currentTarget)}
        onSelect={event => sync(event.currentTarget)} />
      {showing && (
        <ul id={listId} role="listbox" className="cv-qinput__menu">
          {items.map((item, i) => (
            <li key={item} id={`${listId}-${i}`} role="option" aria-selected={i === active}
              className={`cv-qinput__option${i === active ? ' is-active' : ''}`}
              onMouseDown={event => { event.preventDefault(); accept(item) }}>{item}</li>
          ))}
        </ul>
      )}
    </div>
  )
}
