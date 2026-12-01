import { useMemo, type CSSProperties, type ReactNode } from 'react'

// Pretty-printed JSON with token colours (styles/canvas.css .jh-*). No editor, no dependency:
// one regex over JSON.stringify output, so it stays cheap on large alert documents.
const TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false)\b|\b(null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|([{}[\],])/g

function highlight(text: string): ReactNode[] {
  const out: ReactNode[] = []
  let last = 0
  let i = 0
  for (const m of text.matchAll(TOKEN)) {
    const at = m.index ?? 0
    if (at > last) out.push(text.slice(last, at))
    const [whole, str, colon, bool, nul, num, punct] = m
    if (str !== undefined) {
      out.push(<span key={i++} className={colon ? 'jh-key' : 'jh-str'}>{str}</span>)
      if (colon) out.push(<span key={i++} className="jh-punct">{colon}</span>)
    } else if (bool !== undefined) out.push(<span key={i++} className="jh-bool">{bool}</span>)
    else if (nul !== undefined) out.push(<span key={i++} className="jh-null">{nul}</span>)
    else if (num !== undefined) out.push(<span key={i++} className="jh-num">{num}</span>)
    else if (punct !== undefined) out.push(<span key={i++} className="jh-punct">{punct}</span>)
    else out.push(whole)
    last = at + whole.length
  }
  if (last < text.length) out.push(text.slice(last))
  return out
}

export default function JsonHighlight({ value, style }: { readonly value: unknown; readonly style?: CSSProperties }) {
  const nodes = useMemo(() => highlight(JSON.stringify(value, null, 2) ?? 'undefined'), [value])
  return <pre className="cv-pre jh" style={{ whiteSpace: 'pre', ...style }}>{nodes}</pre>
}
