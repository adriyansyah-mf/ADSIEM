import type { Condition, Group } from '@/components/QueryBuilder'

const MAX_COLS = 20

export function quoteValue(value: string): string {
  return /^[\w.:\\/-]+$/.test(value) ? value : `"${value.replace(/[\\"]/g, '\\$&')}"`
}

function isGroup(node: Condition | Group): node is Group {
  return 'children' in node
}

const emptyGroup = (): Group => ({ logic: 'AND', children: [] })

export function encodeFilters(group: Group): string | null {
  return group.children.length === 0 ? null : JSON.stringify(group)
}

function validNode(node: unknown): boolean {
  if (!node || typeof node !== 'object') return false
  const n = node as Record<string, unknown>
  if ('children' in n) {
    return (n.logic === 'AND' || n.logic === 'OR') && Array.isArray(n.children) && n.children.every(validNode)
  }
  return typeof n.field === 'string' && typeof n.operator === 'string'
    && (typeof n.value === 'string' || (Array.isArray(n.value) && n.value.every(v => typeof v === 'string')))
}

export function decodeFilters(raw: string | null): Group {
  if (!raw) return emptyGroup()
  try {
    const parsed: unknown = JSON.parse(raw)
    return validNode(parsed) && isGroup(parsed as Condition | Group) ? (parsed as Group) : emptyGroup()
  } catch {
    return emptyGroup()
  }
}

export function encodeCols(cols: string[]): string | null {
  const out = [...new Set(cols.filter(Boolean))].slice(0, MAX_COLS)
  return out.length ? out.join(',') : null
}

export function decodeCols(raw: string | null, fallback: string[]): string[] {
  if (!raw) return fallback
  const out = [...new Set(raw.split(',').map(c => c.trim()).filter(Boolean))].slice(0, MAX_COLS)
  return out.length ? out : fallback
}

export function toPill(child: Condition | Group): { label: string; editable: 'condition' | 'group' } {
  if (isGroup(child)) {
    const n = child.children.length
    return { label: `(${n} condition${n === 1 ? '' : 's'}, ${child.logic})`, editable: 'group' }
  }
  const value = Array.isArray(child.value) ? child.value.join(', ') : child.value
  const op = child.operator.replace(/_/g, ' ')
  const label = [child.negate ? 'NOT' : '', child.field, op, value].filter(Boolean).join(' ')
  return { label, editable: 'condition' }
}
