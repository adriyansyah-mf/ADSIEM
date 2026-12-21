/** Community IOC knowledge attached to a list row by the server (Central Intel). */
export interface CommunityInfo {
  org_count: number
  others: number
  category: string | null
  family: string | null
  score: number | null
  last_seen: string | null
  expires_at: string | null
}

export type DismissReason = 'false_positive' | 'not_relevant'

export const NOT_SUPERADMIN = 'Hanya superadmin yang dapat menolak entri komunitas'

const CATEGORY: Record<string, string> = {
  bruteforce: 'brute force', c2: 'C2', exploit: 'exploit', phishing: 'phishing',
  malware: 'malware', scanning: 'scanning', other: 'lainnya',
}

export function categoryLabel(category: string | null | undefined): string {
  return category ? (CATEGORY[category] ?? category) : ''
}

/** Relative time in Indonesian, as the Central Intel page shows it. */
export function ago(iso: string | null | undefined): string {
  if (!iso) return 'belum pernah'
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000))
  if (s < 60) return 'baru saja'
  if (s < 3600) return `${Math.floor(s / 60)} menit lalu`
  if (s < 86400) return `${Math.floor(s / 3600)} jam lalu`
  return `${Math.floor(s / 86400)} hari lalu`
}

export function badgeText(c: CommunityInfo): string {
  if (c.others === 0) return 'Community · dilaporkan oleh Anda'
  const parts = ['Community', `${c.others} org`]
  const what = categoryLabel(c.category) || c.family
  if (what) parts.push(what)
  if (c.last_seen) parts.push(`terakhir ${ago(c.last_seen)}`)
  return parts.join(' · ')
}

/** The secondary badge of a local row that other organisations also reported. */
export function alsoText(c: CommunityInfo): string {
  return `dilaporkan juga oleh ${c.others} org`
}
