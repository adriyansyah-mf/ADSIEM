import { Chip } from '@/components/canvas/Canvas'
import { alsoText, badgeText, type CommunityInfo } from '@/lib/community'

/** Marks a list row that came from the Central Intel community list. */
export function CommunityBadge({ info }: { readonly info?: CommunityInfo | null }) {
  return <Chip tone="info">{info ? badgeText(info) : 'Community'}</Chip>
}

/** Next to a local (non-community) row: other organisations reported the same value. Nothing when none did. */
export function CommunityAlso({ info }: { readonly info?: CommunityInfo | null }) {
  return info && info.others > 0 ? <Chip tone="muted">{alsoText(info)}</Chip> : null
}
