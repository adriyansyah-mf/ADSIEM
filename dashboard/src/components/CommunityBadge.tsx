import { Chip } from '@/components/canvas/Canvas'
import { badgeText, type CommunityInfo } from '@/lib/community'

/** Marks a list row that came from the Central Intel community list. */
export function CommunityBadge({ info }: { readonly info?: CommunityInfo | null }) {
  return <Chip tone="info">{info ? badgeText(info) : 'Community'}</Chip>
}
