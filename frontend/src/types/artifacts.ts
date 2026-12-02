export type ArtifactModule = 'windows' | 'usb' | 'browser'
export type ArtifactKind = 'registry' | 'evtx' | 'prefetch' | 'lnk' | 'recycle' | 'browser' | 'live_registry' | 'live_events'

export interface ArtifactRequest {
  kind: ArtifactKind
  evidence_id?: string
  wal_id?: string
  limit: number
  hive: string
  channel: string
  browser: string
  confirm_live: boolean
}

export interface ArtifactRow {
  kind: string
  item: string
  timestamp: string | null
  time_label: string | null
  details: Record<string, string | null>
}

export interface ArtifactResult {
  rows: ArtifactRow[]
  warnings: string[]
  browser?: string
  profile?: string | null
  hive?: string
  input_evidence: string[]
  live: boolean
}
