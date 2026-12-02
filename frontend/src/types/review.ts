export type ReviewModule = 'timeline' | 'custody' | 'reports'
export type ManualOperation = 'received' | 'transferred' | 'accessed' | 'stored' | 'note'

export interface TimelineEvent {
  id: string
  source: string
  event_type: string
  item: string
  timestamp: string | null
  original_timestamp: string | null
  time_label: string | null
  time_basis: string
  evidence_id: string | null
  analysis_id: string | null
  details: Record<string, string | null>
}

export interface TimelinePage {
  rows: TimelineEvent[]
  total: number
  sources: string[]
  event_types: string[]
  warnings: string[]
}

export interface CustodyInput {
  actor: string
  operation: ManualOperation
  description: string
}

export interface CustodyRecord extends Omit<CustodyInput, 'operation'> {
  id: string
  evidence_id: string
  analysis_id: string | null
  sequence: number
  operation: string
  outcome: string
  prior_sha256: string | null
  observed_sha256: string | null
  previous_digest: string | null
  digest: string
  occurred_at: string
}

export interface CustodyPage {
  rows: CustodyRecord[]
  has_more: boolean
}

export interface ChainStatus {
  status: 'valid' | 'invalid' | 'empty'
  count: number
  head: string | null
  problem_sequence: number | null
}

export interface ReportInput {
  actor: string
  format: 'pdf' | 'docx'
  scope: string
  assessment: string
  conclusion: string
}

export interface ReportSummary {
  id: string
  case_id: string
  format: ReportInput['format']
  actor: string
  created_at: string
  sha256: string
  size_bytes: number
}
