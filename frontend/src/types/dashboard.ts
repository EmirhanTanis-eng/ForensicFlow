export interface Counts {
  total_cases: number
  total_evidence: number
  completed_analyses: number
  pending_analyses: number
  verified_evidence: number
  unverified_evidence: number
}

export interface Integrity {
  verified: number
  unverified: number
  modified: number
  verification_failed: number
}

export interface ActivityEntry {
  id: string
  case_id: string | null
  action: string
  outcome: string
  occurred_at: string
}

export interface ActivityPage {
  rows: ActivityEntry[]
  next_before: string | null
}

export interface DashboardData {
  counts: Counts
  integrity: Integrity
  analysis_activity: { date: string; count: number }[]
  cases: { id: string; name: string; number: string; status: string; created_at: string }[]
  evidence: { id: string; name: string; kind: string; integrity: string; acquired_at: string }[]
  analyses: { id: string; name: string; module: string; status: string; created_at: string }[]
  activity: ActivityEntry[]
}

export interface Health {
  api: 'available'
  database: 'available' | 'unavailable'
  platform: string
  tools: { name: string; available: boolean }[]
}
