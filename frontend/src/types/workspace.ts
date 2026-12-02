export const statuses = ['open', 'in_progress', 'closed'] as const
export const priorities = ['low', 'normal', 'high', 'critical'] as const
export const algorithms = ['sha256', 'sha512', 'sha1', 'md5'] as const
export const evidenceKinds = ['file', 'folder_file', 'disk_image', 'usb_copy', 'log', 'memory_image', 'archive'] as const

export type CaseStatus = typeof statuses[number]
export type Priority = typeof priorities[number]
export type Algorithm = typeof algorithms[number]
export type EvidenceKind = typeof evidenceKinds[number]
export type Integrity = 'unverified' | 'verified' | 'modified' | 'verification_failed'

export interface CaseDraft {
  name: string
  number: string
  investigation_date: string
  investigator: string
  status: CaseStatus
  priority: Priority
  description: string
  notes: string
}
export interface CaseRecord extends CaseDraft {
  id: string
  created_at: string
}
export interface CaseDetails extends CaseRecord {
  reports_count: number
  evidence: Pick<EvidenceRecord, 'id' | 'name' | 'kind' | 'integrity' | 'acquired_at'>[]
  analyses: Pick<AnalysisRecord, 'id' | 'name' | 'module' | 'status' | 'created_at'>[]
  activity: { id: string; action: string; outcome: string; occurred_at: string }[]
}
export interface Acquisition {
  name: string
  filename: string
  source_path: string
  kind: EvidenceKind
  investigator: string
  acquisition_method: string
  description: string
  source_modified_at: string
}
export interface EvidenceRecord extends Omit<Acquisition, 'source_modified_at' | 'filename' | 'source_path'> {
  id: string
  case_id: string
  original_path: string
  size_bytes: number
  integrity: Integrity
  acquired_at: string
  sha256: string
  md5: string
  filename: string | null
  source_modified_at: string | null
}
export interface AnalysisRecord {
  id: string
  evidence_id: string | null
  name: string
  module: string
  status: string
  created_at: string
  finished_at: string | null
  result: Record<string, unknown> | null
  error: string | null
}
export interface Verification {
  evidence_id: string
  status: Exclude<Integrity, 'unverified'>
  expected: string
  observed: string | null
}
export interface FileInspection {
  filename: string
  extension: string
  signature: string
  signature_hex: string
  mime: string
  extension_mime: string | null
  alerts: string[]
  size_bytes: number
  hashes: Record<string, string>
  timestamps: Record<string, string | null>
  metadata: Record<string, unknown>
  exif_status: string
  strings: { offset: number; encoding: string; text: string }[]
  strings_bytes_scanned: number
  strings_limit: number
  integrity_match: boolean
}
