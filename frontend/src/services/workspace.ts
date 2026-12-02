import type {
  Acquisition, Algorithm, AnalysisRecord, CaseDetails, CaseDraft, CaseRecord, EvidenceRecord, Verification,
} from '../types/workspace'
import type { ArtifactModule, ArtifactRequest } from '../types/artifacts'
import type { AdvancedCapabilities, AdvancedModule, AdvancedRequest } from '../types/advanced'
import type { ChainStatus, CustodyInput, CustodyPage, CustodyRecord, ReportInput, ReportSummary, TimelinePage } from '../types/review'
import { savedOperator } from './operator'
import { signalExpiredSession } from './auth'
import type { ActivityPage } from '../types/dashboard'

async function workspaceResponse(path: string, options?: RequestInit): Promise<Response> {
  const headers = new Headers(options?.headers)
  const actor = savedOperator()
  if (options?.method === 'POST' && actor) headers.set('X-ForensicFlow-Operator', encodeURIComponent(actor))
  const response = await fetch(`/api${path}`, { cache: 'no-store', ...options, headers })
  signalExpiredSession(response)
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    throw new Error(typeof body?.detail === 'string' ? body.detail : response.status === 422 ?
      'Check the supplied field values.' : 'The API could not complete the request.')
  }
  return response
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await workspaceResponse(path, options)
  return response.status === 204 ? undefined as T : response.json()
}

async function download(path: string, name: string) {
  const response = await workspaceResponse(path)
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function json(body: unknown, method = 'POST'): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
}

const casePath = (id: string) => `/cases/${encodeURIComponent(id)}`
const evidencePath = (id: string) => `/evidence/${encodeURIComponent(id)}`

export const workspaceApi = {
  activity: (before: string, signal: AbortSignal) =>
    request<ActivityPage>(`/activity${before ? `?before=${encodeURIComponent(before)}` : ''}`, { signal }),
  cases: (signal: AbortSignal, query = '') => request<CaseRecord[]>(`/cases${query}`, { signal }),
  details: (caseId: string, signal: AbortSignal) => request<CaseDetails>(casePath(caseId), { signal }),
  saveCase: (draft: CaseDraft, caseId?: string) => request<CaseRecord>(
    caseId ? casePath(caseId) : '/cases', json(draft, caseId ? 'PUT' : 'POST')
  ),
  deleteCase: (id: string) => request<void>(casePath(id), { method: 'DELETE' }),
  evidence: (caseId: string, signal: AbortSignal) => request<EvidenceRecord[]>(`${casePath(caseId)}/evidence`, { signal }),
  acquire: (caseId: string, file: File, metadata: Acquisition) => request<EvidenceRecord>(`${casePath(caseId)}/evidence`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream', 'X-Evidence-Metadata': encodeURIComponent(JSON.stringify(metadata)) },
    body: file,
  }),
  verify: (id: string) => request<Verification>(`${evidencePath(id)}/verify`, { method: 'POST' }),
  hash: (ids: string[], algorithms: Algorithm[]) => request<AnalysisRecord[]>('/hash', json({ evidence_ids: ids, algorithms })),
  compare: (algorithm: Algorithm, expected: string, observed: string) =>
    request<{ match: boolean }>('/hash/compare', json({ algorithm, expected, observed })),
  inspect: (id: string) => request<AnalysisRecord>(`${evidencePath(id)}/inspect`, { method: 'POST' }),
  history: (caseId: string, module: string, offset: number, signal: AbortSignal) =>
    request<AnalysisRecord[]>(`${casePath(caseId)}/analyses?module=${module}&offset=${offset}&limit=20`, { signal }),
  analysis: (id: string, signal: AbortSignal) => request<AnalysisRecord>(`/analyses/${encodeURIComponent(id)}`, { signal }),
  artifactCapabilities: (signal: AbortSignal) => request<{ live_windows: boolean }>('/artifacts/capabilities', { signal }),
  artifact: (id: string, module: ArtifactModule, options: ArtifactRequest) =>
    request<AnalysisRecord>(`${casePath(id)}/artifacts/${module}`, json(options)),
  advancedCapabilities: (signal: AbortSignal) => request<AdvancedCapabilities>('/advanced/capabilities', { signal }),
  advanced: (id: string, module: AdvancedModule, options: AdvancedRequest) =>
    request<AnalysisRecord>(`${casePath(id)}/advanced/${module}`, json(options)),
  timeline: (id: string, query: URLSearchParams, signal: AbortSignal) => request<TimelinePage>(`${casePath(id)}/timeline?${query}`, { signal }),
  timelineCsv: (id: string, query: URLSearchParams) => download(`${casePath(id)}/timeline.csv?${query}`, 'FORENSICFLOW-timeline.csv'),
  custody: (id: string, before: number | undefined, signal: AbortSignal) =>
    request<CustodyPage>(`${evidencePath(id)}/custody${before ? `?before=${before}` : ''}`, { signal }),
  recordCustody: (id: string, options: CustodyInput) => request<CustodyRecord>(`${evidencePath(id)}/custody`, json(options)),
  verifyChain: (id: string) => request<ChainStatus>(`${evidencePath(id)}/custody/verify`),
  reports: (id: string, offset: number, signal: AbortSignal) => request<ReportSummary[]>(`${casePath(id)}/reports?offset=${offset}`, { signal }),
  createReport: (id: string, options: ReportInput) => request<ReportSummary>(`${casePath(id)}/reports`, json(options)),
  downloadReport: (id: string, report: string, format: ReportInput['format']) =>
    download(`${casePath(id)}/reports/${encodeURIComponent(report)}`, `FORENSICFLOW-${report}.${format}`),
}
