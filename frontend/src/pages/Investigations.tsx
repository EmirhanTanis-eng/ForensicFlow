import { useState } from 'react'
import { Archive } from 'lucide-react'
import { Empty } from '../components/Records'
import { CasePicker, Notice } from '../components/WorkspaceFields'
import { useResource } from '../hooks/useWorkspace'
import { workspaceApi } from '../services/workspace'
import { Evidence } from './Evidence'
import { FileAnalyzer } from './FileAnalyzer'
import { HashAnalyzer } from './HashAnalyzer'
import { Artifacts } from './Artifacts'
import type { ArtifactModule } from '../types/artifacts'
import { AdvancedAnalysis } from './AdvancedAnalysis'
import type { AdvancedModule } from '../types/advanced'
import type { ReviewModule } from '../types/review'
import { Timeline } from './Timeline'
import { Custody } from './Custody'
import { Reports } from './Reports'
import { t } from '../services/i18n'

export function Investigations({ page, initialCase, initialEvidence, refresh, changed }: {
  page: 'evidence' | 'hash' | 'file' | ArtifactModule | AdvancedModule | ReviewModule
  initialCase: string; initialEvidence: string; refresh: number; changed: () => void
}) {
  const [selected, setSelected] = useState(initialCase)
  const cases = useResource('case-picker', refresh, signal => workspaceApi.cases(signal))
  const investigation = cases.data?.find(record => record.id === selected)
  const caseId = investigation?.id ?? ''

  return <div className="module-stack">
    <section className="panel form-panel">
      <Notice error={cases.error} />
      {cases.pending && !cases.data && <p className="module-note">{t('Loading cases…')}</p>}
      {cases.data?.length === 0 ? <><Empty icon={Archive} title={t('No cases available')} /><a className="button" href="#cases">{t('Open Case Management')}</a></> :
        !!cases.data?.length && <CasePicker cases={cases.data} selected={caseId} change={setSelected} />}
    </section>
    {page === 'evidence' && investigation && <Evidence key={caseId} investigation={investigation} refresh={refresh} changed={changed} />}
    {page === 'hash' && <HashAnalyzer key={caseId || 'compare-only'} caseId={caseId} refresh={refresh} changed={changed} />}
    {page === 'file' && caseId && <FileAnalyzer key={caseId} caseId={caseId} refresh={refresh} changed={changed} />}
    {(page === 'windows' || page === 'usb' || page === 'browser') && caseId &&
      <Artifacts key={caseId} module={page} caseId={caseId} refresh={refresh} changed={changed} />}
    {(page === 'disk' || page === 'memory' || page === 'yara') && caseId &&
      <AdvancedAnalysis key={caseId} module={page} caseId={caseId} refresh={refresh} changed={changed} />}
    {page === 'timeline' && caseId && <Timeline key={caseId} caseId={caseId} refresh={refresh} />}
    {page === 'custody' && caseId && <Custody key={caseId} caseId={caseId} initialEvidence={initialEvidence} refresh={refresh} changed={changed} />}
    {page === 'reports' && caseId && <Reports key={caseId} caseId={caseId} refresh={refresh} changed={changed} />}
  </div>
}
