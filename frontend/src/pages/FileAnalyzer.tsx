import { useState, type FormEvent } from 'react'
import { FileSearch } from 'lucide-react'
import { AnalysisResult } from '../components/AnalysisResult'
import { Empty } from '../components/Records'
import { Field, Notice, formatSize } from '../components/WorkspaceFields'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { workspaceApi } from '../services/workspace'
import type { AnalysisRecord } from '../types/workspace'
import { t } from '../services/i18n'

export function FileAnalyzer({ caseId, refresh, changed }: { caseId: string; refresh: number; changed: () => void }) {
  const [id, setId] = useState('')
  const [result, setResult] = useState<AnalysisRecord>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const evidence = useResource(caseId, refresh, signal => workspaceApi.evidence(caseId, signal))

  async function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setResult(undefined)
    try {
      setResult(await workspaceApi.inspect(id))
      changed()
    } catch (failure) { setError(errorMessage(failure)) }
    finally { setBusy(false) }
  }

  return <div className="module-stack">
    <form className="panel form-panel" onSubmit={inspect}>
      <h2>{t('Inspect a working copy')}</h2>
      <Notice error={error || evidence.error} />
      {evidence.pending && !evidence.data && <p className="module-note">{t('Loading evidence…')}</p>}
      {evidence.data?.length === 0 && <Empty icon={FileSearch} title={t('No evidence in this case')} />}
      {!!evidence.data?.length && <Field label={t('Evidence file')}><select required disabled={busy} value={id} onChange={event => { setId(event.target.value); setResult(undefined); setError('') }}>
        <option value="">{t('Select a file')}</option>{evidence.data.map(item => <option key={item.id} value={item.id}>{item.name} · {formatSize(item.size_bytes)}</option>)}</select></Field>}
      <div className="action-row"><button className="button primary" disabled={busy || !id}>{busy ? t('Inspecting…') : t('Analyze file')}</button><a className="button" href={`#evidence?case=${caseId}`}>{t('Acquire files')}</a></div>
    </form>
    {result && <section className="panel form-panel"><AnalysisResult record={result} /></section>}
  </div>
}
