import { useState, type FormEvent } from 'react'
import { DigestList, Field, Notice, formatSize, utcLabel } from '../components/WorkspaceFields'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { savedOperator } from '../services/operator'
import { workspaceApi } from '../services/workspace'
import type { ReportInput, ReportSummary } from '../types/review'
import { t } from '../services/i18n'

const pageSize = 25

export function Reports({ caseId, refresh, changed }: { caseId: string; refresh: number; changed: () => void }) {
  const [draft, setDraft] = useState<ReportInput>(() => ({ actor: savedOperator(), format: 'pdf', scope: '', assessment: '', conclusion: '' }))
  const [result, setResult] = useState<ReportSummary>()
  const [busy, setBusy] = useState(false)
  const [downloading, setDownloading] = useState('')
  const [offset, setOffset] = useState(0)
  const [error, setError] = useState('')
  const data = useResource(`${caseId}:${offset}`, refresh, signal => workspaceApi.reports(caseId, offset, signal))

  async function generate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setResult(undefined)
    try {
      setResult(await workspaceApi.createReport(caseId, draft))
      setOffset(0)
      changed()
    } catch (failure) { setError(errorMessage(failure)) }
    finally { setBusy(false) }
  }

  async function download(report: ReportSummary) {
    setDownloading(report.id)
    setError('')
    try { await workspaceApi.downloadReport(caseId, report.id, report.format) }
    catch (failure) { setError(errorMessage(failure)) }
    finally { setDownloading('') }
  }

  return <div className="module-stack">
    <form className="panel form-panel" onSubmit={generate}>
      <h2>{t('Generate a case report')}</h2>
      <Notice error={error || data.error} message={result ? t('Report {0} is ready.', result.id) : undefined} />
      <fieldset className="form-grid" disabled={busy}>
        <Field label={t('Prepared by')}><input required maxLength={150} value={draft.actor} onChange={event => setDraft(value => ({ ...value, actor: event.target.value }))} /></Field>
        <Field label={t('Report format')}><select value={draft.format} onChange={event => setDraft(value => ({ ...value, format: event.target.value as ReportInput['format'] }))}>
          <option value="pdf">PDF</option><option value="docx">DOCX</option>
        </select></Field>
        <Field label={t('Scope (optional)')}><textarea maxLength={2000} value={draft.scope} onChange={event => setDraft(value => ({ ...value, scope: event.target.value }))} /></Field>
        <Field label={t('Technical assessment (optional)')}><textarea maxLength={2000} value={draft.assessment} onChange={event => setDraft(value => ({ ...value, assessment: event.target.value }))} /></Field>
        <Field label={t('Conclusion (optional)')}><textarea maxLength={2000} value={draft.conclusion} onChange={event => setDraft(value => ({ ...value, conclusion: event.target.value }))} /></Field>
      </fieldset>
      <div className="action-row"><button className="button primary" disabled={busy}>{busy ? t('Generating…') : t('Generate report')}</button>
        {result && <button className="button" type="button" disabled={!!downloading} onClick={() => void download(result)}>{t('Download latest {0}', result.format.toUpperCase())}</button>}
      </div>
    </form>
    <section className="panel form-panel">
      <h2>{t('Saved reports')}</h2>
      {data.pending && !data.data && <p className="module-note">{t('Loading reports…')}</p>}
      {data.data?.length === 0 && <p className="module-note">{t('No reports generated for this case.')}</p>}
      {data.data?.map(report => <article className="analysis-result" key={report.id}>
        <div className="section-title"><div><h3>{report.format.toUpperCase()} · {report.id}</h3>
          <p className="module-note">{report.actor} · {utcLabel(report.created_at)} · {formatSize(report.size_bytes)}</p></div>
          <button className="button" disabled={!!downloading} onClick={() => void download(report)}>{t('Download')}</button>
        </div>
        <details className="review-details"><summary>{t('Show SHA-256')}</summary><DigestList values={{ sha256: report.sha256 }} /></details>
      </article>)}
      {(offset > 0 || data.data?.length === pageSize) && <div className="action-row">
        <button className="button" disabled={!offset || data.pending} onClick={() => setOffset(value => value - pageSize)}>{t('Previous')}</button>
        <button className="button" disabled={data.data?.length !== pageSize || data.pending} onClick={() => setOffset(value => value + pageSize)}>{t('Next')}</button>
      </div>}
    </section>
  </div>
}
