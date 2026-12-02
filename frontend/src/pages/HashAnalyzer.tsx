import { useState, type FormEvent } from 'react'
import { Hash } from 'lucide-react'
import { AnalysisResult } from '../components/AnalysisResult'
import { Empty } from '../components/Records'
import { Field, Notice } from '../components/WorkspaceFields'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { workspaceApi } from '../services/workspace'
import { algorithms, type Algorithm, type AnalysisRecord } from '../types/workspace'
import { t } from '../services/i18n'

function exportCsv(records: AnalysisRecord[]) {
  const rows = records.flatMap(record => Object.entries((record.result?.hashes ?? {}) as Record<string, string>).map(
    ([algorithm, digest]) => [record.evidence_id, record.id, record.finished_at, algorithm.toUpperCase(), digest],
  ))
  const header = 'evidence_id,analysis_id,completed_utc,algorithm,digest'
  const text = [header, ...rows.map(row => row.map(value => `"${(value ?? '').replaceAll('"', '""')}"`).join(','))].join('\r\n')
  const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }))
  const download = document.createElement('a')
  download.href = url
  download.download = 'FORENSICFLOW-hashes.csv'
  download.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function Compare() {
  const [algorithm, setAlgorithm] = useState<Algorithm>('sha256')
  const [expected, setExpected] = useState('')
  const [observed, setObserved] = useState('')
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)

  async function compare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const result = await workspaceApi.compare(algorithm, expected, observed)
      setMessage(result.match ? 'Hashes match.' : 'Hashes differ.')
    } catch (failure) { setError(errorMessage(failure)) }
    finally { setBusy(false) }
  }

  return <form className="panel form-panel" onSubmit={compare}>
    <h2>{t('Compare hashes')}</h2>
    <Notice error={error} message={message} />
    <fieldset className="form-grid" disabled={busy} onChange={() => { setError(''); setMessage('') }}>
      <Field label={t('Comparison algorithm')}><select value={algorithm} onChange={event => setAlgorithm(event.target.value as Algorithm)}>{algorithms.map(value => <option key={value} value={value}>{value.toUpperCase()}</option>)}</select></Field>
      <Field label={t('Expected digest')}><input required maxLength={128} value={expected} onChange={event => setExpected(event.target.value)} /></Field>
      <Field label={t('Observed digest')}><input required maxLength={128} value={observed} onChange={event => setObserved(event.target.value)} /></Field>
    </fieldset>
    <div className="action-row"><button className="button" disabled={busy}>{t('Compare')}</button></div>
  </form>
}

export function HashAnalyzer({ caseId, refresh, changed }: { caseId: string; refresh: number; changed: () => void }) {
  const [ids, setIds] = useState<string[]>([])
  const [selection, setSelection] = useState<Algorithm[]>(['sha256'])
  const [results, setResults] = useState<AnalysisRecord[]>([])
  const [offset, setOffset] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const evidence = useResource(caseId, refresh, signal => workspaceApi.evidence(caseId, signal))
  const history = useResource(caseId && `${caseId}:${offset}`, refresh, signal => workspaceApi.history(caseId, 'hash', offset, signal))
  const evidenceName = (id: string | null) => evidence.data?.find(row => row.id === id)?.name ?? id ?? undefined
  const selectedIds = ids.filter(id => evidence.data?.some(row => row.id === id))

  async function hash(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      setResults(await workspaceApi.hash(selectedIds, selection))
      setOffset(0)
      changed()
    } catch (failure) { setError(errorMessage(failure)) }
    finally { setBusy(false) }
  }

  return <div className="module-stack">
    <p className="module-note">{t('SHA-256 is the default. MD5 and SHA-1 are legacy digests with known collision weaknesses.')}</p>
    {caseId && <form className="panel form-panel" onSubmit={hash}>
      <h2>{t('Compute file hashes')}</h2>
      <Notice error={error || evidence.error || history.error} />
      {evidence.pending && !evidence.data && <p className="module-note">{t('Loading evidence…')}</p>}
      {evidence.data?.length === 0 && <Empty icon={Hash} title={t('No evidence in this case')} detail={t('Acquire files or a folder before hashing.')} />}
      {!!evidence.data?.length && <fieldset disabled={busy} className="selection-grid">
        <legend>{t('Select up to 20 files')}</legend>
        {evidence.data.map(item => <label className="check-row" key={item.id}><input type="checkbox"
          checked={selectedIds.includes(item.id)} disabled={selectedIds.length >= 20 && !selectedIds.includes(item.id)}
          onChange={event => setIds(list => event.target.checked ? [...list, item.id] : list.filter(id => id !== item.id))} />
          <span>{item.name}<small>{item.original_path}</small></span>
        </label>)}
      </fieldset>}
      <fieldset className="inline-select" disabled={busy}><legend>{t('Hash algorithms')}</legend>{algorithms.map(algorithm => <label className="check-row" key={algorithm}><input type="checkbox" checked={selection.includes(algorithm)}
        onChange={event => setSelection(previous => event.target.checked ? [...previous, algorithm] : previous.filter(item => item !== algorithm))} />{algorithm.toUpperCase()}</label>)}</fieldset>
      <div className="action-row">
        <button className="button primary" disabled={busy || !selectedIds.length || !selection.length}>{busy ? t('Hashing…') : t('Compute hashes')}</button>
        <a className="button" href={`#evidence?case=${caseId}`}>{t('Acquire or verify evidence')}</a>
      </div>
      {!!results.length && <>
        <div className="section-title"><h3>{t('Latest results')}</h3><button className="button" type="button" disabled={!results.some(record => record.result?.hashes)} onClick={() => exportCsv(results)}>{t('Export results CSV')}</button></div>
        {results.map(record => <AnalysisResult key={record.id} record={record} title={evidenceName(record.evidence_id)} />)}
      </>}
    </form>}
    <Compare />
    {caseId && <section className="panel form-panel">
      <div className="section-title"><h2>{t('Hash history')}</h2><button className="button" disabled={!history.data?.some(record => record.result?.hashes)} onClick={() => exportCsv(history.data ?? [])}>{t('Export page CSV')}</button></div>
      {history.pending && !history.data && <p className="module-note">{t('Loading history…')}</p>}
      {history.data?.length === 0 && <Empty icon={Hash} title={t('No hash runs on this page')} />}
      {history.data?.map(record => <AnalysisResult key={record.id} record={record} title={evidenceName(record.evidence_id)} />)}
      <div className="action-row"><button className="button" disabled={offset === 0 || history.pending} onClick={() => setOffset(value => value - 20)}>{t('Previous')}</button>
        <span className="module-note">{t('Page {0}', offset / 20 + 1)}</span><button className="button" disabled={history.data?.length !== 20 || history.pending} onClick={() => setOffset(value => value + 20)}>{t('Next')}</button></div>
    </section>}
  </div>
}
