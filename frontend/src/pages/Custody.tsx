import { useState, type FormEvent } from 'react'
import { DigestList, Field, Notice, Status, utcLabel } from '../components/WorkspaceFields'
import { friendly } from '../components/Records'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { savedOperator } from '../services/operator'
import { workspaceApi } from '../services/workspace'
import type { ChainStatus, ManualOperation } from '../types/review'
import { t } from '../services/i18n'

const operations: ManualOperation[] = ['received', 'transferred', 'accessed', 'stored', 'note']

function Ledger({ evidenceId, refresh, changed }: { evidenceId: string; refresh: number; changed: () => void }) {
  const [actor, setActor] = useState(savedOperator)
  const [operation, setOperation] = useState<ManualOperation>('transferred')
  const [description, setDescription] = useState('')
  const [cursor, setCursor] = useState<number[]>([])
  const [busy, setBusy] = useState(false)
  const [checking, setChecking] = useState(false)
  const [verification, setVerification] = useState<ChainStatus>()
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const before = cursor.at(-1)
  const data = useResource(`${evidenceId}:${before || 'latest'}`, refresh, signal => workspaceApi.custody(evidenceId, before, signal))

  async function record(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await workspaceApi.recordCustody(evidenceId, { actor, operation, description })
      setDescription('')
      setVerification(undefined)
      setCursor([])
      setMessage('Custody entry recorded.')
      changed()
    } catch (failure) { setError(errorMessage(failure)) }
    finally { setBusy(false) }
  }

  async function check() {
    setChecking(true)
    setError('')
    setVerification(undefined)
    try { setVerification(await workspaceApi.verifyChain(evidenceId)) }
    catch (failure) { setError(errorMessage(failure)) }
    finally { setChecking(false) }
  }

  return <>
    <form className="panel form-panel" onSubmit={record}>
      <h2>{t('Record an operation')}</h2>
      <Notice error={error || data.error} message={message} />
      <fieldset className="form-grid" disabled={busy}>
        <Field label={t('Operator')}><input required maxLength={150} value={actor} onChange={event => setActor(event.target.value)} /></Field>
        <Field label={t('Operation')}><select value={operation} onChange={event => setOperation(event.target.value as ManualOperation)}>
          {operations.map(value => <option key={value} value={value}>{friendly(value)}</option>)}
        </select></Field>
        <Field label={t('Operation description')}><textarea required maxLength={500} value={description} onChange={event => setDescription(event.target.value)} /></Field>
      </fieldset>
      <div className="action-row"><button className="button primary" disabled={busy}>{t('Append custody entry')}</button></div>
    </form>
    <section className="panel form-panel">
      <div className="section-title"><h2>{t('Custody ledger')}</h2><button className="button" disabled={checking || busy} onClick={() => void check()}>{checking ? t('Checking…') : t('Verify chain')}</button></div>
      <p className="module-note">{t('The chain checks recorded hash links. Operator names are declared. Detecting a consistent rewrite or truncation requires an independently retained checkpoint.')}</p>
      {verification && <div className="analysis-result" role="status">
        <div className="action-row"><Status value={verification.status} /><span>{t('{0} entries', verification.count)}</span></div>
        {verification.head && <DigestList values={{ 'Chain head': verification.head }} />}
        {verification.problem_sequence !== null && <p>{t('First inconsistent entry #')}{verification.problem_sequence}.</p>}
      </div>}
      {data.pending && !data.data && <p className="module-note">{t('Loading custody history…')}</p>}
      {data.data?.rows.length === 0 && <p className="module-note">{t('No custody history recorded. Older evidence is enrolled when its next operation is recorded.')}</p>}
      {data.data?.rows.map(row => <article className="analysis-result" key={row.id}>
        <div className="section-title"><div><h3>#{row.sequence} · {friendly(row.operation)}</h3>
          <p className="module-note">{row.actor} · {utcLabel(row.occurred_at)}</p>
        </div><Status value={row.outcome} /></div>
        <p>{row.description}</p>
        <details className="review-details"><summary>{t('Show hashes')}</summary>
          <DigestList values={{ 'Entry digest': row.digest, 'Previous entry digest': row.previous_digest || 'Unavailable',
            'Prior SHA-256': row.prior_sha256 || 'Unavailable', 'Observed SHA-256': row.observed_sha256 || 'Unavailable' }} />
          {row.analysis_id && <p className="module-note">{t('Analysis')} {row.analysis_id}</p>}
        </details>
      </article>)}
      {(cursor.length > 0 || data.data?.has_more) && <div className="action-row">
        <button className="button" disabled={!cursor.length || data.pending} onClick={() => setCursor(value => value.slice(0, -1))}>{t('Newer')}</button>
        <button className="button" disabled={!data.data?.has_more || data.pending} onClick={() => {
          const last = data.data?.rows.at(-1)
          if (last) setCursor(value => [...value, last.sequence])
        }}>{t('Older')}</button>
      </div>}
    </section>
  </>
}

export function Custody({ caseId, initialEvidence, refresh, changed }: {
  caseId: string; initialEvidence: string; refresh: number; changed: () => void
}) {
  const [selected, setSelected] = useState(initialEvidence)
  const evidence = useResource(caseId, refresh, signal => workspaceApi.evidence(caseId, signal))
  const item = evidence.data?.find(row => row.id === selected)

  return <div className="module-stack">
    <section className="panel form-panel">
      <Notice error={evidence.error} />
      <Field label={t('Evidence record')}><select value={item?.id || ''} onChange={event => setSelected(event.target.value)}>
        <option value="">{t('Select evidence')}</option>{evidence.data?.map(row => <option key={row.id} value={row.id}>{row.name} · {row.original_path}</option>)}
      </select></Field>
    </section>
    {item && <Ledger key={item.id} evidenceId={item.id} refresh={refresh} changed={changed} />}
  </div>
}
