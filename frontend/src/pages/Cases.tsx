import { useState, type FormEvent } from 'react'
import { BriefcaseBusiness, Plus } from 'lucide-react'
import { Empty, Records, friendly } from '../components/Records'
import { Field, Notice, Status, formatTime } from '../components/WorkspaceFields'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { workspaceApi } from '../services/workspace'
import { priorities, statuses, type CaseDraft, type CaseRecord } from '../types/workspace'
import { AnalysisResult } from '../components/AnalysisResult'
import { t } from '../services/i18n'

const emptyDraft: CaseDraft = {
  name: '', number: '', investigator: '', investigation_date: '', status: 'open',
  priority: 'normal', description: '', notes: '',
}

function localDate() {
  const today = new Date()
  return [today.getFullYear(), String(today.getMonth() + 1).padStart(2, '0'), String(today.getDate()).padStart(2, '0')].join('-')
}

function CaseForm({ record, save, cancel, busy }: {
  record?: CaseRecord; save: (draft: CaseDraft) => void; cancel: () => void; busy: boolean
}) {
  const [draft, setDraft] = useState<CaseDraft>(() => record ? { ...emptyDraft, ...Object.fromEntries(
    Object.keys(emptyDraft).map(key => [key, record[key as keyof CaseDraft]]),
  ) } : emptyDraft)
  const update = (field: keyof CaseDraft, value: string) => setDraft(previous => ({ ...previous, [field]: value }))
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const investigation_date = String(new FormData(event.currentTarget).get('investigation_date') ?? '')
    save({ ...draft, investigation_date })
  }

  return <form className="panel form-panel" onSubmit={submit}>
    <h2>{record ? t('Edit case') : t('New case')}</h2>
    <div className="form-grid">
      <Field label={t('Case name')}><input required maxLength={200} value={draft.name} onChange={event => update('name', event.target.value)} /></Field>
      <Field label={t('Case number')}><input required maxLength={80} value={draft.number} onChange={event => update('number', event.target.value)} /></Field>
      <Field label={t('Investigator')}><input required maxLength={150} value={draft.investigator} onChange={event => update('investigator', event.target.value)} /></Field>
      <Field label={t('Investigation date')}><input type="date" name="investigation_date" required defaultValue={record?.investigation_date || localDate()} /></Field>
      <Field label={t('Case status')}><select value={draft.status} onChange={event => update('status', event.target.value)}>{statuses.map(value => <option key={value} value={value}>{friendly(value)}</option>)}</select></Field>
      <Field label={t('Case priority')}><select value={draft.priority} onChange={event => update('priority', event.target.value)}>{priorities.map(value => <option key={value} value={value}>{friendly(value)}</option>)}</select></Field>
      <Field label={t('Description')}><textarea value={draft.description} maxLength={4000} onChange={event => update('description', event.target.value)} /></Field>
      <Field label={t('Notes')}><textarea value={draft.notes} maxLength={4000} onChange={event => update('notes', event.target.value)} /></Field>
    </div>
    <div className="action-row"><button className="button primary" disabled={busy}>{t('Save case')}</button><button className="button" type="button" onClick={cancel} disabled={busy}>{t('Cancel')}</button></div>
  </form>
}

export function Cases({ changed, refresh }: { changed: () => void; refresh: number }) {
  const [term, setTerm] = useState('')
  const [stateFilter, setStateFilter] = useState('')
  const [priority, setPriority] = useState('')
  const [selected, setSelected] = useState('')
  const [analysisId, setAnalysisId] = useState('')
  const [edit, setEdit] = useState<'create' | 'edit' | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const params = new URLSearchParams({ q: term, ...(stateFilter && { status: stateFilter }), ...(priority && { priority }) })
  const query = `?${params}`
  const list = useResource(query, refresh, signal => workspaceApi.cases(signal, query))
  const details = useResource(selected, refresh, signal => workspaceApi.details(selected, signal))
  const analysis = useResource(analysisId, refresh, signal => workspaceApi.analysis(analysisId, signal))
  const record = details.data
  const hasLinkedRecords = !!(record?.evidence.length || record?.analyses.length || record?.reports_count)

  function select(id: string) {
    setSelected(id)
    setAnalysisId('')
    setConfirm(false)
    setEdit(null)
    setError('')
    setMessage('')
  }

  async function save(draft: CaseDraft) {
    setBusy(true)
    setError('')
    try {
      const result = await workspaceApi.saveCase(draft, edit === 'edit' ? selected : undefined)
      select(result.id)
      setMessage('Case saved.')
      changed()
    } catch (failure) { setError(errorMessage(failure)) }
    finally { setBusy(false) }
  }

  async function remove() {
    setBusy(true)
    setError('')
    try {
      await workspaceApi.deleteCase(selected)
      select('')
      setMessage('Case deleted.')
      changed()
    } catch (failure) { setError(errorMessage(failure)); setConfirm(false) }
    finally { setBusy(false) }
  }

  return <div className="module-stack">
    <Notice error={error || list.error || details.error || analysis.error} message={message} />
    <section className="panel form-panel">
      <div className="section-title"><h2>{t('Cases')}</h2><button className="button primary" disabled={busy} onClick={() => { setEdit('create'); setConfirm(false); setError(''); setMessage('') }}><Plus size={16} />{t('New case')}</button></div>
      <div className="form-grid filters">
        <Field label={t('Search cases')}><input type="search" maxLength={200} value={term} onChange={event => setTerm(event.target.value)} placeholder={t('Name, number, or investigator')} /></Field>
        <Field label={t('Filter by status')}><select value={stateFilter} onChange={event => setStateFilter(event.target.value)}><option value="">{t('All statuses')}</option>{statuses.map(value => <option key={value} value={value}>{friendly(value)}</option>)}</select></Field>
        <Field label={t('Filter by priority')}><select value={priority} onChange={event => setPriority(event.target.value)}><option value="">{t('All priorities')}</option>{priorities.map(value => <option key={value} value={value}>{friendly(value)}</option>)}</select></Field>
      </div>
      {list.pending && !list.data && <p className="module-note" role="status">{t('Loading cases…')}</p>}
      {!!list.data?.length && <div className="table-scroll"><table className="workspace-table">
        <thead><tr><th>{t('Case')}</th><th>{t('Investigator')}</th><th>{t('Status')}</th><th>{t('Priority')}</th><th>{t('Investigation date')}</th></tr></thead>
        <tbody>{list.data.map(item => <tr key={item.id} className={selected === item.id ? 'selected-row' : undefined}>
          <td><button type="button" className="text-button" disabled={busy} onClick={() => select(item.id)}>{item.name}</button><small>{item.number}</small></td>
          <td>{item.investigator}</td><td><Status value={item.status} /></td><td>{friendly(item.priority)}</td><td>{item.investigation_date}</td>
        </tr>)}</tbody>
      </table></div>}
      {list.data?.length === 0 && <Empty icon={BriefcaseBusiness} title={t('No matching cases')} />}
    </section>
    {edit && (edit === 'create' || record) && <CaseForm key={edit === 'create' ? 'new' : record?.id}
      record={edit === 'edit' ? record : undefined} save={save} busy={busy} cancel={() => setEdit(null)} />}
    {details.pending && !record && <p className="module-note" role="status">{t('Loading case details…')}</p>}
    {record && <section className="panel form-panel">
      <div className="section-title"><div><h2>{record.name}</h2><p className="module-note">{record.number} · {record.id}</p></div><Status value={record.status} /></div>
      <div className="action-row">
        <a className="button primary" href={`#evidence?case=${record.id}`}>{t('Add evidence')}</a>
        <a className="button" href={`#timeline?case=${record.id}`}>{t('View timeline')}</a>
        <a className="button" href={`#reports?case=${record.id}`}>{t('Case reports')}</a>
        <button className="button" disabled={busy} onClick={() => { setEdit('edit'); setConfirm(false) }}>{t('Edit case')}</button>
        <button className="button danger" disabled={busy || hasLinkedRecords} onClick={() => setConfirm(true)}>{t('Delete case')}</button>
      </div>
      {hasLinkedRecords && <p className="module-note">{t('Deletion is disabled while evidence, analyses, or reports are linked.')}</p>}
      {confirm && <div className="confirm-box"><p>{t('Delete case')} {record.number}?</p><div className="action-row"><button className="button danger" disabled={busy} onClick={() => void remove()}>{t('Confirm deletion')}</button><button className="button" disabled={busy} onClick={() => setConfirm(false)}>{t('Cancel deletion')}</button></div></div>}
      <dl className="fact-list">
        <div><dt>{t('Investigator')}</dt><dd>{record.investigator}</dd></div><div><dt>{t('Investigation date')}</dt><dd>{record.investigation_date}</dd></div>
        <div><dt>{t('Priority')}</dt><dd>{friendly(record.priority)}</dd></div><div><dt>{t('Created')}</dt><dd>{formatTime(record.created_at)}</dd></div>
        <div><dt>{t('Description')}</dt><dd>{record.description || t('None')}</dd></div><div><dt>{t('Notes')}</dt><dd>{record.notes || t('None')}</dd></div>
      </dl>
      <div className="record-grid">
        <Records title={t('Linked evidence')} icon={BriefcaseBusiness} rows={record.evidence.map(item => ({ id: item.id, primary: item.name, secondary: friendly(item.kind), status: item.integrity }))} empty={t('No linked evidence')} loaded />
        <Records title={t('Case history')} icon={BriefcaseBusiness} rows={record.activity.map(item => ({ id: item.id, primary: t(item.action), secondary: formatTime(item.occurred_at), status: item.outcome }))} empty={t('No case activity')} loaded />
      </div>
      <h3>{t('Linked analyses')}</h3>
      {record.analyses.length ? <ul className="record-list">{record.analyses.map(item => <li key={item.id}><button className="text-button" onClick={() => setAnalysisId(item.id)}>{t(item.name)} · {formatTime(item.created_at)}</button><Status value={item.status} /></li>)}</ul> :
        <p className="module-note">{t('No analyses on record.')}</p>}
      {analysis.data && <AnalysisResult record={analysis.data} />}
    </section>}
  </div>
}
