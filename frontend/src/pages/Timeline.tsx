import { useState } from 'react'
import { CalendarClock, Table2 } from 'lucide-react'
import { Field, Notice, utcLabel } from '../components/WorkspaceFields'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { workspaceApi } from '../services/workspace'
import type { TimelineEvent } from '../types/review'
import { locale, t } from '../services/i18n'

const pageSize = 50

function TimelineDetails({ event }: { event: TimelineEvent }) {
  return <details className="review-details">
    <summary>{t('Show provenance')}</summary>
    <dl className="fact-list">
      <div><dt>{t('Time basis')}</dt><dd>{t(event.time_basis)}</dd></div>
      {event.original_timestamp && <div><dt>{t('Original timestamp')}</dt><dd>{event.original_timestamp}</dd></div>}
      {event.evidence_id && <div><dt>{t('Evidence ID')}</dt><dd>{event.evidence_id}</dd></div>}
      {event.analysis_id && <div><dt>{t('Analysis ID')}</dt><dd>{event.analysis_id}</dd></div>}
      {Object.entries(event.details).filter(([key]) => key !== 'original_timestamp').map(([key, value]) =>
        <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{value || t('Unavailable')}</dd></div>)}
    </dl>
  </details>
}

export function Timeline({ caseId, refresh }: { caseId: string; refresh: number }) {
  const [source, setSource] = useState('')
  const [eventType, setEventType] = useState('')
  const [first, setFirst] = useState('')
  const [last, setLast] = useState('')
  const [search, setSearch] = useState('')
  const [filterText, setFilterText] = useState('')
  const [includeUndated, setIncludeUndated] = useState(true)
  const [page, setPage] = useState(0)
  const [mode, setMode] = useState<'table' | 'timeline'>('timeline')
  const [error, setError] = useState('')
  const [exporting, setExporting] = useState(false)
  const filter = new URLSearchParams({ include_undated: String(includeUndated) })
  if (source) filter.set('source', source)
  if (eventType) filter.set('event_type', eventType)
  if (first) filter.set('first', `${first}T00:00:00Z`)
  if (last) filter.set('last', `${last}T23:59:59.999999Z`)
  if (filterText) filter.set('search', filterText)
  const query = new URLSearchParams(filter)
  query.set('offset', String(page * pageSize))
  query.set('limit', String(pageSize))
  const data = useResource(`${caseId}:${query}`, refresh, signal => workspaceApi.timeline(caseId, query, signal))
  const results = data.data

  async function exportCsv() {
    setExporting(true)
    setError('')
    try { await workspaceApi.timelineCsv(caseId, filter) }
    catch (failure) { setError(errorMessage(failure)) }
    finally { setExporting(false) }
  }

  return <section className="panel form-panel">
    <div className="section-title"><h2>{t('Case timeline')}</h2>
      <button className="button" type="button" disabled={!results?.total || exporting} onClick={() => void exportCsv()}>{t('Export filtered CSV')}</button>
    </div>
    <Notice error={error || data.error} />
    <div className="form-grid">
      <Field label={t('Evidence source')}><select value={source} onChange={event => { setSource(event.target.value); setEventType(''); setPage(0) }}>
        <option value="">{t('All sources')}</option>{[...new Set([source, ...(results?.sources ?? [])])].filter(Boolean).map(value => <option key={value} value={value}>{t(value)}</option>)}
      </select></Field>
      <Field label={t('Event type')}><select value={eventType} onChange={event => { setEventType(event.target.value); setPage(0) }}>
        <option value="">{t('All event types')}</option>{[...new Set([eventType, ...(results?.event_types ?? [])])].filter(Boolean).map(value => <option key={value} value={value}>{t(value)}</option>)}
      </select></Field>
      <Field label={t('From date (UTC)')}><input type="date" value={first} onChange={event => { setFirst(event.target.value); setPage(0) }} /></Field>
      <Field label={t('Through date (UTC)')}><input type="date" value={last} min={first || undefined} onChange={event => { setLast(event.target.value); setPage(0) }} /></Field>
    </div>
    <form className="action-row" onSubmit={event => { event.preventDefault(); setFilterText(search.trim()); setPage(0) }}>
      <Field label={t('Search entries')}><input type="search" maxLength={200} value={search} onChange={event => setSearch(event.target.value)} /></Field>
      <button className="button">{t('Search')}</button>
      <label className="check-row"><input type="checkbox" checked={includeUndated} onChange={event => { setIncludeUndated(event.target.checked); setPage(0) }} />{t('Include records without a time')}</label>
    </form>
    <div className="action-row">
      <button className="button" aria-pressed={mode === 'timeline'} onClick={() => setMode('timeline')}><CalendarClock size={16} />{t('Timeline')}</button>
      <button className="button" aria-pressed={mode === 'table'} onClick={() => setMode('table')}><Table2 size={16} />{t('Table')}</button>
      {results && <span className="module-note">{t('{0} matching records', results.total.toLocaleString(locale()))}</span>}
    </div>
    {data.pending && <p className="module-note" role="status">{t('Loading timeline…')}</p>}
    {!!results?.warnings.length && <ul className="warning-list">{results.warnings.map(warning => <li key={warning}>{t(warning)}</li>)}</ul>}
    {results?.total === 0 && <p className="module-note">{t('No timeline records match the selected filters.')}</p>}
    {mode === 'timeline' && <ol className="artifact-timeline">{results?.rows.map(event => <li key={event.id}>
      <div><strong>{event.item}</strong><small>{utcLabel(event.timestamp)} · {t(event.source)} · {t(event.time_label || event.event_type)}</small></div>
      <TimelineDetails event={event} />
    </li>)}</ol>}
    {mode === 'table' && !!results?.rows.length && <div className="table-scroll"><table className="workspace-table artifact-table">
      <thead><tr><th scope="col">{t('Time UTC')}</th><th scope="col">{t('Source and type')}</th><th scope="col">{t('Item')}</th><th scope="col">{t('Provenance')}</th></tr></thead>
      <tbody>{results.rows.map(event => <tr key={event.id}>
        <td>{utcLabel(event.timestamp)}</td><td>{t(event.source)}<small>{t(event.event_type)}</small></td><td>{event.item}</td><td><TimelineDetails event={event} /></td>
      </tr>)}</tbody>
    </table></div>}
    {(page > 0 || (results?.total ?? 0) > pageSize) && <div className="action-row">
      <button className="button" disabled={!page || data.pending} onClick={() => setPage(value => value - 1)}>{t('Previous')}</button>
      <span className="module-note">{t('Page {0}', page + 1)}</span>
      <button className="button" disabled={data.pending || (results?.total ?? 0) <= (page + 1) * pageSize} onClick={() => setPage(value => value + 1)}>{t('Next')}</button>
    </div>}
  </section>
}
