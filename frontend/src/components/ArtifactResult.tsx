import { useState } from 'react'
import { CalendarClock, Table2 } from 'lucide-react'
import { Field, formatTime } from './WorkspaceFields'
import type { ArtifactResult, ArtifactRow } from '../types/artifacts'
import { t } from '../services/i18n'

const pageSize = 25

function csvCell(value: string) {
  const safe = /^[\s\uFEFF]*[=+@-]|^[\t\r\n]/u.test(value) ? "'" + value : value
  return '"' + safe.replaceAll('"', '""') + '"'
}

function downloadCsv(rows: ArtifactRow[]) {
  const columns = ['record_type', 'item', 'timestamp_utc', 'timestamp_meaning', 'details']
  const content = [columns.join(','), ...rows.map(row =>
    [row.kind, row.item, row.timestamp ?? '', row.time_label ?? '', JSON.stringify(row.details)].map(csvCell).join(','),
  )].join('\r\n')
  const url = URL.createObjectURL(new Blob([content], { type: 'text/csv;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'FORENSICFLOW-artifacts.csv'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function RowDetails({ row }: { row: ArtifactRow }) {
  const values = Object.entries(row.details)
  if (!values.length) return <span className="module-note">{t('None')}</span>
  return <details><summary>{t('Show details')}</summary><dl className="fact-list artifact-details">
    {values.map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{value ?? t('Unavailable')}</dd></div>)}
  </dl></details>
}

export function ArtifactResultView({ result, windows, usb }: { result: ArtifactResult; windows: boolean; usb: boolean }) {
  const [mode, setMode] = useState<'table' | 'timeline'>('table')
  const [kind, setKind] = useState('')
  const [term, setTerm] = useState('')
  const [eventId, setEventId] = useState('')
  const [critical, setCritical] = useState(false)
  const [first, setFirst] = useState('')
  const [last, setLast] = useState('')
  const [page, setPage] = useState(0)
  const types = Array.from(new Set(result.rows.map(row => row.kind)))
  const eventLog = windows && types.includes('Event log')
  const query = term.trim().toLowerCase()
  const matching = result.rows.filter(row => {
    const start = row.timestamp?.slice(0, first.length)
    const end = row.timestamp?.slice(0, last.length)
    return (!kind || row.kind === kind) && (!eventId || row.details.event_id === eventId.trim()) &&
      (!critical || row.details.level === 'Critical') &&
      (!first || !!start && start >= first) && (!last || !!end && end <= last) &&
      (!query || [row.item, ...Object.values(row.details)].some(value => value?.toLowerCase().includes(query)))
  })
  const sortTime = (row: ArtifactRow) => (row.timestamp ?? '').replace(/(T\d\d:\d\d:\d\d)(?=\+00:00$)/, '$1.000000')
  const dated = matching.filter(row => row.timestamp).sort((left, right) => sortTime(left).localeCompare(sortTime(right)))
  const shown = mode === 'table' ? matching : dated
  const visible = shown.slice(page * pageSize, (page + 1) * pageSize)

  return <div className="artifact-result">
    <div className="section-title">
      <p className="module-note">{result.live ? t('Live Windows host') : t('Verified evidence copy')}
        {result.browser && <> {t('· {0} · Profile {1}', result.browser, result.profile || t('Unavailable'))}</>}
        {result.hive && <> {t('· {0} hive', result.hive.toUpperCase())}</>}
      </p>
      <button className="button" type="button" disabled={!shown.length} onClick={() => downloadCsv(shown)}>{t('Export CSV')}</button>
    </div>
    {result.warnings.length > 0 && <ul className="warning-list">{result.warnings.map((warning, index) => <li key={index}>{t(warning)}</li>)}</ul>}
    <div className="form-grid" onChange={() => setPage(0)}>
      <Field label={t('Search record or URL')}><input type="search" value={term} onChange={event => setTerm(event.target.value)} /></Field>
      <Field label={t('Record type')}><select value={kind} onChange={event => setKind(event.target.value)}><option value="">{t('All types')}</option>{types.map(type => <option key={type} value={type}>{t(type)}</option>)}</select></Field>
      <Field label={eventLog ? t('From date and time (UTC)') : t('From date (UTC)')}><input type={eventLog ? 'datetime-local' : 'date'} value={first} onChange={event => setFirst(event.target.value)} /></Field>
      <Field label={eventLog ? t('Through date and time (UTC)') : t('Through date (UTC)')}><input type={eventLog ? 'datetime-local' : 'date'} value={last} min={first || undefined} onChange={event => setLast(event.target.value)} /></Field>
      {eventLog && <>
        <Field label={t('Event ID')}><input inputMode="numeric" value={eventId} onChange={event => setEventId(event.target.value)} /></Field>
        <label className="check-row"><input type="checkbox" checked={critical} onChange={event => setCritical(event.target.checked)} />{t('Critical events only')}</label>
      </>}
    </div>
    <div className="action-row">
      <button className="button" type="button" aria-pressed={mode === 'table'} onClick={() => { setMode('table'); setPage(0) }}><Table2 size={16} />{t('Table')}</button>
      <button className="button" type="button" aria-pressed={mode === 'timeline'} onClick={() => { setMode('timeline'); setPage(0) }}><CalendarClock size={16} />{t('Timeline')}</button>
      <span className="module-note">{t('{0} of {1} records', shown.length, result.rows.length)}
        {mode === 'timeline' && matching.length > dated.length && <> {t('· {0} without event times', matching.length - dated.length)}</>}</span>
    </div>
    {!visible.length && <p className="module-note">{t('No records match this view.')}</p>}
    {mode === 'table' && visible.length > 0 && <div className="table-scroll"><table className="workspace-table artifact-table">
      <thead><tr><th scope="col">{t('Record')}</th><th scope="col">{t('Time (UTC)')}</th>{usb && <th scope="col">{t('Device identifiers')}</th>}<th scope="col">{t('Details')}</th></tr></thead>
      <tbody>{visible.map((row, index) => <tr key={index}>
        <td>{row.item}<small>{t(row.kind)}</small></td>
        <td>{formatTime(row.timestamp)}{row.time_label && <small>{t(row.time_label)}</small>}</td>
        {usb && <td>{[row.details.vendor_id, row.details.product_id].filter(Boolean).join(' / ') || t('Unavailable')}{row.details.serial && <small>{row.details.serial}</small>}</td>}
        <td><RowDetails row={row} /></td>
      </tr>)}</tbody>
    </table></div>}
    {mode === 'timeline' && <ol className="artifact-timeline">{visible.map((row, index) => <li key={index}>
      <div><strong>{row.item}</strong><small>{formatTime(row.timestamp)} · {t(row.time_label || row.kind)}</small></div><RowDetails row={row} />
    </li>)}</ol>}
    {shown.length > pageSize && <div className="action-row">
      <button className="button" type="button" disabled={page === 0} onClick={() => setPage(value => value - 1)}>{t('Previous')}</button>
      <span className="module-note">{t('Page {0} of {1}', page + 1, Math.ceil(shown.length / pageSize))}</span>
      <button className="button" type="button" disabled={(page + 1) * pageSize >= shown.length} onClick={() => setPage(value => value + 1)}>{t('Next')}</button>
    </div>}
  </div>
}
