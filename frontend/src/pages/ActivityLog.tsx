import { useState } from 'react'
import { Activity } from 'lucide-react'
import { Empty } from '../components/Records'
import { Notice, Status, utcLabel } from '../components/WorkspaceFields'
import { useResource } from '../hooks/useWorkspace'
import { t } from '../services/i18n'
import { workspaceApi } from '../services/workspace'

export function ActivityLog({ refresh }: { refresh: number }) {
  const [cursors, setCursors] = useState([''])
  const before = cursors[cursors.length - 1]
  const { data, error, pending } = useResource(`activity:${before}`, refresh, signal =>
    workspaceApi.activity(before, signal))
  const next = data?.next_before

  return <section className="panel form-panel">
    <h2>{t('Activity history')}</h2>
    <Notice error={error} />
    {pending && <p className="module-note" role="status">{t('Loading activity…')}</p>}
    {data?.rows.length === 0 && <Empty icon={Activity} title={t('No activity on record')} />}
    {!!data?.rows.length && <div className="table-scroll"><table className="workspace-table">
      <thead><tr>
        <th scope="col">{t('Time (UTC)')}</th><th scope="col">{t('Operation')}</th>
        <th scope="col">{t('Status')}</th><th scope="col">{t('Case')}</th>
      </tr></thead>
      <tbody>{data.rows.map(entry => <tr key={entry.id}>
        <td><time dateTime={entry.occurred_at}>{utcLabel(entry.occurred_at)}</time></td>
        <td>{t(entry.action)}</td>
        <td><Status value={entry.outcome} /></td>
        <td>{entry.case_id || '—'}</td>
      </tr>)}</tbody>
    </table></div>}
    {(!!next || !!before) && <nav className="action-row" aria-label={t('Activity pages')}>
      <button className="button" type="button" disabled={!before} onClick={() => setCursors(values => values.slice(0, -1))}>
        {t('Newer')}
      </button>
      <span className="module-note">{t('Page {0}', cursors.length)}</span>
      <button className="button" type="button" disabled={pending || !next}
        onClick={() => { if (next) setCursors(values => [...values, next]) }}>
        {t('Older')}
      </button>
    </nav>}
  </section>
}
