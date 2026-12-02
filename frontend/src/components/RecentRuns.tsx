import { Status, formatTime } from './WorkspaceFields'
import type { AnalysisRecord } from '../types/workspace'
import { t } from '../services/i18n'

export function RecentRuns({ records, pending, select }: {
  records?: AnalysisRecord[]; pending: boolean; select: (id: string) => void
}) {
  return <section className="panel form-panel">
    <h2>{t('Recent runs')}</h2>
    {pending && !records && <p className="module-note">{t('Loading analyses…')}</p>}
    {records?.length === 0 && <p className="module-note">{t('No analyses recorded for this case.')}</p>}
    {!!records?.length && <ul className="record-list">{records.map(run => <li key={run.id}>
      <button className="text-button" type="button" onClick={() => select(run.id)}>{t(run.name)} · {formatTime(run.finished_at)}</button>
      <Status value={run.status} />
    </li>)}</ul>}
  </section>
}
