import {
  Activity, Archive, BriefcaseBusiness, ChartNoAxesCombined, CircleCheck, Clock3,
  FileSearch, Shield, ShieldAlert, ShieldCheck,
} from 'lucide-react'
import { lazy, Suspense } from 'react'
import { Empty, friendly, Records, timeFormat } from '../components/Records'
import { SystemStatus } from '../components/SystemStatus'
import type { Counts, DashboardData, Health, Integrity } from '../types/dashboard'
import { locale, t } from '../services/i18n'

const metrics = [
  { key: 'total_cases', label: 'Total cases', icon: BriefcaseBusiness, color: 'mint' },
  { key: 'total_evidence', label: 'Total evidence', icon: Archive, color: 'blue' },
  { key: 'completed_analyses', label: 'Completed analyses', icon: CircleCheck, color: 'mint' },
  { key: 'pending_analyses', label: 'Pending analyses', icon: Clock3, color: 'amber' },
  { key: 'verified_evidence', label: 'Verified evidence', icon: ShieldCheck, color: 'mint' },
  { key: 'unverified_evidence', label: 'Unverified evidence', icon: ShieldAlert, color: 'violet' },
] as const

const integrityLabels = [
  { key: 'verified', label: 'Verified', color: '#45e0bc' },
  { key: 'unverified', label: 'Unverified', color: '#779cff' },
  { key: 'modified', label: 'Modified', color: '#fdbb67' },
  { key: 'verification_failed', label: 'Verification failed', color: '#ff738d' },
] as const

const showDay = (value: string) => new Intl.DateTimeFormat(locale(), { month: 'short', day: 'numeric', timeZone: 'UTC' }).format(new Date(value))
const ActivityBars = lazy(() => import('../components/ActivityBars'))

function Metrics({ counts }: { counts?: Counts }) {
  return <section className="metrics" aria-label={t('Investigation totals')}>
    {metrics.map(({ key, label, icon: Icon, color }) => <article className="metric" key={key}>
      <div className={`metric-icon ${color}`}><Icon size={18} /></div>
      <strong>{counts ? counts[key].toLocaleString() : '—'}</strong>
      <span>{t(label)}</span>
    </article>)}
  </section>
}

function AnalysisChart({ points, days, setDays, pending }: {
  points?: DashboardData['analysis_activity']; days: number; setDays: (days: number) => void; pending: boolean
}) {
  const hasActivity = points?.some(point => point.count > 0)
  return <section className="panel chart-panel">
    <header className="panel-head">
      <div><h2><ChartNoAxesCombined size={16} />{t('Analysis activity')}</h2><p>{t('Completed analyses by day · UTC')}</p></div>
      <select aria-label={t('Analysis activity period')} value={days} onChange={event => setDays(Number(event.target.value))}>
        <option value={7}>{t('Last 7 days')}</option><option value={30}>{t('Last 30 days')}</option><option value={90}>{t('Last 90 days')}</option>
      </select>
    </header>
    <div className="chart-body">
      {hasActivity && points ? <Suspense fallback={<Empty icon={Activity} title={t('Loading analysis activity')} />}>
        <ActivityBars points={points} showDay={showDay} />
      </Suspense> : <div className="chart-empty">
        <Empty icon={Activity} title={points ? t('No analyses completed in this period') : pending ? t('Loading analysis activity') : t('Analysis activity unavailable')} />
        {points && <div className="chart-dates"><span>{showDay(points[0].date)}</span><span>{showDay(points[points.length - 1].date)}</span></div>}
      </div>}
    </div>
  </section>
}

function EvidenceIntegrity({ integrity }: { integrity?: Integrity }) {
  const total = integrity ? Object.values(integrity).reduce((sum, count) => sum + count, 0) : 0
  let angle = 0
  const stops = total && integrity ? integrityLabels.flatMap(({ key, color }) => {
    const start = angle
    angle += integrity[key] / total * 100
    return angle > start ? [`${color} ${start}% ${angle}%`] : []
  }) : []
  return <section className="panel chart-panel">
    <header className="panel-head"><div><h2><Shield size={16} />{t('Evidence integrity')}</h2><p>{t('Verification status across all cases')}</p></div></header>
    <div className="integrity-body">
      <div className="ring" style={stops.length ? { background: `conic-gradient(${stops.join(',')})` } : undefined}>
        <div><strong>{integrity ? total.toLocaleString() : '—'}</strong><span>{t('Total evidence')}</span></div>
      </div>
      <ul className="integrity-list">{integrityLabels.map(({ key, label, color }) => (
        <li key={key}><span className="legend-dot" style={{ backgroundColor: color }} /><span>{t(label)}</span><strong>{integrity ? integrity[key].toLocaleString(locale()) : '—'}</strong></li>
      ))}</ul>
    </div>
  </section>
}

export function Dashboard({ data, health, pending, days, setDays }: {
  data: DashboardData | null; health: Health | null; pending: boolean; days: number; setDays: (days: number) => void
}) {
  const cases = data?.cases.map(row => ({ id: row.id, primary: row.name, secondary: `${row.number} · ${timeFormat.format(new Date(row.created_at))} UTC`, status: row.status })) ?? []
  const evidence = data?.evidence.map(row => ({ id: row.id, primary: row.name, secondary: `${friendly(row.kind)} · ${timeFormat.format(new Date(row.acquired_at))} UTC`, status: row.integrity })) ?? []
  const analyses = data?.analyses.map(row => ({ id: row.id, primary: t(row.name), secondary: `${friendly(row.module)} · ${timeFormat.format(new Date(row.created_at))} UTC`, status: row.status })) ?? []
  const activity = data?.activity.map(row => ({ id: row.id, primary: t(row.action), secondary: `${timeFormat.format(new Date(row.occurred_at))} UTC`, status: row.outcome })) ?? []
  return <>
    <Metrics counts={data?.counts} />
    <div className="chart-grid">
      <AnalysisChart points={data?.analysis_activity.length === days ? data.analysis_activity : undefined} days={days} setDays={setDays} pending={pending} />
      <EvidenceIntegrity integrity={data?.integrity} />
    </div>
    <div className="record-grid">
      <Records title={t('Recent cases')} icon={BriefcaseBusiness} rows={cases} empty={t('No cases on record')} loaded={!!data} />
      <Records title={t('Recent evidence')} icon={Archive} rows={evidence} empty={t('No evidence on record')} loaded={!!data} />
      <Records title={t('Recent analyses')} icon={FileSearch} rows={analyses} empty={t('No analyses on record')} loaded={!!data} />
      <Records title={t('Recent activity')} icon={Activity} rows={activity} empty={t('No activity on record')} loaded={!!data} />
    </div>
    <SystemStatus health={health} pending={pending} />
  </>
}
