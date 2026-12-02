import { Server } from 'lucide-react'
import type { Health } from '../types/dashboard'
import { t } from '../services/i18n'

function StatusRow({ label, detail, tone }: { label: string; detail: string; tone?: 'good' | 'bad' }) {
  return <li><span>{label}</span><span className={`system-value ${tone ?? ''}`}>{detail}</span></li>
}

export function SystemStatus({ health, pending }: { health: Health | null; pending: boolean }) {
  const unknown = t(pending ? 'Checking' : 'Unavailable')
  return <section className="panel">
    <header className="panel-head"><h2><Server size={16} />{t('System status')}</h2><span className="panel-meta">{health?.platform ?? t('Local services')}</span></header>
    <ul className="system-list">
      <StatusRow label="API" detail={health ? t('Available') : unknown} tone={health ? 'good' : pending ? undefined : 'bad'} />
      <StatusRow label={t('SQLite database')} detail={health?.database === 'available' ? t('Available') : unknown} tone={health?.database === 'available' ? 'good' : pending ? undefined : 'bad'} />
      {health?.tools.map(tool => <StatusRow key={tool.name} label={tool.name} detail={tool.available ? t('Detected') : t('Not detected')} />)}
    </ul>
  </section>
}
