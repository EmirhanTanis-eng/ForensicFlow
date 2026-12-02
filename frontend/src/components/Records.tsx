import type { LucideIcon } from 'lucide-react'
import { locale, t } from '../services/i18n'

const timeFormats = Object.fromEntries(['tr-TR', 'en-GB'].map(code => [code, new Intl.DateTimeFormat(code, {
  dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC',
})]))
export const timeFormat = { format: (value: Date) => timeFormats[locale()].format(value) }

export function friendly(value: string) {
  return t(value.toLowerCase().replaceAll('_', ' ').replace(/^./, character => character.toUpperCase()))
}

export function Empty({ icon: Icon, title, detail }: { icon: LucideIcon; title: string; detail?: string }) {
  return <div className="empty">
    <span className="empty-icon"><Icon size={21} /></span>
    <strong>{title}</strong>
    {detail && <span>{detail}</span>}
  </div>
}

type Row = { id: string; primary: string; secondary?: string; status: string }

export function Records({ title, icon: Icon, rows, empty, loaded }: {
  title: string; icon: LucideIcon; rows: Row[]; empty: string; loaded: boolean
}) {
  return <section className="panel records">
    <header className="panel-head"><h2><Icon size={16} />{title}</h2>{loaded && <span className="panel-meta">{t('Latest {0}', rows.length)}</span>}</header>
    {rows.length ? <ul className="record-list">{rows.map(row => (
      <li key={row.id}>
        <div><strong>{row.primary}</strong>{row.secondary && <small>{row.secondary}</small>}</div>
        <span className="badge">{friendly(row.status)}</span>
      </li>
    ))}</ul> : <Empty icon={Icon} title={loaded ? empty : t('Records unavailable')} />}
  </section>
}
