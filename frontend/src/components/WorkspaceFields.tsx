import type { ReactNode } from 'react'
import { friendly, timeFormat } from './Records'
import type { CaseRecord } from '../types/workspace'
import { locale, t } from '../services/i18n'

export function formatTime(value: string | null) {
  return value ? `${timeFormat.format(new Date(value))} UTC` : t('Unavailable')
}

export function utcLabel(value: string | null) {
  return value ? value.replace('T', ' ').replace(/Z$|\+00:00$/, ' UTC') : t('Time unavailable')
}

export function formatSize(bytes: number) {
  return `${bytes.toLocaleString(locale())} B`
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="form-field"><span>{label}</span>{children}</label>
}

export function DigestList({ values }: { values: Record<string, string> }) {
  return <dl className="fact-list">{Object.entries(values).map(([name, hash]) =>
    <div key={name}><dt>{name.toUpperCase()}</dt><dd><code>{hash}</code></dd></div>
  )}</dl>
}

export function CasePicker({ cases, selected, change }: {
  cases: CaseRecord[]; selected: string; change: (id: string) => void
}) {
  return <Field label={t('Investigation case')}><select value={selected} onChange={event => change(event.currentTarget.value)} required>
    <option value="">{t('Select a case')}</option>
    {cases.map(record => <option key={record.id} value={record.id}>{record.number} · {record.name}</option>)}
  </select></Field>
}

export function Status({ value }: { value: string }) {
  return <span className={`badge status-${value.toLowerCase()}`}>{friendly(value)}</span>
}

export function Notice({ error, message }: { error?: string; message?: string }) {
  return <>{error && <p role="alert" className="error-banner">{t(error)}</p>}{message && <p role="status" className="success-banner">{t(message)}</p>}</>
}
