import { Languages } from 'lucide-react'
import { setLanguage, t, useLanguage, type Language } from '../services/i18n'

const choices: { id: Language; label: string }[] = [{ id: 'tr', label: 'Türkçe' }, { id: 'en', label: 'English' }]

export function LanguageSwitch() {
  const language = useLanguage()
  return <div className="language-switch" role="group" aria-label={t('Interface language')}>
    <Languages size={17} aria-hidden="true" />
    {choices.map(choice => <button className="button" key={choice.id} type="button" lang={choice.id}
      aria-pressed={language === choice.id} onClick={() => setLanguage(choice.id)}>{choice.label}</button>)}
  </div>
}
