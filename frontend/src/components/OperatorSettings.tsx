import { useState, type FormEvent } from 'react'
import { Field, Notice } from './WorkspaceFields'
import { savedOperator, saveOperator } from '../services/operator'
import { t } from '../services/i18n'

export function OperatorSettings() {
  const [name, setName] = useState(savedOperator)
  const [message, setMessage] = useState('')
  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const operator = name.trim()
    saveOperator(operator)
    setName(operator)
    setMessage(operator ? 'Operator name saved.' : 'Operator name cleared.')
  }
  return <form className="panel form-panel" onSubmit={save}>
    <h2>{t('Custody operator')}</h2>
    <p className="module-note">{t('This browser supplies the name on future analysis entries. It is a declared name.')}</p>
    <Field label={t('Operator name')}><input value={name} maxLength={150} onChange={event => { setName(event.target.value); setMessage('') }} /></Field>
    <div className="action-row"><button className="button primary">{t('Save operator')}</button></div>
    <Notice message={message} />
  </form>
}
