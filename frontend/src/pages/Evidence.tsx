import { useState, type FormEvent } from 'react'
import { Archive } from 'lucide-react'
import { Empty, friendly } from '../components/Records'
import { DigestList, Field, Notice, Status, formatSize, formatTime } from '../components/WorkspaceFields'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { workspaceApi } from '../services/workspace'
import { evidenceKinds, type CaseRecord, type EvidenceKind, type Verification } from '../types/workspace'
import { t } from '../services/i18n'

export function Evidence({ investigation, refresh, changed }: {
  investigation: CaseRecord; refresh: number; changed: () => void
}) {
  const [kind, setKind] = useState<EvidenceKind>('file')
  const [files, setFiles] = useState<File[]>([])
  const [inputKey, setInputKey] = useState(0)
  const [owner, setOwner] = useState(investigation.investigator)
  const [method, setMethod] = useState('Browser file copy')
  const [description, setDescription] = useState('')
  const [name, setName] = useState('')
  const [original, setOriginal] = useState('')
  const [progress, setProgress] = useState('')
  const [uploading, setUploading] = useState(false)
  const [errors, setErrors] = useState<string[]>([])
  const [message, setMessage] = useState('')
  const [verifying, setVerifying] = useState('')
  const [verification, setVerification] = useState<Verification>()
  const list = useResource(investigation.id, refresh, signal => workspaceApi.evidence(investigation.id, signal))

  function selectKind(value: EvidenceKind) {
    setKind(value)
    setFiles([])
    setName('')
    setOriginal('')
    setInputKey(key => key + 1)
  }

  async function acquire(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!files.length) return
    setUploading(true)
    setErrors([])
    setMessage('')
    const failures: string[] = []
    const retry: File[] = []
    const single = files.length === 1 && kind !== 'folder_file'
    try {
      for (const [index, file] of files.entries()) {
        const source = file.webkitRelativePath || file.name
        setProgress(t('Importing {0} of {1} · {2}', index + 1, files.length, source))
        try {
          await workspaceApi.acquire(investigation.id, file, {
            filename: file.name, name: single && name.trim() ? name.trim() : file.name.trim().slice(0, 200) || 'Unnamed file',
            source_path: single && original.trim() ? original.trim() : source, kind, investigator: owner,
            acquisition_method: method, description, source_modified_at: new Date(file.lastModified).toISOString(),
          })
        } catch (failure) {
          retry.push(file)
          failures.push(`${source} · ${t(errorMessage(failure))}`)
        }
      }
      const saved = files.length - retry.length
      setFiles(retry)
      setErrors(failures)
      if (saved) {
        setMessage(t('Acquired {0} {1}.', saved, saved === 1 ? 'file' : 'files'))
        changed()
      }
      if (!retry.length) {
        setName('')
        setOriginal('')
      }
      setInputKey(key => key + 1)
    } finally {
      setUploading(false)
      setProgress('')
    }
  }

  async function verify(id: string) {
    setVerifying(id)
    setErrors([])
    setMessage('')
    try {
      setVerification(await workspaceApi.verify(id))
      changed()
    } catch (failure) { setErrors([errorMessage(failure)]) }
    finally { setVerifying('') }
  }

  return <div className="module-stack">
    <Notice error={list.error} message={message} />
    {errors.length > 0 && <ul role="alert" className="error-banner error-list">{errors.map((error, index) => <li key={index}>{error}</li>)}</ul>}
    <form className="panel form-panel" onSubmit={acquire}>
      <h2>{t('Acquire evidence')}</h2>
      <p className="module-note">{t('Select local files or a directory. Directory files become individual records with their relative source paths.')}</p>
      <fieldset className="form-grid" disabled={uploading}>
        <Field label={t('Evidence type')}><select value={kind} onChange={event => selectKind(event.target.value as EvidenceKind)}>{evidenceKinds.map(value =>
          <option key={value} value={value}>{value === 'folder_file' ? t('Folder') : friendly(value)}</option>
        )}</select></Field>
        <Field label={kind === 'folder_file' ? t('Select folder') : t('Select files')}>
          <input key={inputKey} type="file" multiple ref={input => { if (input && kind === 'folder_file') input.setAttribute('webkitdirectory', '') }}
            onChange={event => { setFiles(Array.from(event.target.files ?? [])); setName(''); setOriginal('') }} />
        </Field>
        <Field label={t('Investigator')}><input value={owner} onChange={event => setOwner(event.target.value)} maxLength={150} required /></Field>
        <Field label={t('Acquisition method')}><input value={method} onChange={event => setMethod(event.target.value)} maxLength={150} required /></Field>
        {files.length === 1 && kind !== 'folder_file' && <>
          <Field label={t('Evidence name (optional)')}><input value={name} onChange={event => setName(event.target.value)} maxLength={200} placeholder={files[0].name} /></Field>
          <Field label={t('Original source path (optional)')}><input value={original} onChange={event => setOriginal(event.target.value)} maxLength={1024} placeholder={files[0].name} /></Field>
        </>}
        <Field label={t('Description')}><textarea value={description} onChange={event => setDescription(event.target.value)} maxLength={500} /></Field>
      </fieldset>
      <div className="action-row"><button className="button primary" disabled={uploading || !files.length}>{uploading ? t('Acquiring…') : files.length ? t('Acquire {0} {1}', files.length, files.length === 1 ? 'file' : 'files') : t('Acquire files')}</button>{progress && <span role="status" className="module-note">{progress}</span>}</div>
    </form>
    <section className="panel form-panel"><h2>{t('Evidence records')}</h2>
      {list.pending && !list.data && <p className="module-note" role="status">{t('Loading evidence…')}</p>}
      {list.data?.length === 0 && <Empty icon={Archive} title={t('No evidence acquired')} />}
      {!!list.data?.length && <ul className="evidence-list">{list.data.map(row => <li key={row.id}>
        <div className="section-title"><div><h3>{row.name}</h3><p className="module-note">{friendly(row.kind)} · {formatSize(row.size_bytes)} · {formatTime(row.acquired_at)}</p></div><Status value={row.integrity.toUpperCase()} /></div>
        <details><summary>{t('Acquisition details')}</summary>
          <dl className="fact-list"><div><dt>{t('Evidence ID')}</dt><dd>{row.id}</dd></div><div><dt>{t('Original source')}</dt><dd>{row.original_path}</dd></div>
            <div><dt>{t('Acquisition method')}</dt><dd>{row.acquisition_method}</dd></div><div><dt>{t('Investigator')}</dt><dd>{row.investigator}</dd></div>
            <div><dt>{t('Description')}</dt><dd>{row.description || t('None')}</dd></div>
          </dl><DigestList values={{ sha256: row.sha256, md5: row.md5 }} />
        </details>
        <div className="action-row">
          <button className="button" disabled={!!verifying} onClick={() => void verify(row.id)}>{verifying === row.id ? t('Verifying…') : t('Verify working copy')}</button>
          <a className="button" href={`#custody?case=${investigation.id}&evidence=${row.id}`}>{t('Chain of custody')}</a>
        </div>
        {verification?.evidence_id === row.id && <div className="verification-result" role="status">
          <Status value={verification.status.toUpperCase()} />
          <DigestList values={{ 'Expected SHA-256': verification.expected, 'Observed SHA-256': verification.observed ?? 'Unavailable' }} />
        </div>}
      </li>)}</ul>}
    </section>
  </div>
}
