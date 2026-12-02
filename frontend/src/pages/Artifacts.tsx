import { useState, type FormEvent } from 'react'
import { AnalysisResult } from '../components/AnalysisResult'
import { Field, Notice } from '../components/WorkspaceFields'
import { RecentRuns } from '../components/RecentRuns'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { workspaceApi } from '../services/workspace'
import type { ArtifactKind, ArtifactModule } from '../types/artifacts'
import type { AnalysisRecord } from '../types/workspace'
import { t } from '../services/i18n'

const kinds: Record<ArtifactModule, { id: ArtifactKind; label: string }[]> = {
  windows: [
    { id: 'registry', label: 'Registry hive' }, { id: 'evtx', label: 'Windows event log (.evtx)' },
    { id: 'prefetch', label: 'Prefetch (.pf)' }, { id: 'lnk', label: 'Shortcut (.lnk)' },
    { id: 'recycle', label: 'Recycle Bin index ($I)' }, { id: 'live_registry', label: 'Live local Registry' },
    { id: 'live_events', label: 'Live local event log' },
  ],
  usb: [{ id: 'registry', label: 'SYSTEM Registry hive' }, { id: 'live_registry', label: 'Live local USB Registry' }],
  browser: [{ id: 'browser', label: 'Browser profile artifact' }],
}

const hints = {
  windows: 'Analyze acquired Registry hives, EVTX files, Prefetch files, shortcuts or Recycle Bin indexes.',
  usb: 'Inspect USB and USBSTOR device instances. Connection dates are shown only where the source provides them.',
  browser: 'Select a copied History, Cookies, Bookmarks or Firefox Places database. Cookie metadata is limited to fields such as domain, name and expiry.',
}

export function Artifacts({ module, caseId, refresh, changed }: {
  module: ArtifactModule; caseId: string; refresh: number; changed: () => void
}) {
  const [kind, setKind] = useState<ArtifactKind>(kinds[module][0].id)
  const [id, setId] = useState('')
  const [walId, setWalId] = useState('')
  const [hive, setHive] = useState('auto')
  const [browser, setBrowser] = useState('auto')
  const [channel, setChannel] = useState('system')
  const [limit, setLimit] = useState(100)
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<AnalysisRecord>()
  const [selectedRun, setSelectedRun] = useState('')
  const live = kind.startsWith('live_')
  const evidence = useResource(caseId, refresh, signal => workspaceApi.evidence(caseId, signal))
  const capabilities = useResource('artifact-capabilities', refresh, workspaceApi.artifactCapabilities)
  const history = useResource(caseId, refresh, signal => workspaceApi.history(caseId, module, 0, signal))
  const previous = useResource(selectedRun, refresh, signal => workspaceApi.analysis(selectedRun, signal))
  const files = evidence.data ?? []
  const main = files.find(item => item.id === id)
  const normalizePath = (path: string) => path.replaceAll('\\', '/')
  const companions = module === 'browser' && main?.filename ? files.filter(item =>
    item.filename === main.filename + '-wal' && normalizePath(item.original_path) === normalizePath(main.original_path) + '-wal'
  ) : []
  const displayed = selectedRun ? previous.data : result

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setSelectedRun('')
    setResult(undefined)
    try {
      const analysis = await workspaceApi.artifact(caseId, module, {
        kind, limit, hive, channel, browser, confirm_live: confirmed,
        evidence_id: live ? undefined : id, wal_id: walId || undefined,
      })
      setResult(analysis)
      changed()
    } catch (failure) { setError(errorMessage(failure)) }
    finally { setBusy(false) }
  }

  return <div className="module-stack">
    <form className="panel form-panel" onSubmit={run}>
      <h2>{t('Analyze an artifact')}</h2>
      <p className="module-note">{t(hints[module])}</p>
      <Notice error={error || evidence.error || capabilities.error || history.error || previous.error} />
      <fieldset className="form-grid" disabled={busy}>
        {module !== 'browser' && <Field label={t('Artifact type')}><select value={kind} onChange={event => {
          setKind(event.target.value as ArtifactKind); setConfirmed(false); setId(''); setWalId('')
        }}>{kinds[module].map(item => <option key={item.id} value={item.id}
          disabled={item.id.startsWith('live_') && !capabilities.data?.live_windows}>{t(item.label)}</option>)}</select></Field>}
        {!live && <Field label={t('Acquired evidence file')}><select value={id} required onChange={event => { setId(event.target.value); setWalId('') }}>
          <option value="">{t('Select an evidence file')}</option>
          {files.filter(item => module !== 'browser' || !item.filename?.endsWith('-wal')).map(item =>
            <option key={item.id} value={item.id}>{item.name} · {item.original_path}</option>)}
        </select></Field>}
        {module === 'windows' && kind === 'registry' && <Field label={t('Registry hive type')}>
          <select value={hive} onChange={event => setHive(event.target.value)}>
            <option value="auto">{t('Detect automatically')}</option><option value="system">SYSTEM</option>
            <option value="software">SOFTWARE</option><option value="sam">SAM</option><option value="ntuser">NTUSER.DAT</option>
          </select>
        </Field>}
        {kind === 'live_events' && <Field label={t('Windows log')}><select value={channel} onChange={event => setChannel(event.target.value)}>
          <option value="system">{t('System')}</option><option value="application">{t('Application')}</option><option value="security">{t('Security')}</option>
          <option value="setup">{t('Setup')}</option><option value="forwarded">{t('Forwarded Events')}</option>
        </select></Field>}
        {module === 'browser' && <>
          <Field label={t('Browser')}><select value={browser} onChange={event => setBrowser(event.target.value)}>
            <option value="auto">{t('Detect automatically')}</option><option value="chrome">Chrome</option>
            <option value="edge">Edge</option><option value="firefox">Firefox</option>
          </select></Field>
          {companions.length > 0 && <Field label={t('WAL companion (optional)')}><select value={walId} onChange={event => setWalId(event.target.value)}>
            <option value="">{t('No WAL companion')}</option>{companions.map(item => <option value={item.id} key={item.id}>{item.name}</option>)}
          </select></Field>}
        </>}
        {['registry', 'live_registry', 'evtx', 'live_events', 'browser'].includes(kind) && <Field label={t('Record limit per source')}>
          <input type="number" min={1} max={250} required value={limit || ''} onChange={event => setLimit(Number(event.target.value))} />
        </Field>}
        {live && <label className="check-row"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)} />
          {t('Read the selected data from this Windows host and save the findings to this case.')}
        </label>}
      </fieldset>
      {module !== 'browser' && capabilities.data?.live_windows === false && <p className="module-note">{t('Live analysis requires Windows. Offline artifact analysis is available here.')}</p>}
      <div className="action-row">
        <button className="button primary" disabled={busy || (live ? !confirmed : !id)}>{busy ? t('Analyzing…') : t('Run analysis')}</button>
        {!live && <a className="button" href={`#evidence?case=${caseId}`}>{t('Acquire an artifact')}</a>}
      </div>
    </form>
    {displayed && <section className="panel form-panel"><AnalysisResult key={displayed.id} record={displayed} /></section>}
    <RecentRuns records={history.data} pending={history.pending} select={setSelectedRun} />
  </div>
}
