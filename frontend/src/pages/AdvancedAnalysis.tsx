import { useState, type FormEvent } from 'react'
import { AnalysisResult } from '../components/AnalysisResult'
import { RecentRuns } from '../components/RecentRuns'
import { Field, Notice, formatSize } from '../components/WorkspaceFields'
import { errorMessage, useResource } from '../hooks/useWorkspace'
import { workspaceApi } from '../services/workspace'
import type { AdvancedModule, AdvancedRequest, DiskEntries, DiskFormat, MemoryPlugin } from '../types/advanced'
import type { AnalysisRecord, EvidenceRecord } from '../types/workspace'
import { t } from '../services/i18n'

const engines: Record<AdvancedModule, string> = { disk: 'pytsk3', memory: 'Volatility 3', yara: 'yara-python' }
const memoryPlugins: [MemoryPlugin, string][] = [
  ['info', 'Windows information'], ['pslist', 'Process list'], ['pstree', 'Process tree'],
  ['netscan', 'Network objects (pool scan)'], ['netstat', 'Network sockets (live tables)'],
  ['modules', 'Loaded kernel modules'], ['dlllist', 'Loaded process DLLs'],
  ['cmdline', 'Process command lines'], ['cmdscan', 'Console command history'], ['process_review', 'Process review candidates'],
]

const normalizePath = (value: string) => value.replaceAll('\\', '/')

function sourceFolder(item: EvidenceRecord) {
  return normalizePath(item.original_path).split('/').slice(0, -1).join('/')
}

function matchingSegments(list: EvidenceRecord[], main: EvidenceRecord | undefined) {
  if (!main) return []
  const filename = main.filename || main.name
  if (!/\.e01$/i.test(filename)) return []
  const prefix = filename.slice(0, -3).toLowerCase()
  return list.filter(item => {
    const name = item.filename || item.name
    return item.id !== main.id && /^e\d\d$/i.test(name.slice(-3)) && name.slice(0, -3).toLowerCase() === prefix &&
      sourceFolder(main) === sourceFolder(item)
  }).sort((left, right) => (left.filename || left.name).localeCompare(right.filename || right.name))
}

function FileChecks({ title, files, selected, change, limit, disabled }: {
  title: string; files: EvidenceRecord[]; selected: string[]; change: (ids: string[]) => void; limit: number; disabled?: boolean
}) {
  return <fieldset className="selection-grid" disabled={disabled}>
    <legend>{title} · {selected.length}/{limit}</legend>
    {files.length === 0 && <p className="module-note">{t('No eligible files.')}</p>}
    {files.map(item => <label className="check-row" key={item.id}>
      <input type="checkbox" checked={selected.includes(item.id)} disabled={selected.length >= limit && !selected.includes(item.id)}
        onChange={event => change(event.target.checked ? [...selected, item.id] : selected.filter(id => id !== item.id))} />
      <span>{item.name}<small>{item.original_path} · {formatSize(item.size_bytes)}</small></span>
    </label>)}
  </fieldset>
}

export function AdvancedAnalysis({ module, caseId, refresh, changed }: {
  module: AdvancedModule; caseId: string; refresh: number; changed: () => void
}) {
  const [mainId, setMainId] = useState('')
  const [additional, setAdditional] = useState<string[]>([])
  const [targetIds, setTargetIds] = useState<string[]>([])
  const [ruleIds, setRuleIds] = useState<string[]>([])
  const [selectedFolder, setSelectedFolder] = useState('')
  const [plugin, setPlugin] = useState<MemoryPlugin>('info')
  const [format, setFormat] = useState<DiskFormat>('auto')
  const [entryScope, setEntryScope] = useState<DiskEntries>('all')
  const [recursive, setRecursive] = useState(true)
  const [offset, setOffset] = useState('')
  const [limit, setLimit] = useState(150)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<AnalysisRecord>()
  const [selectedRun, setSelectedRun] = useState('')
  const evidence = useResource(caseId, refresh, signal => workspaceApi.evidence(caseId, signal))
  const capabilities = useResource('advanced-capabilities', refresh, workspaceApi.advancedCapabilities)
  const history = useResource(caseId, refresh, signal => workspaceApi.history(caseId, module, 0, signal))
  const previous = useResource(selectedRun, refresh, signal => workspaceApi.analysis(selectedRun, signal))
  const display = selectedRun ? previous.data : result
  const files = evidence.data ?? []
  const main = files.find(item => item.id === mainId)
  const segments = format !== 'raw' ? matchingSegments(files, main) : []
  const isEwf = module === 'disk' && (format === 'ewf' || (format === 'auto' && /\.e01$/i.test(main?.filename || main?.name || '')))
  const ready = !!capabilities.data?.[module] && !(isEwf && !capabilities.data.ewf)
  const folderFiles = files.filter(item => item.kind === 'folder_file' && !ruleIds.includes(item.id))
  const folders = new Map<string, EvidenceRecord[]>()
  for (const item of folderFiles) {
    const root = normalizePath(item.original_path).split('/')[0]
    if (!root) continue
    const group = folders.get(root)
    if (group) group.push(item)
    else folders.set(root, [item])
  }
  const folderSelection = folders.get(selectedFolder) ?? []
  const canRun = module === 'yara' ? !!targetIds.length && !!ruleIds.length : !!main

  function addFolder() {
    const next = [...new Set([...targetIds, ...folderSelection.map(item => item.id)])]
    if (next.length > 40) {
      setError('This folder selection exceeds 40 files. Select a smaller set.')
      return
    }
    setTargetIds(next)
    setError('')
  }

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setSelectedRun('')
    setResult(undefined)
    try {
      const request: AdvancedRequest = module === 'disk'
        ? { evidence_ids: [mainId, ...additional], limit, format, recursive, entries: entryScope,
          offset_bytes: offset === '' ? undefined : Number(offset) }
        : module === 'memory'
          ? { evidence_ids: [mainId], limit, plugin }
          : { evidence_ids: targetIds, rule_ids: ruleIds, limit }
      setResult(await workspaceApi.advanced(caseId, module, request))
      changed()
    } catch (failure) {
      setError(errorMessage(failure))
    } finally {
      setBusy(false)
    }
  }

  return <div className="module-stack">
    <form className="panel form-panel" onSubmit={run}>
      <div className="section-title"><h2>{module === 'yara' ? t('Scan evidence') : t('Analyze an image')}</h2>
        {capabilities.data && <span className={`badge ${ready ? 'status-success' : 'status-failed'}`}>
          {engines[module]} · {t(capabilities.data[module] ? 'Detected' : 'Unavailable')}
        </span>}
      </div>
      <Notice error={error || evidence.error || capabilities.error || history.error || previous.error} />
      {capabilities.data && !ready && <p className="warning-list">
        {isEwf && !capabilities.data.ewf && t('E01 support also requires dissect.evidence.') + " "}
        {t('Install')} <code>backend/requirements-analysis.txt</code> {t('in the backend Python environment.')}
      </p>}
      {module === 'memory' && capabilities.data?.memory && !capabilities.data.memory_symbols &&
        <p className="module-note">{t('Volatility runs offline. Set FORENSICFLOW_VOLATILITY_SYMBOLS before starting the backend to use a local symbol directory.')}</p>}
      {module === 'yara' && <p className="module-note">{t('Select acquired files or a folder, then choose UTF-8 YARA rule files. A match is a finding to review.')}</p>}
      {evidence.pending && !evidence.data && <p className="module-note">{t('Loading evidence…')}</p>}
      <fieldset className="form-grid" disabled={busy}>
        {module !== 'yara' && <Field label={module === 'disk' ? t('Disk image or first E01 segment') : t('Windows memory image')}>
          <select required value={mainId} onChange={event => { setMainId(event.target.value); setAdditional([]) }}>
            <option value="">{t('Select an acquired image')}</option>
            {files.map(item => <option key={item.id} value={item.id}>{item.name} · {formatSize(item.size_bytes)}</option>)}
          </select>
        </Field>}
        {module === 'disk' && <>
          <Field label={t('Image format')}><select value={format} onChange={event => { setFormat(event.target.value as DiskFormat); setAdditional([]) }}>
            <option value="auto">{t('Detect automatically')}</option><option value="raw">RAW/DD</option><option value="ewf">E01</option>
          </select></Field>
          <Field label={t('Partition offset in bytes (optional)')}><input type="number" min={0} max={1024 ** 4} step={1} value={offset} onChange={event => setOffset(event.target.value)} /></Field>
          <Field label={t('Directory entries')}><select value={entryScope} onChange={event => setEntryScope(event.target.value as DiskEntries)}>
            <option value="all">{t('Allocated and deleted')}</option><option value="allocated">{t('Allocated only')}</option><option value="deleted">{t('Deleted only')}</option>
          </select></Field>
          <label className="check-row"><input type="checkbox" checked={recursive} onChange={event => setRecursive(event.target.checked)} />{t('Include subdirectories')}</label>
        </>}
        {module === 'memory' && <Field label={t('Volatility analysis')}><select value={plugin} onChange={event => setPlugin(event.target.value as MemoryPlugin)}>
          {memoryPlugins.map(([id, title]) => <option value={id} key={id}>{t(title)}</option>)}
        </select></Field>}
        <Field label={module === 'yara' ? t('Rule-match detail limit') : t('Record limit')}><input type="number" required min={1} max={500} value={limit || ''} onChange={event => setLimit(Number(event.target.value))} /></Field>
      </fieldset>
      {module === 'disk' && segments.length > 0 &&
        <FileChecks title={t('Additional E01 segments')} files={segments} selected={additional} change={setAdditional} limit={7} disabled={busy} />}
      {module === 'yara' && <>
        {folders.size > 0 && <div className="action-row">
          <Field label={t('Acquired folder')}><select disabled={busy} value={selectedFolder} onChange={event => setSelectedFolder(event.target.value)}>
            <option value="">{t('Select a folder')}</option>{[...folders.keys()].map(folder => <option key={folder}>{folder}</option>)}
          </select></Field>
          <button className="button" type="button" onClick={addFolder} disabled={busy || !folderSelection.length}>{t('Add folder files')}</button>
        </div>}
        <FileChecks title={t('Files to scan')} files={files.filter(item => !ruleIds.includes(item.id))} selected={targetIds} change={setTargetIds} limit={40} disabled={busy} />
        <FileChecks title={t('YARA rules')} files={files.filter(item => !targetIds.includes(item.id))} selected={ruleIds} change={setRuleIds} limit={8} disabled={busy} />
      </>}
      <div className="action-row">
        <button className="button primary" disabled={busy || !ready || !canRun}>{busy ? t('Analyzing…') : module === 'yara' ? t('Run YARA scan') : t('Run analysis')}</button>
        <a className="button" href={`#evidence?case=${caseId}`}>{t('Acquire files')}</a>
      </div>
    </form>
    {display && <section className="panel form-panel"><AnalysisResult key={display.id} record={display} /></section>}
    <RecentRuns records={history.data} pending={history.pending} select={setSelectedRun} />
  </div>
}
