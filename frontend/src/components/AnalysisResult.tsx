import { DigestList, Status, formatSize, formatTime } from './WorkspaceFields'
import { friendly } from './Records'
import type { AnalysisRecord, FileInspection } from '../types/workspace'
import { ArtifactResultView } from './ArtifactResult'
import type { ArtifactResult } from '../types/artifacts'
import { t } from '../services/i18n'

const timestampLabels: Record<string, string> = {
  source_modified_at: 'Source modified (browser reported)',
  copy_created_at: 'Working copy created',
  copy_modified_at: 'Working copy modified',
  copy_accessed_at_before_read: 'Working copy last accessed before inspection',
}

function Inspection({ result }: { result: FileInspection }) {
  return <>
    <dl className="fact-list">
      <div><dt>{t('Filename')}</dt><dd>{result.filename}</dd></div>
      <div><dt>{t('Detected type')}</dt><dd>{result.signature}</dd></div>
      <div><dt>{t('Header bytes')}</dt><dd><code>{result.signature_hex || t('Empty file')}</code></dd></div>
      <div><dt>{t('Detected MIME')}</dt><dd>{result.mime}</dd></div>
      <div><dt>{t('Extension MIME')}</dt><dd>{result.extension_mime || t('Unknown')}</dd></div>
      <div><dt>{t('Extension')}</dt><dd>{result.extension || t('None')}</dd></div>
      <div><dt>{t('Size')}</dt><dd>{formatSize(result.size_bytes)}</dd></div>
      <div><dt>{t('Acquisition SHA-256')}</dt><dd>{result.integrity_match ? t('Matches') : t('Mismatch')}</dd></div>
      {Object.entries(result.timestamps).map(([key, value]) => <div key={key}><dt>{timestampLabels[key] ? t(timestampLabels[key]) : friendly(key)}</dt><dd>{formatTime(value)}</dd></div>)}
    </dl>
    {result.alerts.length > 0 && <ul className="warning-list">{result.alerts.map(alert => <li key={alert}>{alert}</li>)}</ul>}
    <h4>{t('File hashes')}</h4><DigestList values={result.hashes} />
    <h4>{t('Metadata and EXIF')}</h4>
    <p className="module-note">EXIF {friendly(result.exif_status).toLowerCase()}</p>
    {Object.keys(result.metadata).length > 0 && <pre className="metadata">{JSON.stringify(result.metadata, null, 2)}</pre>}
    <h4>{t('Extracted strings')}</h4>
    <p className="module-note">{t('Scanned {0}. Up to {1} sampled strings.', formatSize(result.strings_bytes_scanned), result.strings_limit)}</p>
    {result.strings.length > 0 ? <div className="table-scroll"><table className="workspace-table">
      <thead><tr><th>{t('Offset')}</th><th>{t('Encoding')}</th><th>{t('Text')}</th></tr></thead>
      <tbody>{result.strings.map(item => <tr key={`${item.offset}-${item.encoding}`}><td>{item.offset}</td><td>{item.encoding}</td><td><code>{item.text}</code></td></tr>)}</tbody>
    </table></div> : <p className="module-note">{t('No strings found in the sampled bytes.')}</p>}
  </>
}

export function AnalysisResult({ record, title }: { record: AnalysisRecord; title?: string }) {
  const result = record.result
  return <article className="analysis-result">
    <div className="section-title"><div><h3>{title || t(record.name)}</h3><p className="module-note">{formatTime(record.finished_at)}</p></div><Status value={record.status} /></div>
    {record.error && <p className="warning-list">{record.error}</p>}
    {record.module === 'file' && result?.hashes != null && <Inspection result={result as unknown as FileInspection} />}
    {record.module === 'hash' && result?.hashes != null && <DigestList values={result.hashes as Record<string, string>} />}
    {['windows', 'usb', 'browser', 'disk', 'memory', 'yara'].includes(record.module) && Array.isArray(result?.rows) &&
      <ArtifactResultView result={result as unknown as ArtifactResult} windows={record.module === 'windows'} usb={record.module === 'usb'} />}
    {record.module === 'verification' && result && <>
      <Status value={String(result.status)} />
      <DigestList values={{ 'Expected SHA-256': String(result.expected), 'Observed SHA-256': String(result.observed ?? 'Unavailable') }} />
    </>}
  </article>
}
