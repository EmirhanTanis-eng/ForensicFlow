import { useState, type FormEvent } from 'react'
import { ArrowDown, ArrowUpRight, LogIn } from 'lucide-react'
import { LanguageSwitch } from '../components/LanguageSwitch'
import { navigation } from '../layouts/navigation'
import { signIn } from '../services/auth'
import { t } from '../services/i18n'

const descriptions: Record<string, string> = {
  dashboard: 'Track open cases, recent analysis runs and evidence integrity at a glance.',
  cases: 'Create cases, assign an examiner and review linked evidence, history and reports.',
  evidence: 'Acquire a local file or folder, keep a working copy and verify its SHA-256 digest.',
  hash: 'Calculate file digests, compare two values and export the results.',
  file: 'Identify file types, review metadata and inspect sampled strings from a working copy.',
  windows: 'Read Windows Registry hives, event logs, Prefetch, shortcuts and Recycle Bin records.',
  usb: 'Review USB device identifiers and connection records present in the Windows source.',
  browser: 'Examine copied Chrome, Edge or Firefox history, bookmarks and cookie metadata.',
  disk: 'Browse partitions, supported file systems and directory entries in RAW or E01 images.',
  memory: 'Use offline Volatility analysis to examine processes, modules and network records in a Windows memory image.',
  timeline: 'Merge evidence timestamps into a case timeline, then filter or export the results.',
  yara: 'Apply supplied YARA rules to acquired files and review the matches by file.',
  custody: 'Record evidence transfers, access and storage, and verify the recorded hash links.',
  reports: 'Generate and download PDF or DOCX reports for an investigation.',
  activity: 'Review recent case, evidence, analysis and report operations.',
  settings: 'Change the interface language, set the custody operator and check local services.',
}

export function Login({ onSignIn, sessionError }: { onSignIn: () => void; sessionError: string }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setPending(true)
    setError('')
    try {
      await signIn(username.trim(), password)
      setPassword('')
      onSignIn()
    } catch (cause) {
      setError(cause instanceof TypeError ? 'Could not reach the local API. Make sure FORENSICFLOW is running.'
        : cause instanceof Error ? cause.message : 'Sign-in failed.')
    } finally {
      setPending(false)
    }
  }

  return <div className="welcome">
    <header className="welcome-top">
      <a className="brand welcome-brand" href="#welcome"><img src="/mark.svg" width="40" height="40" alt="" />
        <div><strong>FORENSIC<span>FLOW</span></strong><small>{t('Investigation platform')}</small></div>
      </a>
      <LanguageSwitch />
    </header>
    <main id="welcome" className="welcome-main">
      <div className="welcome-hero">
        <div className="welcome-intro">
          <h1>{t('Digital forensics workspace')}</h1>
          <p>{t('Manage investigations, verify evidence and turn stored findings into a case report.')}</p>
          <a href="#module-guide" className="button"><ArrowDown size={16} />{t('Explore the pages')}</a>
        </div>
        <form className="panel form-panel sign-in" onSubmit={submit}>
          <div className="sign-in-title"><span className="metric-icon mint"><LogIn size={18} /></span><h2>{t('Sign in')}</h2></div>
          {(error || sessionError) && <p className="error-banner" role="alert">{t(error || sessionError)}</p>}
          <label className="form-field"><span>{t('Username')}</span><input name="username" autoComplete="username" value={username}
            onChange={event => setUsername(event.currentTarget.value)} required maxLength={128} /></label>
          <label className="form-field"><span>{t('Password')}</span><input name="password" type="password" autoComplete="current-password"
            value={password} onChange={event => setPassword(event.currentTarget.value)} required maxLength={256} /></label>
          <button type="submit" className="button primary" disabled={pending}>{t(pending ? 'Signing in…' : 'Sign in')}</button>
        </form>
      </div>
      <section id="module-guide" className="module-guide" aria-labelledby="module-guide-title">
        <div className="guide-heading"><h2 id="module-guide-title">{t('Page guide')}</h2>
          <p>{t('Screenshots show an example workspace with synthetic cases and evidence.')}</p></div>
        {navigation.map(group => <section className="guide-group" key={group.title}>
          <h3>{t(group.title)}</h3>
          <div className="guide-grid">{group.links.map(({ id, label, icon: Icon }) => <article className="guide-card panel" key={id}>
            <a className="guide-image" href={`/guide/${id}.webp`} target="_blank" rel="noreferrer"
              aria-label={t('Open screenshot of {0}', t(label))}>
              <img src={`/guide/${id}.webp`} width="1200" height="750" loading="lazy" alt={t('Screenshot of {0}', t(label))} />
              <ArrowUpRight size={15} aria-hidden="true" />
            </a>
            <div className="guide-card-body"><h4><Icon size={17} />{t(label)}</h4><p>{t(descriptions[id])}</p></div>
          </article>)}</div>
        </section>)}
      </section>
    </main>
  </div>
}
