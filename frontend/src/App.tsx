import { useEffect, useState } from 'react'
import { ChevronRight, LogOut, Menu, RefreshCw, X } from 'lucide-react'
import { timeFormat } from './components/Records'
import { SystemStatus } from './components/SystemStatus'
import { findPage, navigation } from './layouts/navigation'
import { useDashboard } from './hooks/useDashboard'
import { Dashboard } from './pages/Dashboard'
import { ActivityLog } from './pages/ActivityLog'
import { Cases } from './pages/Cases'
import { Investigations } from './pages/Investigations'
import { OperatorSettings } from './components/OperatorSettings'
import { LanguageSwitch } from './components/LanguageSwitch'
import { Login } from './pages/Login'
import { currentSession, onExpiredSession, signOut } from './services/auth'
import { t, useLanguage } from './services/i18n'

const currentRoute = () => {
  const [path, query] = window.location.hash.slice(1).split('?')
  const params = new URLSearchParams(query)
  return { page: findPage(path), caseId: params.get('case') ?? '', evidenceId: params.get('evidence') ?? '' }
}

export default function App() {
  useLanguage()
  const [signedIn, setSignedIn] = useState<boolean | null>(null)
  const [sessionError, setSessionError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(8000)])
    void currentSession(signal).then(
      session => { if (!controller.signal.aborted) setSignedIn(session.authenticated) },
      () => {
        if (controller.signal.aborted) return
        setSessionError('Could not reach the local API. Make sure FORENSICFLOW is running.')
        setSignedIn(false)
      },
    )
    const unsubscribe = onExpiredSession(() => setSignedIn(false))
    return () => { controller.abort(); unsubscribe() }
  }, [])

  if (signedIn === null) return <main className="session-loading"><p role="status">{t('Checking session…')}</p></main>
  if (!signedIn) return <Login sessionError={sessionError} onSignIn={() => {
    if (!navigation.some(group => group.links.some(link => link.id === window.location.hash.slice(1).split('?')[0]))) {
      window.history.replaceState(null, '', '#dashboard')
    }
    setSessionError('')
    setSignedIn(true)
    window.scrollTo(0, 0)
  }} />
  return <Workspace onSignOut={() => { setSignedIn(false); window.scrollTo(0, 0) }} />
}

function Workspace({ onSignOut }: { onSignOut: () => void }) {
  const [{ page, caseId, evidenceId }, setRoute] = useState(currentRoute)
  const [drawer, setDrawer] = useState(false)
  const [days, setDays] = useState(7)
  const [refresh, setRefresh] = useState(0)
  const [signingOut, setSigningOut] = useState(false)
  const [signOutError, setSignOutError] = useState('')
  const { data, health, pending, error, checkedAt, reload } = useDashboard(days)
  function changed() { setRefresh(value => value + 1); reload() }
  async function leave() {
    setSignOutError('')
    setSigningOut(true)
    try {
      await signOut()
      onSignOut()
    } catch {
      setSignOutError('Could not sign out. Try again.')
    } finally {
      setSigningOut(false)
    }
  }

  useEffect(() => {
    const update = () => { setRoute(currentRoute()); setDrawer(false); window.scrollTo(0, 0) }
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])

  const isDashboard = page.id === 'dashboard'

  return <div className="app-shell" onKeyDown={event => { if (event.key === 'Escape') setDrawer(false) }}>
    <a className="skip-link" href="#main-content" onClick={event => { event.preventDefault(); document.getElementById('main-content')?.focus() }}>{t('Skip to content')}</a>
    {drawer && <button className="drawer-backdrop" onClick={() => setDrawer(false)} aria-label={t('Close navigation')} />}
    <aside id="sidebar" className={`sidebar ${drawer ? 'drawer-open' : ''}`}>
      <a className="brand" href="#dashboard" onClick={() => setDrawer(false)}>
        <img src="/mark.svg" width="38" height="38" alt="" />
        <div><strong>FORENSIC<span>FLOW</span></strong><small>{t('Investigation platform')}</small></div>
      </a>
      <button className="icon-button drawer-close" onClick={() => setDrawer(false)} aria-label={t('Close navigation')}><X size={20} /></button>
      <nav aria-label={t('Workspace')}>{navigation.map(group => <div className="nav-group" key={group.title}>
        <p>{t(group.title)}</p>
        {group.links.map(({ id, label, icon: Icon }) => (
          <a key={id} href={`#${id}`} aria-current={id === page.id ? 'page' : undefined} onClick={() => setDrawer(false)}><Icon size={16} />{t(label)}</a>
        ))}
      </div>)}</nav>
      <footer className="sidebar-footer"><span className="environment-dot" />{t('Local workspace')}</footer>
    </aside>
    <div className="workspace">
      <header className="topbar">
        <button className="icon-button drawer-toggle" onClick={() => setDrawer(true)} aria-label={t('Open navigation')} aria-controls="sidebar" aria-expanded={drawer}><Menu size={21} /></button>
        <div className="breadcrumb"><span>{t('Workspace')}</span><ChevronRight size={14} /><strong>{t(page.label)}</strong></div>
        <div className="account-actions">
          <span className="connection"><i className={health ? 'online' : pending ? 'checking' : 'offline'} />{health ? t('API online') : pending ? t('Checking API') : t('API unavailable')}</span>
          <button className="button" type="button" onClick={leave} disabled={signingOut} aria-label={t('Sign out')}>
            <LogOut size={16} aria-hidden="true" /><span>{t('Sign out')}</span>
          </button>
        </div>
      </header>
      <main id="main-content" tabIndex={-1}>
        <div className="page-heading">
          <div><h1>{isDashboard ? t('Investigation overview') : t(page.label)}</h1>
            {isDashboard && <p>{t('Monitor cases, evidence integrity, and analysis activity.')}</p>}
          </div>
          <button className="button" type="button" onClick={changed} disabled={pending}><RefreshCw size={15} className={pending ? 'spin' : ''} />{t('Refresh')}</button>
        </div>
        {signOutError && <p role="alert" className="error-banner">{t(signOutError)}</p>}
        {error && <p role="alert" className="error-banner">{t(error)}{checkedAt && <> {t('Showing the last successful refresh at {0} UTC.', timeFormat.format(checkedAt))}</>}</p>}
        {isDashboard && <Dashboard data={data} health={health} pending={pending} days={days} setDays={setDays} />}
        {page.id === 'cases' && <Cases changed={changed} refresh={refresh} />}
        {(page.id === 'evidence' || page.id === 'hash' || page.id === 'file' ||
          page.id === 'windows' || page.id === 'usb' || page.id === 'browser' ||
          page.id === 'disk' || page.id === 'memory' || page.id === 'yara' ||
          page.id === 'timeline' || page.id === 'custody' || page.id === 'reports') &&
          <Investigations key={`${page.id}:${caseId}:${evidenceId}`} page={page.id} initialCase={caseId} initialEvidence={evidenceId} refresh={refresh} changed={changed} />}
        {page.id === 'activity' && <ActivityLog refresh={refresh} />}
        {page.id === 'settings' && <div className="module-stack">
          <section className="panel form-panel"><h2>{t('Interface language')}</h2><LanguageSwitch /></section>
          <SystemStatus health={health} pending={pending} /><OperatorSettings />
        </div>}
      </main>
      <footer className="workspace-footer"><span>FORENSICFLOW</span><span>{t('All dashboard dates and times are in UTC')}</span></footer>
    </div>
  </div>
}
