type Session = { authenticated: boolean; username: string | null }

const expired = 'forensicflow-session-expired'

export function signalExpiredSession(response: Response) {
  if (response.status === 401) window.dispatchEvent(new Event(expired))
}

export function onExpiredSession(listener: () => void) {
  window.addEventListener(expired, listener)
  return () => window.removeEventListener(expired, listener)
}

export async function currentSession(signal: AbortSignal): Promise<Session> {
  const response = await fetch('/api/auth/session', { signal, cache: 'no-store' })
  if (!response.ok) throw new Error('Could not reach the local API. Make sure FORENSICFLOW is running.')
  return response.json()
}

export async function signIn(username: string, password: string): Promise<Session> {
  const response = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    throw new Error(typeof body?.detail === 'string' ? body.detail : 'Sign-in failed.')
  }
  return response.json()
}

export async function signOut() {
  const response = await fetch('/api/auth/logout', { method: 'POST' })
  if (!response.ok && response.status !== 401) throw new Error('Could not sign out. Try again.')
}
