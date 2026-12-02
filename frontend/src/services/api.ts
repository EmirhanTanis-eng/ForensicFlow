import type { DashboardData, Health } from '../types/dashboard'
import { signalExpiredSession } from './auth'

export async function fetchDashboard(days: number, signal: AbortSignal): Promise<DashboardData> {
  const response = await fetch(`/api/dashboard?days=${days}`, { signal, cache: 'no-store' })
  signalExpiredSession(response)
  if (!response.ok) throw new Error('Dashboard data is unavailable. Check the local API and retry.')
  return response.json()
}

export async function fetchHealth(signal: AbortSignal): Promise<Health> {
  const response = await fetch('/api/health', { signal, cache: 'no-store' })
  signalExpiredSession(response)
  if (!response.ok && response.status !== 503) throw new Error('API unavailable')
  return response.json()
}
