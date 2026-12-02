import { useEffect, useState } from 'react'
import { fetchDashboard, fetchHealth } from '../services/api'
import type { DashboardData, Health } from '../types/dashboard'

export function useDashboard(days: number) {
  const [data, setData] = useState<DashboardData | null>(null)
  const [health, setHealth] = useState<Health | null>(null)
  const [error, setError] = useState('')
  const [pending, setPending] = useState(true)
  const [refresh, setRefresh] = useState(0)
  const [checkedAt, setCheckedAt] = useState<Date | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(8000)])

    setPending(true)
    setError('')
    void Promise.allSettled([fetchDashboard(days, signal), fetchHealth(signal)]).then(([snapshot, status]) => {
      if (controller.signal.aborted) return
      setHealth(status.status === 'fulfilled' ? status.value : null)
      if (snapshot.status === 'fulfilled') {
        setData(snapshot.value)
        setCheckedAt(new Date())
      } else {
        setError('Could not refresh dashboard data. Check the local API and retry.')
      }
      setPending(false)
    })

    return () => controller.abort()
  }, [days, refresh])

  return { data, health, error, pending, checkedAt, reload: () => setRefresh(value => value + 1) }
}
