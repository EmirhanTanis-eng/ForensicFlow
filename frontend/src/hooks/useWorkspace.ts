import { useEffect, useState } from 'react'

export function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'The operation failed.'
}

export function useResource<T>(key: string, refresh: number, load: (signal: AbortSignal) => Promise<T>) {
  const [state, setState] = useState<{ key: string; refresh: number; data?: T; error?: string }>({ key: '', refresh: -1 })

  useEffect(() => {
    if (!key) return
    const controller = new AbortController()
    void load(controller.signal).then(
      data => { if (!controller.signal.aborted) setState({ key, refresh, data }) },
      error => { if (!controller.signal.aborted) setState({ key, refresh, error: errorMessage(error) }) },
    )
    return () => controller.abort()
    // The key and refresh value identify the request. The caller supplies the loader for that key.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, refresh])

  return {
    data: state.key === key ? state.data : undefined,
    error: state.key === key ? state.error : undefined,
    pending: !!key && (state.key !== key || state.refresh !== refresh),
  }
}
