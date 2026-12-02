import { useSyncExternalStore } from 'react'
import dictionary from './turkish.json'

const turkish: Record<string, string> = dictionary

export type Language = 'tr' | 'en'
const storageKey = 'forensicflow-language'
const listeners = new Set<() => void>()

function preferredLanguage(): Language {
  try {
    const value = localStorage.getItem(storageKey)
    if (value === 'en' || value === 'tr') return value
  } catch { /* A restricted browser can still change language for this session. */ }
  return 'tr'
}

let language = preferredLanguage()
document.documentElement.lang = language

export function setLanguage(next: Language) {
  if (language === next) return
  language = next
  document.documentElement.lang = next
  try { localStorage.setItem(storageKey, next) } catch { /* Session preference remains active. */ }
  listeners.forEach(listener => listener())
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}

export function useLanguage() {
  return useSyncExternalStore(subscribe, () => language)
}

export function t(message: string, ...values: (number | string)[]) {
  const translated = language === 'tr' && Object.hasOwn(turkish, message) ? turkish[message] : message
  return values.length ? translated.replace(/\{(\d+)\}/g, (_, index) => String(values[Number(index)] ?? '')) : translated
}

export function locale() {
  return language === 'tr' ? 'tr-TR' : 'en-GB'
}
