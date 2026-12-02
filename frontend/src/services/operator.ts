const key = 'forensicflow.operator'

export function savedOperator() {
  return localStorage.getItem(key) ?? ''
}

export function saveOperator(value: string) {
  if (value) localStorage.setItem(key, value)
  else localStorage.removeItem(key)
}
